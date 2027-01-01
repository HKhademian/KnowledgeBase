import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import { resolveAuth, tlsOptions } from '../core/constants.mjs';
import { HEADER_LINE_REGEX, parseLine1Header, readEntryDocument, serializeLine1Header } from '../core/header.mjs';
import { parseJsonObject, serializeJsonObject } from '../core/json.mjs';
import { assertUtf8LfNoBom, parseJsonl, serializeJsonl } from '../core/jsonl.mjs';
import { assertValidSchema, reasonCodeFor } from '../core/schemas.mjs';
import { readFileRange, readHeaderSlice, readSummarySlice, verifyEntryDigest } from '../pack/byte-range.mjs';
import { buildPackIndexes, computeEntrySha256 } from '../pack/indexer.mjs';
import { queryPack } from '../pack/query.mjs';
import { canTombstone, compareTrust, effectiveTrust, normalizeTrust, validateEntryId } from '../pack/trust.mjs';
import { KbSsrfGuard, extractOrigin } from '../security/ssrf-guard.mjs';
import { isPlainObject } from '../storage/contract.mjs';
import {
  DriverError,
  INDEX_KINDS,
  INDEX_KIND_SCHEMAS,
  assertSafeRelativePosixPath,
  assertValidIndexKind,
  computeContentSha256,
  joinEntryRollups,
  normalizeEntryRecord,
  normalizeQueryResult,
  normalizeRepoHead,
  resolveDriverAuthAndTls,
  validateSourceConfig,
} from './normalize.mjs';

const DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
const OPTIONAL_ROOT_FALLBACK_KINDS = new Set(['repos', 'tombstones']);
const INDEX_FILE_PATHS = Object.freeze({
  entries: 'index/entries.jsonl',
  hashes: 'index/hashes.jsonl',
  categories: 'index/categories.jsonl',
  tags: 'index/tags.jsonl',
  phrases: 'index/phrases.jsonl',
});

function resolveLocalFsUri(uri) {
  if (uri.startsWith('file://')) {
    let parsed;
    try {
      parsed = new URL(uri);
    } catch (err) {
      throw new DriverError(`Invalid static-fs file:// URI: ${err.message}`, {
        code: 'KB_INVALID_SOURCE',
        statusCode: 400,
        cause: err,
      });
    }
    const host = parsed.hostname.toLowerCase();
    if (host !== '' && host !== 'localhost') {
      throw new DriverError(`Remote host '${host}' is prohibited in static-fs URI`, {
        code: 'KB_PATH_CONTAINMENT_VIOLATION',
        statusCode: 400,
      });
    }
    return fileURLToPath(parsed);
  }
  return uri;
}

function isStrictlyInsideRoot(canonicalRoot, realTarget) {
  const prefix = canonicalRoot.endsWith(path.sep) ? canonicalRoot : `${canonicalRoot}${path.sep}`;
  return realTarget.startsWith(prefix);
}

function resolveContainedFsRoot(rawPath, fsImpl) {
  if (typeof rawPath !== 'string' || rawPath.trim().length === 0 || rawPath.includes('\0')) {
    throw new DriverError('static-fs root path must be a non-empty valid path', {
      code: 'KB_INVALID_PACK_DIR',
      statusCode: 400,
    });
  }

  // path.resolve strips trailing slashes so lstatSync catches symlinked root dirs safely on POSIX.
  const resolvedRoot = path.resolve(rawPath);
  let rootStat;
  try {
    rootStat = fsImpl.lstatSync(resolvedRoot);
  } catch (err) {
    throw new DriverError(`Static pack directory does not exist: ${rawPath}`, {
      code: 'KB_PACK_DIR_NOT_FOUND',
      statusCode: 404,
      cause: err,
    });
  }

  if (rootStat.isSymbolicLink()) {
    throw new DriverError(`Symbolic link pack root is prohibited: ${rawPath}`, {
      code: 'KB_SYMLINK_REJECTED',
      statusCode: 403,
    });
  }
  if (!rootStat.isDirectory()) {
    throw new DriverError(`Static pack root is not a directory: ${rawPath}`, {
      code: 'KB_INVALID_PACK_DIR',
      statusCode: 400,
    });
  }

  return fsImpl.realpathSync(resolvedRoot);
}

function readContainedFsFile(rawRoot, relPosixPath, fsImpl, { optional = false } = {}) {
  assertSafeRelativePosixPath(relPosixPath, 'static-fs file path');
  const canonicalRoot = resolveContainedFsRoot(rawRoot, fsImpl);

  const segments = relPosixPath.split('/');
  let cursor = canonicalRoot;

  for (let i = 0; i < segments.length; i += 1) {
    cursor = path.join(cursor, segments[i]);
    let stat;
    try {
      stat = fsImpl.lstatSync(cursor);
    } catch (err) {
      if (optional && err && err.code === 'ENOENT') {
        return null;
      }
      throw new DriverError(`Static pack file not found: '${relPosixPath}'`, {
        code: 'KB_FILE_NOT_FOUND',
        statusCode: 404,
        cause: err,
      });
    }

    if (stat.isSymbolicLink()) {
      throw new DriverError(`Symbolic link '${relPosixPath}' inside static pack is prohibited`, {
        code: 'KB_SYMLINK_REJECTED',
        statusCode: 403,
      });
    }

    const isLast = i === segments.length - 1;
    if (!isLast && !stat.isDirectory()) {
      throw new DriverError(`Intermediate component in '${relPosixPath}' is not a directory`, {
        code: 'KB_PATH_CONTAINMENT_VIOLATION',
        statusCode: 400,
      });
    }
    if (isLast && !stat.isFile()) {
      throw new DriverError(`Expected regular file at '${relPosixPath}'`, {
        code: 'KB_NOT_REGULAR_FILE',
        statusCode: 400,
      });
    }
  }

  const realTarget = fsImpl.realpathSync(cursor);
  if (!isStrictlyInsideRoot(canonicalRoot, realTarget)) {
    throw new DriverError(`Canonical path '${relPosixPath}' escapes static pack root`, {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
      statusCode: 403,
    });
  }

  return fsImpl.readFileSync(realTarget);
}

async function readResponseBytesBounded(response, maxBytes) {
  const contentLengthHeader =
    typeof response.headers?.get === 'function' ? response.headers.get('content-length') : null;
  if (contentLengthHeader !== null) {
    const parsedLen = Number(contentLengthHeader);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      throw new DriverError(`Static HTTP response exceeds maximum byte limit (${maxBytes})`, {
        code: 'KB_RESPONSE_TOO_LARGE',
        statusCode: 413,
      });
    }
  }

  const arrBuf = await response.arrayBuffer();
  let buf = Buffer.from(arrBuf);
  if (buf.byteLength > maxBytes) {
    throw new DriverError(`Static HTTP response exceeds maximum byte limit (${maxBytes})`, {
      code: 'KB_RESPONSE_TOO_LARGE',
      statusCode: 413,
    });
  }

  const contentEncoding =
    typeof response.headers?.get === 'function'
      ? String(response.headers.get('content-encoding') ?? '').trim().toLowerCase()
      : '';
  if (contentEncoding === 'gzip' && buf.byteLength >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
    buf = zlib.gunzipSync(buf, { maxOutputLength: maxBytes });
  } else if (contentEncoding === 'br' && buf.byteLength > 0) {
    try {
      buf = zlib.brotliDecompressSync(buf, { maxOutputLength: maxBytes });
    } catch (err) {
      // Native fetch may transparently decompress while leaving Content-Encoding set;
      // only treat as decoded if the payload is valid UTF-8 text.
      const head = buf.subarray(0, Math.min(buf.byteLength, 16)).toString('utf8').trimStart();
      if (!head || !/^[{\[<#]/.test(head)) {
        throw new DriverError(`Failed to decompress br static HTTP response: ${err.message}`, {
          code: 'KB_HTTP_DECOMPRESS_ERROR',
          statusCode: 502,
          cause: err,
        });
      }
    }
  }

  if (buf.byteLength > maxBytes) {
    throw new DriverError(`Static HTTP response exceeds maximum byte limit (${maxBytes})`, {
      code: 'KB_RESPONSE_TOO_LARGE',
      statusCode: 413,
    });
  }
  return buf;
}

function rejectReadOnly(methodName) {
  return Promise.reject(
    new DriverError(`Static source driver is read-only; '${methodName}' is prohibited`, {
      code: 'KB_DRIVER_READ_ONLY',
      statusCode: 405,
    })
  );
}

const RESERVED_STATIC_ENTRY_SEGMENTS = new Set([
  '.git',
  'pack.json',
  'repos.jsonl',
  'tombstones.jsonl',
  'index',
]);

function assertStaticEntryPathNotReserved(relPath) {
  const segments = relPath.toLowerCase().split('/');
  if (segments.some((seg) => RESERVED_STATIC_ENTRY_SEGMENTS.has(seg))) {
    throw new DriverError(`Entry path '${relPath}' is reserved for pack metadata`, {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
      statusCode: 400,
    });
  }
}

function resolveContainedWriteTarget(rawRoot, relPosixPath, fsImpl, { createParents = false } = {}) {
  assertSafeRelativePosixPath(relPosixPath, 'static-fs write path');
  const canonicalRoot = resolveContainedFsRoot(rawRoot, fsImpl);
  const segments = relPosixPath.split('/');
  let cursor = canonicalRoot;
  let exists = true;

  for (let i = 0; i < segments.length; i += 1) {
    cursor = path.join(cursor, segments[i]);
    const isLast = i === segments.length - 1;
    let stat;
    try {
      stat = fsImpl.lstatSync(cursor);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        if (isLast) {
          exists = false;
          break;
        }
        if (!createParents) {
          exists = false;
          break;
        }
        fsImpl.mkdirSync(cursor, { mode: 0o755 });
        stat = fsImpl.lstatSync(cursor);
      } else {
        throw err;
      }
    }

    if (stat.isSymbolicLink()) {
      throw new DriverError(`Symbolic link '${relPosixPath}' inside static pack is prohibited`, {
        code: 'KB_SYMLINK_REJECTED',
        statusCode: 403,
      });
    }

    if (!isLast && !stat.isDirectory()) {
      throw new DriverError(`Intermediate component in '${relPosixPath}' is not a directory`, {
        code: 'KB_PATH_CONTAINMENT_VIOLATION',
        statusCode: 400,
      });
    }
    if (isLast && !stat.isFile()) {
      throw new DriverError(`Expected regular file at '${relPosixPath}'`, {
        code: 'KB_NOT_REGULAR_FILE',
        statusCode: 400,
      });
    }
  }

  const targetPath = path.join(canonicalRoot, ...segments);
  const parentDir = path.dirname(targetPath);
  let realParent = canonicalRoot;
  try {
    realParent = fsImpl.realpathSync(parentDir);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') throw err;
    if (createParents) throw err;
  }
  if (realParent !== canonicalRoot && !isStrictlyInsideRoot(canonicalRoot, realParent)) {
    throw new DriverError(`Parent directory for '${relPosixPath}' escapes static pack root`, {
      code: 'KB_SYMLINK_REJECTED',
      statusCode: 403,
    });
  }

  let realTarget = path.join(realParent, path.basename(targetPath));
  if (exists) {
    const resolvedReal = fsImpl.realpathSync(targetPath);
    if (!isStrictlyInsideRoot(canonicalRoot, resolvedReal)) {
      throw new DriverError(`Canonical target '${relPosixPath}' escapes static pack root`, {
        code: 'KB_SYMLINK_REJECTED',
        statusCode: 403,
      });
    }
    realTarget = resolvedReal;
  } else if (!isStrictlyInsideRoot(canonicalRoot, realTarget)) {
    throw new DriverError(`Canonical target '${relPosixPath}' escapes static pack root`, {
      code: 'KB_SYMLINK_REJECTED',
      statusCode: 403,
    });
  }

  return { canonicalRoot, realParent, realTarget, exists };
}

function writeContainedFsFileAtomic(rawRoot, relPosixPath, content, fsImpl) {
  const contained = resolveContainedWriteTarget(rawRoot, relPosixPath, fsImpl, { createParents: true });
  const dataBuf = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8');
  const tmpName = `.kb-tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}.tmp`;
  const tmpPath = path.join(contained.realParent, tmpName);
  const openFlags =
    (fsImpl.constants?.O_WRONLY ?? fs.constants.O_WRONLY) |
    (fsImpl.constants?.O_CREAT ?? fs.constants.O_CREAT) |
    (fsImpl.constants?.O_EXCL ?? fs.constants.O_EXCL);
  const dirFlags = fsImpl.constants?.O_RDONLY ?? fs.constants.O_RDONLY;

  let fd;
  let dirFd;
  try {
    fd = fsImpl.openSync(tmpPath, openFlags, 0o644);
    fsImpl.writeFileSync(fd, dataBuf);
    fsImpl.fsyncSync(fd);
    fsImpl.closeSync(fd);
    fd = undefined;

    dirFd = fsImpl.openSync(contained.realParent, dirFlags);
    try {
      fsImpl.fsyncSync(dirFd);
    } catch (err) {
      if (
        process.platform !== 'win32' ||
        !err ||
        !['EPERM', 'EINVAL', 'EBADF'].includes(err.code)
      ) {
        throw err;
      }
    }
    fsImpl.closeSync(dirFd);
    dirFd = undefined;

    fsImpl.renameSync(tmpPath, contained.realTarget);
    return {
      canonicalRoot: contained.canonicalRoot,
      realTarget: contained.realTarget,
      sha256: computeEntrySha256(dataBuf),
      byteLength: dataBuf.byteLength,
    };
  } catch (err) {
    if (fd !== undefined) {
      try { fsImpl.closeSync(fd); } catch { /* ignore */ }
    }
    if (dirFd !== undefined) {
      try { fsImpl.closeSync(dirFd); } catch { /* ignore */ }
    }
    try {
      if (typeof fsImpl.unlinkSync === 'function' && fsImpl.existsSync?.(tmpPath)) {
        fsImpl.unlinkSync(tmpPath);
      }
    } catch { /* ignore */ }
    throw err;
  }
}

function assertEntryCasMatch(currentSha256, { expectedSha256, ifAbsent } = {}) {
  if (ifAbsent === true && currentSha256 !== null) {
    throw new DriverError('Entry already exists (--if-absent rejected overwrite)', {
      code: 'KB_ENTRY_CONFLICT',
      statusCode: 409,
    });
  }
  if (expectedSha256 === null && currentSha256 !== null) {
    throw new DriverError('Entry already exists (expectedSha256 null conflict)', {
      code: 'KB_ENTRY_CONFLICT',
      statusCode: 409,
    });
  }
  if (typeof expectedSha256 === 'string' && expectedSha256.length > 0) {
    const expected = expectedSha256.toLowerCase();
    if (currentSha256 !== expected) {
      throw new DriverError(
        `Entry conflict: expected sha256 '${expected}', found '${currentSha256 ?? 'absent'}'`,
        { code: 'KB_ENTRY_CONFLICT', statusCode: 409 }
      );
    }
  }
}

function isEntryTombstoned(packId, packTrust, entryId, tombstones) {
  for (const ts of tombstones) {
    if (!isPlainObject(ts) || ts.id !== entryId) continue;
    if (ts.emitterPackId !== undefined && ts.emitterPackId !== packId) continue;
    const targetTrust = ts.targetTrust ?? packTrust;
    if (canTombstone(packId, packTrust, entryId, targetTrust)) {
      return true;
    }
  }
  return false;
}

export function createStaticDriver(source, opts = {}) {
  if (opts !== undefined && !isPlainObject(opts)) {
    throw new DriverError('createStaticDriver opts must be a plain object', {
      code: 'KB_INVALID_OPTIONS',
      statusCode: 400,
    });
  }

  const normalizedSource = validateSourceConfig(source, {
    expectedBackend: 'static',
    allowedTransports: ['static-fs', 'static-http'],
  });

  const fsImpl = opts.fs ?? fs;
  const maxBytes = opts.maxBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  const sourceIdFallback = normalizedSource.id;

  let localRootPath = null;
  let baseUrlString = null;
  let pinnedOrigin = null;
  let ssrfGuard = null;

  if (normalizedSource.transport === 'static-fs') {
    localRootPath = resolveLocalFsUri(normalizedSource.uri);
  } else {
    pinnedOrigin = extractOrigin(normalizedSource.uri);
    const parsedBase = new URL(normalizedSource.uri);
    if (!parsedBase.pathname.endsWith('/')) {
      parsedBase.pathname = `${parsedBase.pathname}/`;
    }
    baseUrlString = parsedBase.toString();

    if (opts.ssrfGuard) {
      ssrfGuard = opts.ssrfGuard;
    } else {
      const tlsCfg = opts.tls
        ? (opts.tlsOptions ?? tlsOptions)(opts.tls)
        : opts.caFile
          ? (opts.tlsOptions ?? tlsOptions)({ caFile: opts.caFile, env: opts.env })
          : (opts.tlsOptions ?? tlsOptions)({ env: opts.env });

      ssrfGuard = new KbSsrfGuard({
        allowHttp: opts.allowHttp === true,
        maxRedirects: 0,
        allowlist: normalizedSource.originAllowlist ?? [pinnedOrigin],
        lookup: opts.lookup,
        fetch: opts.fetch,
        tls: tlsCfg,
      });
    }
  }

  async function readFileBytes(relPosixPath, { optional = false } = {}) {
    assertSafeRelativePosixPath(relPosixPath, 'pack relative path');

    if (normalizedSource.transport === 'static-fs') {
      return readContainedFsFile(localRootPath, relPosixPath, fsImpl, { optional });
    }

    const targetUrl = new URL(relPosixPath, baseUrlString).toString();
    const targetOrigin = extractOrigin(targetUrl);
    if (targetOrigin !== pinnedOrigin) {
      throw new DriverError(
        `Resolved static-http target origin '${targetOrigin}' escaped pinned origin '${pinnedOrigin}'`,
        { code: 'KB_SSRF_ORIGIN_DENIED', statusCode: 403 }
      );
    }

    const { token } = await resolveDriverAuthAndTls(normalizedSource, {
      ...opts,
      resolveAuthFn: resolveAuth,
      tlsOptions: opts.tlsOptions ?? tlsOptions,
    });

    const headers = {
      Accept: 'application/x-ndjson, text/markdown, text/plain, */*',
      'Accept-Encoding': 'br, gzip',
    };
    if (token && targetOrigin === pinnedOrigin) {
      headers.Authorization = `Bearer ${token}`;
    }

    const signal =
      opts.signal ??
      (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
        ? AbortSignal.timeout(normalizedSource.timeoutMs)
        : undefined);

    const response = await ssrfGuard.safeFetch(targetUrl, {
      method: 'GET',
      headers,
      redirect: 'manual',
      ...(signal ? { signal } : {}),
    });

    if (response.status === 404 && optional) {
      return null;
    }
    if (response.status === 401 || response.status === 403) {
      throw new DriverError(`Static HTTP request rejected with status ${response.status}`, {
        code: response.status === 401 ? 'KB_UNAUTHORIZED' : 'KB_FORBIDDEN',
        statusCode: response.status,
      });
    }
    if (response.status < 200 || response.status >= 300) {
      throw new DriverError(
        `Static HTTP fetch failed for '${relPosixPath}' with status ${response.status}`,
        { code: 'KB_HTTP_ERROR', statusCode: response.status }
      );
    }

    return readResponseBytesBounded(response, maxBytes);
  }

  async function readEntryRange(relPosixPath, start, end) {
    assertSafeRelativePosixPath(relPosixPath, 'pack relative path');
    if (normalizedSource.transport === 'static-fs') {
      const contained = resolveContainedWriteTarget(localRootPath, relPosixPath, fsImpl, {
        createParents: false,
      });
      if (!contained.exists) {
        throw new DriverError(`Static pack file not found: '${relPosixPath}'`, {
          code: 'KB_FILE_NOT_FOUND',
          statusCode: 404,
        });
      }
      const res = readFileRange(contained.realTarget, start, end, { fs: fsImpl });
      return { ...res, status: 206 };
    }

    const targetUrl = new URL(relPosixPath, baseUrlString).toString();
    const targetOrigin = extractOrigin(targetUrl);
    if (targetOrigin !== pinnedOrigin) {
      throw new DriverError(
        `Resolved static-http target origin '${targetOrigin}' escaped pinned origin '${pinnedOrigin}'`,
        { code: 'KB_SSRF_ORIGIN_DENIED', statusCode: 403 }
      );
    }
    const { token } = await resolveDriverAuthAndTls(normalizedSource, {
      ...opts,
      resolveAuthFn: resolveAuth,
      tlsOptions: opts.tlsOptions ?? tlsOptions,
    });
    const headers = {
      Accept: 'text/markdown, text/plain, */*',
      Range: `bytes=${start}-${Math.max(start, end - 1)}`,
    };
    if (token && targetOrigin === pinnedOrigin) {
      headers.Authorization = `Bearer ${token}`;
    }
    const signal =
      opts.signal ??
      (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
        ? AbortSignal.timeout(normalizedSource.timeoutMs)
        : undefined);
    const response = await ssrfGuard.safeFetch(targetUrl, {
      method: 'GET',
      headers,
      redirect: 'manual',
      ...(signal ? { signal } : {}),
    });
    if (response.status !== 206 && response.status !== 200) {
      throw new DriverError(
        `Static HTTP range fetch failed for '${relPosixPath}' with status ${response.status}`,
        { code: 'KB_HTTP_ERROR', statusCode: response.status }
      );
    }
    const buf = await readResponseBytesBounded(response, maxBytes);
    const sliced = response.status === 200 ? buf.subarray(start, Math.min(end, buf.byteLength)) : buf;
    return {
      status: response.status,
      headers: response.headers,
      buffer: sliced,
      bytesRead: buf.byteLength,
      start,
      end: start + sliced.byteLength,
    };
  }

  async function readAndVerifyEntryDocument(matched, packId, readOpts = {}) {
    const mdBuf = await readFileBytes(matched.path, { optional: false });
    const nlIdx = mdBuf.indexOf(0x0a);
    const firstLine = (nlIdx === -1 ? mdBuf : mdBuf.subarray(0, nlIdx)).toString('utf8');
    const hasInline = HEADER_LINE_REGEX.test(firstLine);
    const shouldProbeSidecars =
      normalizedSource.transport === 'static-fs' || !hasInline || readOpts.checkSidecars === true;

    let metaInput;
    let summaryInput;
    if (shouldProbeSidecars) {
      metaInput = await readFileBytes(`${matched.path}.meta`, { optional: true });
      if (metaInput === null && /\.md$/i.test(matched.path)) {
        metaInput = await readFileBytes(`${matched.path.slice(0, -3)}.meta`, { optional: true });
      }
      if (metaInput !== null || readOpts.checkSidecars === true) {
        summaryInput = await readFileBytes(`${matched.path}.summary.md`, { optional: true });
        if (summaryInput === null && /\.md$/i.test(matched.path)) {
          summaryInput = await readFileBytes(`${matched.path.slice(0, -3)}.summary.md`, { optional: true });
        }
      }
    }

    const parsed = readEntryDocument(mdBuf, {
      packId,
      metaInput: metaInput ?? undefined,
      summaryInput: summaryInput ?? undefined,
      relPath: matched.path,
    });
    if (parsed.header.id !== matched.id) {
      throw new DriverError(
        `Entry file '${matched.path}' header id '${parsed.header.id}' does not match '${matched.id}'`,
        { code: 'KB_ENTRY_ID_MISMATCH', statusCode: 500 }
      );
    }

    if (matched.sha256) {
      const digestBuf =
        parsed.metaMode === 'sidecar' ? Buffer.from(parsed.canonicalDoc, 'utf8') : mdBuf;
      try {
        verifyEntryDigest(digestBuf, matched.sha256, matched.path);
      } catch (err) {
        throw new DriverError(err.message, {
          code: 'KB_ENTRY_DIGEST_MISMATCH',
          statusCode: 502,
          cause: err,
        });
      }
    }

    return parsed;
  }

  async function getManifest() {
    const rawBuf = await readFileBytes('pack.json', { optional: false });
    let manifest;
    try {
      manifest = parseJsonObject(rawBuf, { schema: 'pack' });
    } catch (err) {
      if (err?.code === 'KB_VALIDATION_ERROR') throw err;
      throw new DriverError(`pack.json must contain a valid JSON object: ${err.message}`, {
        code: 'KB_PACK_MANIFEST_INVALID',
        statusCode: 500,
        cause: err,
      });
    }
    if (normalizedSource.packId !== undefined && manifest.packId !== normalizedSource.packId) {
      throw new DriverError(
        `pack.json packId '${manifest.packId}' does not match configured source.packId '${normalizedSource.packId}'`,
        { code: 'KB_ENTRY_NAMESPACE_MISMATCH', statusCode: 400 }
      );
    }
    return manifest;
  }

  async function getIndex(kind) {
    assertValidIndexKind(kind);
    const schema = INDEX_KIND_SCHEMAS[kind];
    const indexPath = INDEX_FILE_PATHS[kind] ?? `index/${kind}.jsonl`;

    let rawBuf = await readFileBytes(indexPath, { optional: true });
    if (rawBuf === null) {
      const gzPath = indexPath.endsWith('.jsonl')
        ? indexPath.replace(/\.jsonl$/, '.jsonl.gz')
        : `${indexPath}.gz`;
      const gzBuf = await readFileBytes(gzPath, { optional: true });
      if (gzBuf !== null) {
        rawBuf = zlib.gunzipSync(gzBuf, { maxOutputLength: maxBytes });
      }
    }
    if (rawBuf === null && OPTIONAL_ROOT_FALLBACK_KINDS.has(kind)) {
      rawBuf = await readFileBytes(`${kind}.jsonl`, { optional: true });
      if (rawBuf === null) {
        return [];
      }
    }
    if (rawBuf === null) {
      throw new DriverError(`Missing index file '${indexPath}' in static pack`, {
        code: 'KB_INDEX_NOT_FOUND',
        statusCode: 404,
      });
    }

    return parseJsonl(rawBuf, { schema });
  }

  async function getHead() {
    const manifest = await getManifest();
    const hashParts = [Buffer.from(JSON.stringify(manifest), 'utf8')];
    for (const kind of INDEX_KINDS) {
      const buf = await readFileBytes(`index/${kind}.jsonl`, { optional: true });
      hashParts.push(kind);
      hashParts.push(buf ?? Buffer.alloc(0));
    }

    const activeSha = computeContentSha256(hashParts);
    const sourceKey = sourceIdFallback ?? manifest.packId;
    const effective = effectiveTrust(normalizedSource.trust, manifest.trust);

    return normalizeRepoHead(
      {
        sourceKey,
        packId: manifest.packId,
        activeSha,
        trust: effective,
        updatedAt: manifest.updatedAt,
        packJson: manifest,
      },
      { sourceTrust: normalizedSource.trust }
    );
  }

  async function readEntry(entryId, readOpts = {}) {
    if (readOpts !== undefined && !isPlainObject(readOpts)) {
      throw new DriverError('readEntry opts must be a plain object', {
        code: 'KB_INVALID_OPTIONS',
        statusCode: 400,
      });
    }

    const manifest = await getManifest();
    const packId = manifest.packId;
    const effective = effectiveTrust(normalizedSource.trust, manifest.trust);
    validateEntryId(packId, entryId);

    const [rawEntries, tombstones, tagRows, phraseRows] = await Promise.all([
      getIndex('entries'),
      getIndex('tombstones'),
      getIndex('tags'),
      getIndex('phrases'),
    ]);
    const entries = joinEntryRollups(rawEntries, tagRows, phraseRows);
    const matched = entries.find((item) => item.id === entryId);
    const tombstoned = isEntryTombstoned(packId, effective, entryId, tombstones);

    if (!matched) {
      if (tombstoned && readOpts.includeTombstoned === true) {
        return normalizeEntryRecord(
          { id: entryId, title: '', category: '', tags: [], phrases: [], updatedAt: manifest.updatedAt },
          {
            includeBody: readOpts.includeBody === true,
            packId,
            sourceId: sourceIdFallback ?? packId,
            trust: effective,
            tombstoned: true,
            bodyMd: '',
          }
        );
      }
      return null;
    }

    if (tombstoned && readOpts.includeTombstoned !== true) {
      return null;
    }

    const includeBody = readOpts.includeBody === true;
    let bodyMd;
    if (includeBody) {
      const parsed = await readAndVerifyEntryDocument(matched, packId, readOpts);
      bodyMd = parsed.bodyMd;
    }

    return normalizeEntryRecord(matched, {
      includeBody,
      packId,
      sourceId: sourceIdFallback ?? packId,
      trust: effective,
      tombstoned,
      ...(includeBody ? { bodyMd } : {}),
    });
  }

  async function query(queryOpts = {}) {
    if (queryOpts !== undefined && !isPlainObject(queryOpts)) {
      throw new DriverError('query opts must be a plain object', {
        code: 'KB_INVALID_OPTIONS',
        statusCode: 400,
      });
    }

    const manifest = await getManifest();
    const packId = manifest.packId;
    const effective = effectiveTrust(normalizedSource.trust, manifest.trust);
    const sourceId = sourceIdFallback ?? packId;
    const [rawEntries, tombstones, tagRows, phraseRows] = await Promise.all([
      getIndex('entries'),
      getIndex('tombstones'),
      getIndex('tags'),
      getIndex('phrases'),
    ]);
    const entries = joinEntryRollups(rawEntries, tagRows, phraseRows);

    const includeBody = queryOpts.includeBody === true;
    const rawResult = queryPack(
      {
        pack: manifest,
        packId,
        sourceId,
        trust: effective,
        effectiveTrust: effective,
        entries,
        tombstones,
      },
      { ...queryOpts, includeBody: false }
    );

    if (includeBody && rawResult.entries.length > 0) {
      for (const entry of rawResult.entries) {
        if (typeof entry.path === 'string' && entry.path.length > 0) {
          const parsed = await readAndVerifyEntryDocument(entry, packId, queryOpts);
          entry.bodyMd = parsed.bodyMd;
        } else {
          entry.bodyMd = '';
        }
      }
    }

    return normalizeQueryResult(rawResult, {
      includeBody,
      includeTombstoned: queryOpts.includeTombstoned === true,
      packId,
      sourceId,
      trust: effective,
    });
  }

  async function sync() {
    const head = await getHead();
    return {
      ok: true,
      head,
    };
  }

  const isWritable =
    normalizedSource.transport === 'static-fs' && normalizedSource.mode === 'rw';

  async function saveEntry(entry, saveOpts = {}) {
    if (!isWritable) {
      return rejectReadOnly('saveEntry');
    }
    if (!isPlainObject(entry) || !isPlainObject(entry.meta)) {
      throw new DriverError('saveEntry requires an object with { meta, bodyMd }', {
        code: 'KB_INVALID_ENTRY',
        statusCode: 400,
      });
    }
    if (!isPlainObject(saveOpts)) {
      throw new DriverError('saveEntry opts must be a plain object', {
        code: 'KB_INVALID_OPTIONS',
        statusCode: 400,
      });
    }

    const manifest = await getManifest();
    const packId = manifest.packId;
    const rawMeta = entry.meta;
    validateEntryId(packId, rawMeta.id);

    const bodyMd = typeof entry.bodyMd === 'string' ? entry.bodyMd : '';
    assertUtf8LfNoBom(bodyMd);

    const slug = rawMeta.id.slice(packId.length + 1);
    const relPath = assertSafeRelativePosixPath(
      rawMeta.path ?? entry.path ?? `${slug}.md`,
      'entry path'
    );
    assertStaticEntryPathNotReserved(relPath);

    // Validate containment and read current digest under the same canonical boundary
    const preCheck = resolveContainedWriteTarget(localRootPath, relPath, fsImpl, {
      createParents: false,
    });
    const existingBuf = preCheck.exists ? fsImpl.readFileSync(preCheck.realTarget) : null;

    let existingHeader = null;
    if (rawMeta.evidenceTier === undefined || rawMeta.provenance === undefined) {
      let headerBuf = existingBuf;
      if (headerBuf === null) {
        try {
          const currentEntries = await getIndex('entries');
          const matched = currentEntries.find((item) => item.id === rawMeta.id);
          if (matched && typeof matched.path === 'string' && matched.path.length > 0) {
            headerBuf = await readFileBytes(matched.path, { optional: true });
          }
        } catch {
          headerBuf = null;
        }
      }
      if (headerBuf !== null) {
        try {
          existingHeader = parseLine1Header(headerBuf, { packId }).header;
        } catch {
          existingHeader = null;
        }
      }
    }

    const evidenceTier =
      rawMeta.evidenceTier !== undefined ? rawMeta.evidenceTier : existingHeader?.evidenceTier;
    const provenance =
      rawMeta.provenance !== undefined ? rawMeta.provenance : existingHeader?.provenance;

    const headerCandidate = {
      id: rawMeta.id,
      title: rawMeta.title,
      category: rawMeta.category,
      tags: Array.isArray(rawMeta.tags) ? rawMeta.tags : [],
      phrases: Array.isArray(rawMeta.phrases) ? rawMeta.phrases : [],
      updatedAt: rawMeta.updatedAt ?? new Date().toISOString(),
      ...(rawMeta.status !== undefined ? { status: rawMeta.status } : {}),
      ...(rawMeta.version !== undefined ? { version: rawMeta.version } : {}),
      ...(rawMeta.aliases !== undefined ? { aliases: rawMeta.aliases } : {}),
      ...(evidenceTier !== undefined ? { evidenceTier } : {}),
      ...(provenance !== undefined ? { provenance } : {}),
    };
    assertValidSchema('header', headerCandidate);

    const docContent = serializeLine1Header(headerCandidate, bodyMd, { packId });

    const currentSha256 = existingBuf !== null ? computeEntrySha256(existingBuf) : null;
    assertEntryCasMatch(currentSha256, {
      expectedSha256: saveOpts.expectedSha256,
      ifAbsent: saveOpts.ifAbsent === true,
    });

    if (saveOpts.dryRun === true) {
      return {
        dryRun: true,
        preview: {
          packId,
          entryId: rawMeta.id,
          path: relPath,
          transport: normalizedSource.transport,
          currentSha256,
        },
      };
    }

    const written = writeContainedFsFileAtomic(localRootPath, relPath, docContent, fsImpl);
    const built = buildPackIndexes(written.canonicalRoot, { write: false, fs: fsImpl });
    const nextManifest = {
      ...manifest,
      entryCount: built.entries.length,
      updatedAt: headerCandidate.updatedAt,
    };
    assertValidSchema('pack', nextManifest);
    writeContainedFsFileAtomic(
      localRootPath,
      'pack.json',
      serializeJsonObject(nextManifest, { schema: 'pack' }),
      fsImpl
    );
    buildPackIndexes(written.canonicalRoot, { write: true, fs: fsImpl });

    return {
      ok: true,
      packId,
      entryId: rawMeta.id,
      path: relPath,
      sha256: written.sha256,
      byteLength: written.byteLength,
    };
  }

  async function removeEntry(entryId, removeOpts = {}) {
    if (!isWritable) {
      return rejectReadOnly('removeEntry');
    }
    if (!isPlainObject(removeOpts)) {
      throw new DriverError('removeEntry opts must be a plain object', {
        code: 'KB_INVALID_OPTIONS',
        statusCode: 400,
      });
    }

    const manifest = await getManifest();
    const packId = manifest.packId;
    const emitterPackId = removeOpts.emitterPackId ?? packId;
    const emitterTrust = effectiveTrust(
      normalizedSource.trust,
      removeOpts.emitterTrust !== undefined
        ? normalizeTrust(removeOpts.emitterTrust)
        : manifest.trust
    );
    const currentTargetTrust = effectiveTrust(normalizedSource.trust, manifest.trust);
    let targetTrust = currentTargetTrust;
    if (removeOpts.targetTrust !== undefined) {
      const requestedTargetTrust = normalizeTrust(removeOpts.targetTrust);
      if (compareTrust(requestedTargetTrust, currentTargetTrust) >= 0) {
        targetTrust = requestedTargetTrust;
      }
    }

    validateEntryId(packId, entryId);
    if (emitterPackId !== packId || !canTombstone(emitterPackId, emitterTrust, entryId, targetTrust)) {
      throw new DriverError(
        `Tombstone rejected for '${entryId}': emitter '${emitterPackId}' (${emitterTrust}) cannot tombstone target (${targetTrust})`,
        { code: 'KB_TOMBSTONE_UNAUTHORIZED', statusCode: 403 }
      );
    }

    const reasonCode = reasonCodeFor(removeOpts.reasonCode ?? removeOpts.reason ?? 'removed');
    const replacedBy =
      typeof removeOpts.replacedBy === 'string' && removeOpts.replacedBy.length > 0
        ? removeOpts.replacedBy
        : undefined;
    if (replacedBy !== undefined) {
      validateEntryId(packId, replacedBy);
    }
    if (reasonCode === 'superseded' && replacedBy === undefined) {
      throw new DriverError('superseded requires replacedBy', {
        code: 'KB_INVALID_TOOL_ARGS',
        statusCode: 400,
      });
    }

    if (removeOpts.dryRun === true) {
      return {
        dryRun: true,
        preview: {
          packId,
          entryId,
          reasonCode,
          ...(replacedBy !== undefined ? { replacedBy } : {}),
          targetTrust,
          transport: normalizedSource.transport,
        },
      };
    }

    const canonicalRoot = resolveContainedFsRoot(localRootPath, fsImpl);
    const currentEntries = await getIndex('entries');
    const matched = currentEntries.find((e) => e.id === entryId);
    if (matched && typeof matched.path === 'string') {
      const contained = resolveContainedWriteTarget(canonicalRoot, matched.path, fsImpl, {
        createParents: false,
      });
      if (contained.exists) {
        if (removeOpts.expectedSha256 !== undefined || removeOpts.ifAbsent !== undefined) {
          const currentSha256 = computeEntrySha256(fsImpl.readFileSync(contained.realTarget));
          assertEntryCasMatch(currentSha256, {
            expectedSha256: removeOpts.expectedSha256,
            ifAbsent: removeOpts.ifAbsent === true,
          });
        }
        fsImpl.unlinkSync(contained.realTarget);
      }
    }

    const deletedAt = new Date().toISOString();
    const tombstoneRow = {
      id: entryId,
      reasonCode,
      deletedAt,
      emitterPackId: packId,
      ...(replacedBy !== undefined ? { replacedBy } : {}),
      targetTrust,
    };
    assertValidSchema('tombstone', tombstoneRow);

    const existingTsBuf = readContainedFsFile(canonicalRoot, 'tombstones.jsonl', fsImpl, {
      optional: true,
    });
    const existingTs =
      existingTsBuf !== null ? parseJsonl(existingTsBuf, { schema: 'tombstone' }) : [];
    const nextTs = [...existingTs.filter((t) => t.id !== entryId), tombstoneRow];
    writeContainedFsFileAtomic(
      canonicalRoot,
      'tombstones.jsonl',
      serializeJsonl(nextTs, { schema: 'tombstone' }),
      fsImpl
    );

    const built = buildPackIndexes(canonicalRoot, { write: false, fs: fsImpl });
    const nextManifest = {
      ...manifest,
      entryCount: built.entries.length,
      updatedAt: deletedAt,
    };
    assertValidSchema('pack', nextManifest);
    writeContainedFsFileAtomic(
      canonicalRoot,
      'pack.json',
      serializeJsonObject(nextManifest, { schema: 'pack' }),
      fsImpl
    );
    buildPackIndexes(canonicalRoot, { write: true, fs: fsImpl });

    return {
      ok: true,
      packId,
      entryId,
      tombstoned: true,
      tombstone: tombstoneRow,
    };
  }

  async function readEntryHeader(entryId, readOpts = {}) {
    const manifest = await getManifest();
    validateEntryId(manifest.packId, entryId);
    const [rawEntries, hashes] = await Promise.all([getIndex('entries'), getIndex('hashes')]);
    const matched = rawEntries.find((e) => e.id === entryId);
    const hashRow = hashes.find((h) => h.id === entryId);
    if (!matched || !hashRow) return null;
    const rangeFetcher = ({ start, end }) => readEntryRange(matched.path, start, end);
    return readHeaderSlice(rangeFetcher, hashRow, { packId: manifest.packId, ...readOpts });
  }

  async function readEntrySummary(entryId, readOpts = {}) {
    const manifest = await getManifest();
    validateEntryId(manifest.packId, entryId);
    const [rawEntries, hashes] = await Promise.all([getIndex('entries'), getIndex('hashes')]);
    const matched = rawEntries.find((e) => e.id === entryId);
    const hashRow = hashes.find((h) => h.id === entryId);
    if (!matched || !hashRow) return null;
    const rangeFetcher = ({ start, end }) => readEntryRange(matched.path, start, end);
    return readSummarySlice(rangeFetcher, hashRow, readOpts);
  }

  return Object.freeze({
    backend: 'static',
    transport: normalizedSource.transport,
    source: normalizedSource,
    getHead,
    getManifest,
    getIndex,
    readEntry,
    readEntryHeader,
    readEntrySummary,
    readEntryRange,
    query,
    sync,
    save: (entry, saveOpts) => (isWritable ? saveEntry(entry, saveOpts) : rejectReadOnly('save')),
    remove: (entryId, removeOpts) =>
      isWritable ? removeEntry(entryId, removeOpts) : rejectReadOnly('remove'),
    saveEntry: (entry, saveOpts) =>
      isWritable ? saveEntry(entry, saveOpts) : rejectReadOnly('saveEntry'),
    removeEntry: (entryId, removeOpts) =>
      isWritable ? removeEntry(entryId, removeOpts) : rejectReadOnly('removeEntry'),
  });
}
