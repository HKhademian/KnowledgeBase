import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import {
  UpdaterError,
  canonicalManifestPayload,
  compareSemver,
  verifyDetachedEd25519,
} from './ed25519-updater.mjs';
import {
  assertSafeBundleEntryPath,
  collectDirectoryEntries,
  computeBundleSha256,
  serializeReleaseBundle,
} from './release-bundle.mjs';
import { assertSafeVersionSegment } from './release-pointer.mjs';

export const KBPACK_EXTENSION = '.kbpack';
export const KBPACK_MAGIC = Buffer.from('KBPACK\x00\x01', 'binary');
export const KBPACK_SCHEMA_VERSION = 1;
const KBPACK_HEADER_PREFIX_BYTES = KBPACK_MAGIC.byteLength + 4;
const DEFAULT_MAX_HEADER_BYTES = 4 * 1024 * 1024;
const DEFAULT_MAX_UNCOMPRESSED_BYTES = 128 * 1024 * 1024;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const S_IFMT = 0o170000;
const S_IFLNK = 0o120000;
const S_IFREG = 0o100000;

function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function timingSafeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (!SHA256_HEX_RE.test(a) || !SHA256_HEX_RE.test(b)) return false;
  const bufA = Buffer.from(a, 'hex');
  const bufB = Buffer.from(b, 'hex');
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

function assertNoPrototypeKeys(value, pointer = '$') {
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertNoPrototypeKeys(value[i], `${pointer}[${i}]`);
    }
    return;
  }
  if (typeof value === 'object' && value !== null) {
    for (const key of Object.getOwnPropertyNames(value)) {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
        throw new UpdaterError(`Prohibited key '${key}' at ${pointer}`, {
          code: 'KB_UPDATER_PROTOTYPE_KEY',
        });
      }
      assertNoPrototypeKeys(value[key], `${pointer}.${key}`);
    }
  }
}

function normalizeContentBuffer(content, entryPath) {
  if (typeof content === 'string') {
    return Buffer.from(content, 'utf8');
  }
  if (Buffer.isBuffer(content)) {
    return Buffer.from(content);
  }
  if (content instanceof Uint8Array) {
    return Buffer.from(content.buffer, content.byteOffset, content.byteLength);
  }
  throw new UpdaterError(
    `Bundle entry '${entryPath}' content must be a string, Buffer, or Uint8Array`,
    { code: 'KB_UPDATER_INVALID_BUNDLE' }
  );
}

function normalizeEntries(options) {
  if (options.sourceDir !== undefined && options.files !== undefined) {
    throw new UpdaterError('Specify either sourceDir or files, not both', {
      code: 'KB_UPDATER_INVALID_BUNDLE',
    });
  }

  let rawEntries;
  if (options.sourceDir !== undefined) {
    rawEntries = collectDirectoryEntries(options.sourceDir);
  } else if (Array.isArray(options.files)) {
    rawEntries = options.files;
  } else if (isPlainObject(options.files)) {
    assertNoPrototypeKeys(options.files, 'files');
    rawEntries = Object.entries(options.files).map(([entryPath, value]) => {
      if (typeof value === 'string' || Buffer.isBuffer(value) || value instanceof Uint8Array) {
        return { path: entryPath, content: value };
      }
      if (isPlainObject(value)) {
        return { ...value, path: value.path ?? entryPath };
      }
      throw new UpdaterError(`Invalid entry payload for '${entryPath}'`, {
        code: 'KB_UPDATER_INVALID_BUNDLE',
      });
    });
  } else {
    throw new UpdaterError('buildKbPackBundle requires either files or sourceDir', {
      code: 'KB_UPDATER_INVALID_BUNDLE',
    });
  }

  if (rawEntries.length === 0) {
    throw new UpdaterError('Release container must contain at least one file', {
      code: 'KB_UPDATER_EMPTY_BUNDLE',
    });
  }

  const seenLower = new Set();
  const normalized = [];
  for (const raw of rawEntries) {
    if (!isPlainObject(raw)) {
      throw new UpdaterError('Bundle entry must be a plain object', {
        code: 'KB_UPDATER_INVALID_BUNDLE',
      });
    }
    if (
      raw.symlink !== undefined ||
      raw.isSymbolicLink === true ||
      raw.type === 'symlink' ||
      raw.type === 'link' ||
      (raw.mode !== undefined && (raw.mode & S_IFMT) === S_IFLNK)
    ) {
      throw new UpdaterError('Symlinks are prohibited in .kbpack containers', {
        code: 'KB_UPDATER_SYMLINK_FORBIDDEN',
      });
    }
    if (raw.mode !== undefined && (raw.mode & S_IFMT) !== 0 && (raw.mode & S_IFMT) !== S_IFREG) {
      throw new UpdaterError('Non-regular file modes are prohibited in .kbpack containers', {
        code: 'KB_UPDATER_INVALID_BUNDLE',
      });
    }
    const safePath = assertSafeBundleEntryPath(typeof raw.path === 'string' ? raw.path : '');
    const lower = safePath.toLowerCase();
    if (seenLower.has(lower)) {
      throw new UpdaterError(`Duplicate or case-colliding path '${safePath}' in .kbpack`, {
        code: 'KB_UPDATER_PATH_COLLISION',
      });
    }
    seenLower.add(lower);
    const content = normalizeContentBuffer(raw.content, safePath);
    const item = { path: safePath, content };
    if (raw.executable === true) item.executable = true;
    normalized.push(item);
  }

  normalized.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return normalized;
}

function writeContainerAtomic(outPath, buf) {
  if (typeof outPath !== 'string' || !outPath.toLowerCase().endsWith(KBPACK_EXTENSION)) {
    throw new UpdaterError(`Output path must end with '${KBPACK_EXTENSION}'`, {
      code: 'KB_UPDATER_INVALID_BUNDLE',
    });
  }
  const resolved = path.resolve(outPath);
  const parent = path.dirname(resolved);
  fs.mkdirSync(parent, { recursive: true });
  const nonce = crypto.randomBytes(6).toString('hex');
  const tmpPath = path.join(parent, `.tmp-kbpack-${process.pid}-${nonce}`);
  try {
    fs.writeFileSync(tmpPath, buf, { flag: 'wx' });
    fs.renameSync(tmpPath, resolved);
  } catch (err) {
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup failure
    }
    throw err;
  }
  return resolved;
}

export function buildKbPackBundle(options = {}) {
  if (!isPlainObject(options)) {
    throw new UpdaterError('buildKbPackBundle options must be a plain object', {
      code: 'KB_UPDATER_INVALID_BUNDLE',
    });
  }

  const version = options.version;
  if (typeof version !== 'string' || version.trim().length === 0) {
    throw new UpdaterError('version is required for .kbpack container', {
      code: 'KB_UPDATER_INVALID_VERSION',
    });
  }
  assertSafeVersionSegment(version);
  compareSemver(version, version);

  const level = options.compressionLevel ?? 9;
  if (!Number.isInteger(level) || level < 0 || level > 9) {
    throw new UpdaterError('compressionLevel must be an integer between 0 and 9', {
      code: 'KB_UPDATER_INVALID_BUNDLE',
    });
  }

  const entries = normalizeEntries(options);
  const canonicalBundle = serializeReleaseBundle(entries);
  const sha256 = computeBundleSha256(canonicalBundle);
  const compressed = zlib.deflateSync(canonicalBundle, { level });

  const fileDigests = entries.map((entry) => ({
    path: entry.path,
    sha256: sha256Hex(entry.content),
    size: entry.content.byteLength,
  }));

  const manifest = {
    schemaVersion: KBPACK_SCHEMA_VERSION,
    version,
    sha256,
    ...(typeof options.expiresAt === 'string' ? { expiresAt: options.expiresAt } : {}),
    ...(typeof options.publishedAt === 'string' ? { publishedAt: options.publishedAt } : {}),
    ...(typeof options.channel === 'string' ? { channel: options.channel } : {}),
    files: fileDigests,
  };

  const headerObj = {
    ...manifest,
    format: 'kbpack',
    compression: 'deflate',
    uncompressedBytes: canonicalBundle.byteLength,
  };
  const headerBuf = Buffer.from(JSON.stringify(headerObj), 'utf8');
  if (headerBuf.byteLength > DEFAULT_MAX_HEADER_BYTES) {
    throw new UpdaterError('.kbpack header exceeds maximum allowed size', {
      code: 'KB_UPDATER_INVALID_BUNDLE',
    });
  }

  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(headerBuf.byteLength, 0);
  const container = Buffer.concat([KBPACK_MAGIC, lenBuf, headerBuf, compressed]);
  const containerSha256 = sha256Hex(container);

  let writtenPath = null;
  if (options.outPath !== undefined) {
    writtenPath = writeContainerAtomic(options.outPath, container);
  }

  const compressionRatio =
    canonicalBundle.byteLength > 0 ? compressed.byteLength / canonicalBundle.byteLength : 1;

  return {
    container,
    manifest,
    header: headerObj,
    sha256,
    containerSha256,
    uncompressedBytes: canonicalBundle.byteLength,
    compressedBytes: compressed.byteLength,
    compressionRatio,
    files: fileDigests,
    ...(writtenPath !== null ? { outPath: writtenPath } : {}),
  };
}

export function verifyKbPackBundle(input, opts = {}) {
  const maxHeaderBytes = opts.maxHeaderBytes ?? DEFAULT_MAX_HEADER_BYTES;
  const maxUncompressedBytes = opts.maxUncompressedBytes ?? DEFAULT_MAX_UNCOMPRESSED_BYTES;

  let container;
  if (typeof input === 'string') {
    const resolved = path.resolve(input);
    const stat = fs.lstatSync(resolved);
    if (stat.isSymbolicLink()) {
      throw new UpdaterError('Refusing to verify symlink .kbpack container', {
        code: 'KB_UPDATER_SYMLINK_FORBIDDEN',
      });
    }
    if (!stat.isFile()) {
      throw new UpdaterError('Expected regular file for .kbpack container', {
        code: 'KB_UPDATER_INVALID_BUNDLE',
      });
    }
    container = fs.readFileSync(resolved);
  } else if (Buffer.isBuffer(input)) {
    container = input;
  } else if (input instanceof Uint8Array) {
    container = Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  } else {
    throw new UpdaterError('verifyKbPackBundle expects a file path or Buffer', {
      code: 'KB_UPDATER_INVALID_BUNDLE',
    });
  }

  if (container.byteLength < KBPACK_HEADER_PREFIX_BYTES) {
    throw new UpdaterError('Truncated .kbpack container header', {
      code: 'KB_UPDATER_INVALID_BUNDLE',
    });
  }
  if (!container.subarray(0, KBPACK_MAGIC.byteLength).equals(KBPACK_MAGIC)) {
    throw new UpdaterError('Invalid .kbpack container magic bytes', {
      code: 'KB_UPDATER_INVALID_BUNDLE',
    });
  }

  const headerLen = container.readUInt32BE(KBPACK_MAGIC.byteLength);
  if (headerLen === 0 || headerLen > maxHeaderBytes) {
    throw new UpdaterError(`Invalid .kbpack header length: ${headerLen}`, {
      code: 'KB_UPDATER_INVALID_BUNDLE',
    });
  }
  const payloadOffset = KBPACK_HEADER_PREFIX_BYTES + headerLen;
  if (payloadOffset >= container.byteLength) {
    throw new UpdaterError('Truncated .kbpack container payload', {
      code: 'KB_UPDATER_INVALID_BUNDLE',
    });
  }

  let header;
  try {
    header = JSON.parse(container.subarray(KBPACK_HEADER_PREFIX_BYTES, payloadOffset).toString('utf8'));
  } catch (err) {
    throw new UpdaterError(`Corrupt .kbpack JSON header: ${err.message}`, {
      code: 'KB_UPDATER_INVALID_BUNDLE',
      cause: err,
    });
  }
  if (!isPlainObject(header)) {
    throw new UpdaterError('.kbpack header must be a JSON object', {
      code: 'KB_UPDATER_INVALID_BUNDLE',
    });
  }
  assertNoPrototypeKeys(header, 'header');

  if (
    header.format !== 'kbpack' ||
    header.schemaVersion !== KBPACK_SCHEMA_VERSION ||
    header.compression !== 'deflate' ||
    !SHA256_HEX_RE.test(String(header.sha256 ?? '')) ||
    !Array.isArray(header.files) ||
    header.files.length === 0
  ) {
    throw new UpdaterError('Invalid .kbpack container header metadata', {
      code: 'KB_UPDATER_INVALID_BUNDLE',
    });
  }

  for (const fileMeta of header.files) {
    if (!isPlainObject(fileMeta) || typeof fileMeta.path !== 'string') {
      throw new UpdaterError('Invalid file descriptor in .kbpack header', {
        code: 'KB_UPDATER_INVALID_BUNDLE',
      });
    }
    assertSafeBundleEntryPath(fileMeta.path);
  }

  const compressed = container.subarray(payloadOffset);
  let uncompressed;
  try {
    uncompressed = zlib.inflateSync(compressed, { maxOutputLength: maxUncompressedBytes });
  } catch (err) {
    throw new UpdaterError(`Failed to inflate .kbpack container payload: ${err.message}`, {
      code: 'KB_UPDATER_INVALID_BUNDLE',
      cause: err,
    });
  }

  if (
    Number.isInteger(header.uncompressedBytes) &&
    uncompressed.byteLength !== header.uncompressedBytes
  ) {
    throw new UpdaterError(
      `.kbpack uncompressed length mismatch: expected ${header.uncompressedBytes}, got ${uncompressed.byteLength}`,
      { code: 'KB_UPDATER_INVALID_BUNDLE' }
    );
  }

  const actualSha256 = computeBundleSha256(uncompressed);
  if (!timingSafeHexEqual(actualSha256, header.sha256)) {
    throw new UpdaterError(
      `.kbpack bundle sha256 mismatch: expected ${header.sha256}, got ${actualSha256}`,
      { code: 'KB_UPDATER_SHA256_MISMATCH' }
    );
  }

  if (opts.expectedSha256 !== undefined) {
    const exp = String(opts.expectedSha256).toLowerCase();
    if (!timingSafeHexEqual(actualSha256, exp)) {
      throw new UpdaterError(
        `.kbpack expectedSha256 mismatch: expected ${exp}, got ${actualSha256}`,
        { code: 'KB_UPDATER_SHA256_MISMATCH' }
      );
    }
  }

  const containerSha256 = sha256Hex(container);
  if (opts.expectedContainerSha256 !== undefined) {
    const expContainer = String(opts.expectedContainerSha256).toLowerCase();
    if (!timingSafeHexEqual(containerSha256, expContainer)) {
      throw new UpdaterError(
        `.kbpack container sha256 mismatch: expected ${expContainer}, got ${containerSha256}`,
        { code: 'KB_UPDATER_SHA256_MISMATCH' }
      );
    }
  }

  const manifest = {
    schemaVersion: header.schemaVersion,
    version: header.version,
    sha256: header.sha256,
    ...(header.expiresAt !== undefined ? { expiresAt: header.expiresAt } : {}),
    ...(header.publishedAt !== undefined ? { publishedAt: header.publishedAt } : {}),
    ...(header.channel !== undefined ? { channel: header.channel } : {}),
    files: header.files,
  };

  if (opts.signature !== undefined) {
    const canonicalPayload = canonicalManifestPayload(manifest);
    const sigOpts =
      opts.trustedPubkeys !== undefined
        ? { trustedPubkeys: opts.trustedPubkeys }
        : opts.pubkeys !== undefined
          ? { trustedPubkeys: opts.pubkeys }
          : {};
    const sigCheck = verifyDetachedEd25519(canonicalPayload, opts.signature, sigOpts);
    if (!sigCheck.ok) {
      throw new UpdaterError('Invalid detached Ed25519 signature for .kbpack container', {
        code: 'KB_UPDATER_BAD_SIGNATURE',
      });
    }
  }

  return {
    ok: true,
    manifest,
    header,
    sha256: actualSha256,
    containerSha256,
    uncompressedBytes: uncompressed.byteLength,
    compressedBytes: compressed.byteLength,
    ...(opts.returnBundle === true ? { bundle: uncompressed } : {}),
  };
}
