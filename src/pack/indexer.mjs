import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

import { readEntryDocument } from '../core/header.mjs';
import { parseJsonObject } from '../core/json.mjs';
import { assertUtf8LfNoBom, parseJsonl, serializeJsonl } from '../core/jsonl.mjs';
import { REPO_EDGE_SCHEMA, TOMBSTONE_SCHEMA } from '../core/schemas.mjs';
import { computeSummaryRange } from './byte-range.mjs';
import { canonicalizeRepoUri } from './discovery.mjs';
import { collectLinksFromEntries, serializeLinks } from './links.mjs';
import { canTombstone, normalizeTrust, validateEntryId, validatePackId } from './trust.mjs';
import { KB_URI_MALFORMED, KB_URI_UNRESOLVABLE_ID, parseKbUri } from './uri.mjs';

const REPO_EDGE_KEY_ORDER = Object.freeze(Object.keys(REPO_EDGE_SCHEMA.properties));
const TOMBSTONE_KEY_ORDER = Object.freeze(Object.keys(TOMBSTONE_SCHEMA.properties));

const ROOT_REPOS_MANIFEST = 'repos.jsonl';
const ROOT_TOMBSTONES_MANIFEST = 'tombstones.jsonl';
const ROOT_PACK_MANIFEST = 'pack.json';

export class PackIndexError extends Error {
  constructor(message, { code = 'KB_PACK_INDEX_ERROR', cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'PackIndexError';
    this.code = code;
  }
}

function compareCodeUnits(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function isContainedInRoot(canonicalRoot, candidateRealPath) {
  if (candidateRealPath === canonicalRoot) {
    return true;
  }
  const prefix = canonicalRoot.endsWith(path.sep) ? canonicalRoot : `${canonicalRoot}${path.sep}`;
  return candidateRealPath.startsWith(prefix);
}

function canonicalizeObjectKeyOrder(record, keyOrder) {
  const ordered = {};
  for (const key of keyOrder) {
    if (Object.prototype.hasOwnProperty.call(record, key) && record[key] !== undefined) {
      ordered[key] = record[key];
    }
  }
  for (const key of Object.keys(record).sort(compareCodeUnits)) {
    if (!Object.prototype.hasOwnProperty.call(ordered, key) && record[key] !== undefined) {
      ordered[key] = record[key];
    }
  }
  return ordered;
}

export function computeEntrySha256(content) {
  if (typeof content !== 'string' && !(content instanceof Uint8Array)) {
    throw new PackIndexError('computeEntrySha256 expects a UTF-8 string, Buffer, or Uint8Array', {
      code: 'KB_INVALID_HASH_INPUT',
    });
  }
  const buf = typeof content === 'string' ? Buffer.from(content, 'utf8') : content;
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function canonicalizeJsonValue(value) {
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeJsonValue(item));
  }
  if (value !== null && typeof value === 'object') {
    const sorted = {};
    for (const key of Object.keys(value).sort(compareCodeUnits)) {
      if (value[key] === undefined) continue;
      sorted[key] = canonicalizeJsonValue(value[key]);
    }
    return sorted;
  }
  return value;
}

/**
 * Claim-scope SHA-256 digest backing the sha256 form of provenance.versionScope.
 * Serializes the parsed header without updatedAt and without provenance.versionScope
 * (canonical key order at every depth, arrays preserving order), followed by LF (0x0A)
 * and the exact raw bodyBytes after line 1's LF.
 */
export function computeClaimScopeDigest(header, bodyBytes = Buffer.alloc(0)) {
  if (header === null || typeof header !== 'object' || Array.isArray(header)) {
    throw new PackIndexError('computeClaimScopeDigest expects a plain header object', {
      code: 'KB_INVALID_HASH_INPUT',
    });
  }
  if (typeof bodyBytes !== 'string' && !(bodyBytes instanceof Uint8Array)) {
    throw new PackIndexError('computeClaimScopeDigest expects UTF-8 string or byte array body', {
      code: 'KB_INVALID_HASH_INPUT',
    });
  }

  const scopedHeader = { ...header };
  delete scopedHeader.updatedAt;
  if (
    scopedHeader.provenance !== null &&
    typeof scopedHeader.provenance === 'object' &&
    !Array.isArray(scopedHeader.provenance)
  ) {
    const scopedProv = { ...scopedHeader.provenance };
    delete scopedProv.versionScope;
    scopedHeader.provenance = scopedProv;
  }

  const headerJson = JSON.stringify(canonicalizeJsonValue(scopedHeader));
  const bodyBuf = typeof bodyBytes === 'string' ? Buffer.from(bodyBytes, 'utf8') : bodyBytes;
  return crypto
    .createHash('sha256')
    .update(headerJson, 'utf8')
    .update(Buffer.from([0x0a]))
    .update(bodyBuf)
    .digest('hex');
}

export function detectCaseCollisions(relPaths) {
  const fileBuckets = new Map();
  const dirBuckets = new Map();

  for (const rawPath of relPaths) {
    const normalized = String(rawPath).split(path.sep).join('/').replace(/^\.\//, '');
    if (!normalized) continue;

    const lower = normalized.toLowerCase();
    if (!fileBuckets.has(lower)) {
      fileBuckets.set(lower, new Set());
    }
    fileBuckets.get(lower).add(normalized);

    const parts = normalized.split('/');
    let prefix = '';
    for (let i = 0; i < parts.length - 1; i += 1) {
      prefix = prefix ? `${prefix}/${parts[i]}` : parts[i];
      const lowerPrefix = prefix.toLowerCase();
      if (!dirBuckets.has(lowerPrefix)) {
        dirBuckets.set(lowerPrefix, new Set());
      }
      dirBuckets.get(lowerPrefix).add(prefix);
    }
  }

  const collisions = [];
  for (const [lower, variants] of fileBuckets.entries()) {
    if (variants.size > 1) {
      collisions.push({
        kind: 'file',
        normalized: lower,
        paths: [...variants].sort(compareCodeUnits),
      });
    }
  }
  for (const [lower, variants] of dirBuckets.entries()) {
    if (variants.size > 1) {
      collisions.push({
        kind: 'directory',
        normalized: lower,
        paths: [...variants].sort(compareCodeUnits),
      });
    }
  }

  collisions.sort((a, b) => compareCodeUnits(a.normalized, b.normalized));
  return collisions;
}

function resolveContainedPackRoot(packDir, fsImpl) {
  if (typeof packDir !== 'string' || packDir.trim().length === 0 || packDir.includes('\0')) {
    throw new PackIndexError('packDir must be a non-empty valid directory path', {
      code: 'KB_INVALID_PACK_DIR',
    });
  }

  const resolvedPackDir = path.resolve(packDir);
  let rootStat;
  try {
    rootStat = fsImpl.lstatSync(resolvedPackDir);
  } catch (err) {
    throw new PackIndexError(`Pack directory does not exist: ${packDir}`, {
      code: 'KB_PACK_DIR_NOT_FOUND',
      cause: err,
    });
  }

  if (rootStat.isSymbolicLink()) {
    throw new PackIndexError(`Symbolic link pack root is prohibited: ${packDir}`, {
      code: 'KB_SYMLINK_REJECTED',
    });
  }
  if (!rootStat.isDirectory()) {
    throw new PackIndexError(`Pack path is not a directory: ${packDir}`, {
      code: 'KB_INVALID_PACK_DIR',
    });
  }

  return fsImpl.realpathSync(resolvedPackDir);
}

function assertSafeRegularFile(absPath, relLabel, canonicalRoot, fsImpl) {
  const stat = fsImpl.lstatSync(absPath);
  if (stat.isSymbolicLink()) {
    throw new PackIndexError(`Symbolic link '${relLabel}' inside pack is strictly prohibited`, {
      code: 'KB_SYMLINK_REJECTED',
    });
  }
  if (!stat.isFile()) {
    throw new PackIndexError(`Expected '${relLabel}' to be a regular file`, {
      code: 'KB_NOT_REGULAR_FILE',
    });
  }
  const real = fsImpl.realpathSync(absPath);
  if (!isContainedInRoot(canonicalRoot, real)) {
    throw new PackIndexError(`Path '${relLabel}' escapes pack root containment`, {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
    });
  }
}

export function collectMarkdownFiles(packDir, opts = {}) {
  const fsImpl = opts.fs ?? fs;
  const canonicalRoot = resolveContainedPackRoot(packDir, fsImpl);

  const observedPaths = [];
  const markdownFiles = [];

  function walk(currentDir, relPrefix) {
    const rawNames = fsImpl.readdirSync(currentDir);
    const names = rawNames.map((entry) => (typeof entry === 'string' ? entry : entry.name));
    names.sort(compareCodeUnits);

    for (const name of names) {
      if (!name || name === '.' || name === '..') continue;

      const absPath = path.join(currentDir, name);
      const relPosix = relPrefix ? `${relPrefix}/${name}` : name;
      const stat = fsImpl.lstatSync(absPath);

      if (stat.isSymbolicLink()) {
        throw new PackIndexError(`Symbolic link '${relPosix}' inside pack is strictly prohibited`, {
          code: 'KB_SYMLINK_REJECTED',
        });
      }

      if (name === '.git' || name === 'node_modules') {
        continue;
      }

      const real = fsImpl.realpathSync(absPath);
      if (!isContainedInRoot(canonicalRoot, real)) {
        throw new PackIndexError(`Path '${relPosix}' escapes pack root containment`, {
          code: 'KB_PATH_CONTAINMENT_VIOLATION',
        });
      }

      if (stat.isDirectory() && relPrefix === '' && name === 'index') {
        observedPaths.push('index');
        continue;
      }

      observedPaths.push(relPosix);

      if (stat.isDirectory()) {
        walk(absPath, relPosix);
      } else if (stat.isFile()) {
        if (/\.md$/i.test(name) && !/\.summary\.md$/i.test(name)) {
          markdownFiles.push(relPosix);
        }
      }
    }
  }

  walk(canonicalRoot, '');

  const collisions = detectCaseCollisions(observedPaths);
  if (collisions.length > 0) {
    const detail = collisions.map((c) => `${c.kind}: ${c.paths.join(' <-> ')}`).join('; ');
    throw new PackIndexError(`Case-insensitive path collision detected in pack: ${detail}`, {
      code: 'KB_CASE_COLLISION',
    });
  }

  markdownFiles.sort(compareCodeUnits);
  return markdownFiles;
}

function atomicWriteUtf8Lf(destPath, content, canonicalRoot, fsImpl) {
  const verifiedText = assertUtf8LfNoBom(content);
  const parentDir = path.dirname(destPath);

  try {
    const existingStat = fsImpl.lstatSync(destPath);
    if (existingStat.isSymbolicLink()) {
      throw new PackIndexError(`Refusing to overwrite symbolic link at '${destPath}'`, {
        code: 'KB_SYMLINK_REJECTED',
      });
    }
  } catch (err) {
    if (err instanceof PackIndexError) {
      throw err;
    }
    if (err && err.code !== 'ENOENT') {
      throw err;
    }
  }

  const realParent = fsImpl.realpathSync(parentDir);
  if (!isContainedInRoot(canonicalRoot, realParent)) {
    throw new PackIndexError(`Index target directory escapes pack root: ${parentDir}`, {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
    });
  }

  const baseName = path.basename(destPath);
  const nonce = crypto.randomBytes(6).toString('hex');
  const tmpPath = path.join(parentDir, `.tmp-${baseName}-${process.pid}-${nonce}`);

  try {
    fsImpl.writeFileSync(tmpPath, verifiedText, { encoding: 'utf8', flag: 'wx' });
    fsImpl.renameSync(tmpPath, destPath);
  } catch (err) {
    try {
      fsImpl.unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup failure when temp file was never created
    }
    throw err;
  }
}

function readAndSortAuthoredRepos(canonicalRoot, fsImpl) {
  const reposPath = path.join(canonicalRoot, ROOT_REPOS_MANIFEST);
  let exists = false;
  try {
    fsImpl.lstatSync(reposPath);
    exists = true;
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      exists = false;
    } else {
      throw err;
    }
  }

  if (!exists) {
    return [];
  }

  assertSafeRegularFile(reposPath, ROOT_REPOS_MANIFEST, canonicalRoot, fsImpl);
  const rawBuf = fsImpl.readFileSync(reposPath);
  const parsedRows = parseJsonl(rawBuf, { schema: 'repoEdge' });

  const decorated = parsedRows.map((row) => {
    normalizeTrust(row.trust);
    const canonicalUri = canonicalizeRepoUri(row.uri);
    const orderedRow = canonicalizeObjectKeyOrder(row, REPO_EDGE_KEY_ORDER);
    return {
      canonicalUri,
      row: orderedRow,
      serialized: JSON.stringify(orderedRow),
    };
  });

  decorated.sort(
    (a, b) =>
      compareCodeUnits(a.canonicalUri, b.canonicalUri) ||
      compareCodeUnits(a.row.trust, b.row.trust) ||
      compareCodeUnits(a.row.uri, b.row.uri) ||
      compareCodeUnits(a.serialized, b.serialized)
  );

  return decorated.map((item) => item.row);
}

function readAndSortAuthoredTombstones(canonicalRoot, packId, packTrust, fsImpl) {
  const tombstonesPath = path.join(canonicalRoot, ROOT_TOMBSTONES_MANIFEST);
  let exists = false;
  try {
    fsImpl.lstatSync(tombstonesPath);
    exists = true;
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      exists = false;
    } else {
      throw err;
    }
  }

  if (!exists) {
    return [];
  }

  assertSafeRegularFile(tombstonesPath, ROOT_TOMBSTONES_MANIFEST, canonicalRoot, fsImpl);
  const rawBuf = fsImpl.readFileSync(tombstonesPath);
  const parsedRows = parseJsonl(rawBuf, { schema: 'tombstone' });

  const decorated = parsedRows.map((row) => {
    if (row.emitterPackId !== undefined && row.emitterPackId !== packId) {
      throw new PackIndexError(
        `Tombstone emitterPackId '${row.emitterPackId}' does not match packId '${packId}'`,
        { code: 'KB_TOMBSTONE_NAMESPACE_MISMATCH' }
      );
    }

    validateEntryId(packId, row.id);

    const targetTrust = row.targetTrust !== undefined ? normalizeTrust(row.targetTrust) : packTrust;
    if (!canTombstone(packId, packTrust, row.id, targetTrust)) {
      throw new PackIndexError(
        `Unauthorized tombstone for '${row.id}' by pack '${packId}' (trust '${packTrust}' vs target '${targetTrust}')`,
        { code: 'KB_TOMBSTONE_UNAUTHORIZED' }
      );
    }

    const orderedRow = canonicalizeObjectKeyOrder(row, TOMBSTONE_KEY_ORDER);
    return {
      row: orderedRow,
      serialized: JSON.stringify(orderedRow),
    };
  });

  decorated.sort(
    (a, b) =>
      compareCodeUnits(a.row.id, b.row.id) ||
      compareCodeUnits(a.row.deletedAt, b.row.deletedAt) ||
      compareCodeUnits(a.row.reasonCode, b.row.reasonCode) ||
      compareCodeUnits(a.serialized, b.serialized)
  );

  return decorated.map((item) => item.row);
}

function resolveSidecarBase(relPosix, kind) {
  if (kind === 'meta') {
    if (/\.md\.meta$/i.test(relPosix)) {
      return relPosix.slice(0, -'.meta'.length);
    }
    if (/\.meta$/i.test(relPosix)) {
      return `${relPosix.slice(0, -'.meta'.length)}.md`;
    }
  } else if (kind === 'summary') {
    if (/\.md\.summary\.md$/i.test(relPosix)) {
      return relPosix.slice(0, -'.summary.md'.length);
    }
    if (/\.summary\.md$/i.test(relPosix)) {
      return `${relPosix.slice(0, -'.summary.md'.length)}.md`;
    }
  }
  return null;
}

function collectSidecarMaps(canonicalRoot, markdownPaths, fsImpl) {
  const mdSet = new Set(markdownPaths);
  const metaByEntry = new Map();
  const summaryByEntry = new Map();

  function walk(currentDir, relPrefix) {
    const rawNames = fsImpl.readdirSync(currentDir);
    const names = rawNames.map((entry) => (typeof entry === 'string' ? entry : entry.name));
    names.sort(compareCodeUnits);

    for (const name of names) {
      if (!name || name === '.' || name === '..') continue;
      if (name === '.git' || name === 'node_modules') continue;

      const absPath = path.join(currentDir, name);
      const relPosix = relPrefix ? `${relPrefix}/${name}` : name;
      const stat = fsImpl.lstatSync(absPath);

      if (stat.isSymbolicLink()) {
        throw new PackIndexError(`Symbolic link '${relPosix}' inside pack is strictly prohibited`, {
          code: 'KB_SYMLINK_REJECTED',
        });
      }
      if (stat.isDirectory() && relPrefix === '' && name === 'index') {
        continue;
      }
      if (stat.isDirectory()) {
        walk(absPath, relPosix);
        continue;
      }
      if (!stat.isFile()) continue;

      if (/\.meta$/i.test(name)) {
        assertSafeRegularFile(absPath, relPosix, canonicalRoot, fsImpl);
        const basePath = resolveSidecarBase(relPosix, 'meta');
        if (!basePath || !mdSet.has(basePath)) {
          throw new PackIndexError(
            `Orphan sidecar '${relPosix}' has no matching Markdown entry '${basePath ?? ''}'`,
            { code: 'KB_ORPHAN_SIDECAR' }
          );
        }
        if (metaByEntry.has(basePath)) {
          throw new PackIndexError(
            `Duplicate .meta sidecar for '${basePath}': '${metaByEntry.get(basePath)}' and '${relPosix}'`,
            { code: 'KB_SIDECAR_CONFLICT' }
          );
        }
        metaByEntry.set(basePath, relPosix);
      } else if (/\.summary\.md$/i.test(name)) {
        assertSafeRegularFile(absPath, relPosix, canonicalRoot, fsImpl);
        const basePath = resolveSidecarBase(relPosix, 'summary');
        if (!basePath || !mdSet.has(basePath)) {
          throw new PackIndexError(
            `Orphan sidecar '${relPosix}' has no matching Markdown entry '${basePath ?? ''}'`,
            { code: 'KB_ORPHAN_SIDECAR' }
          );
        }
        if (summaryByEntry.has(basePath)) {
          throw new PackIndexError(
            `Duplicate .summary.md sidecar for '${basePath}': '${summaryByEntry.get(basePath)}' and '${relPosix}'`,
            { code: 'KB_SIDECAR_CONFLICT' }
          );
        }
        summaryByEntry.set(basePath, relPosix);
      }
    }
  }

  walk(canonicalRoot, '');
  return { metaByEntry, summaryByEntry };
}

function atomicWriteBinary(destPath, buf, canonicalRoot, fsImpl) {
  const parentDir = path.dirname(destPath);
  try {
    const existingStat = fsImpl.lstatSync(destPath);
    if (existingStat.isSymbolicLink()) {
      throw new PackIndexError(`Refusing to overwrite symbolic link at '${destPath}'`, {
        code: 'KB_SYMLINK_REJECTED',
      });
    }
  } catch (err) {
    if (err instanceof PackIndexError) {
      throw err;
    }
    if (err && err.code !== 'ENOENT') {
      throw err;
    }
  }

  const realParent = fsImpl.realpathSync(parentDir);
  if (!isContainedInRoot(canonicalRoot, realParent)) {
    throw new PackIndexError(`Index target directory escapes pack root: ${parentDir}`, {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
    });
  }

  const baseName = path.basename(destPath);
  const nonce = crypto.randomBytes(6).toString('hex');
  const tmpPath = path.join(parentDir, `.tmp-${baseName}-${process.pid}-${nonce}`);

  try {
    fsImpl.writeFileSync(tmpPath, buf, { flag: 'wx' });
    fsImpl.renameSync(tmpPath, destPath);
  } catch (err) {
    try {
      fsImpl.unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup failure when temp file was never created
    }
    throw err;
  }
}

export function writeCompressedIndex(indexDir, serialized, canonicalRoot, fsImpl = fs) {
  const compressedFiles = {};
  for (const [kind, content] of Object.entries(serialized)) {
    const gzPath = path.join(indexDir, `${kind}.jsonl.gz`);
    const gzBuf = zlib.gzipSync(Buffer.from(content, 'utf8'), { level: 9 });
    atomicWriteBinary(gzPath, gzBuf, canonicalRoot, fsImpl);
    compressedFiles[kind] = gzPath;
  }
  return compressedFiles;
}

export function buildPackIndexes(packDir, opts = {}) {
  const fsImpl = opts.fs ?? fs;
  const canonicalRoot = resolveContainedPackRoot(packDir, fsImpl);

  const packManifestPath = path.join(canonicalRoot, ROOT_PACK_MANIFEST);
  try {
    fsImpl.lstatSync(packManifestPath);
  } catch (err) {
    throw new PackIndexError(`Missing required ${ROOT_PACK_MANIFEST} in ${packDir}`, {
      code: 'KB_PACK_MANIFEST_MISSING',
      cause: err,
    });
  }
  assertSafeRegularFile(packManifestPath, ROOT_PACK_MANIFEST, canonicalRoot, fsImpl);

  const packBuf = fsImpl.readFileSync(packManifestPath);
  let packManifest;
  try {
    packManifest = parseJsonObject(packBuf, { schema: 'pack' });
  } catch (err) {
    if (err?.code === 'KB_VALIDATION_ERROR') throw err;
    throw new PackIndexError(
      `${ROOT_PACK_MANIFEST} must contain a valid JSON object: ${err.message}`,
      { code: 'KB_PACK_MANIFEST_INVALID', cause: err }
    );
  }
  const packId = validatePackId(packManifest.packId);
  const packTrust = normalizeTrust(packManifest.trust);

  const markdownPaths = collectMarkdownFiles(canonicalRoot, { ...opts, fs: fsImpl });
  const { metaByEntry, summaryByEntry } = collectSidecarMaps(canonicalRoot, markdownPaths, fsImpl);

  const seenEntryIds = new Map();
  const entries = [];
  const hashes = [];
  const provenanceRows = [];
  const entryDocs = [];
  const categoryBuckets = new Map();
  const tagBuckets = new Map();
  const phraseBuckets = new Map();

  for (const relPath of markdownPaths) {
    const absFilePath = path.join(canonicalRoot, ...relPath.split('/'));
    assertSafeRegularFile(absFilePath, relPath, canonicalRoot, fsImpl);

    const fileBuf = fsImpl.readFileSync(absFilePath);
    const metaRelPath = metaByEntry.get(relPath);
    const summaryRelPath = summaryByEntry.get(relPath);
    const metaInput = metaRelPath
      ? fsImpl.readFileSync(path.join(canonicalRoot, ...metaRelPath.split('/')))
      : undefined;
    const summaryInput = summaryRelPath
      ? fsImpl.readFileSync(path.join(canonicalRoot, ...summaryRelPath.split('/')))
      : undefined;

    const doc = readEntryDocument(fileBuf, {
      packId,
      metaInput,
      summaryInput,
      relPath,
    });
    const { header } = doc;
    validateEntryId(packId, header.id);

    const bodyBytes =
      doc.metaMode === 'sidecar'
        ? fileBuf
        : (() => {
            const lfIdx = fileBuf.indexOf(0x0a);
            return lfIdx === -1 ? Buffer.alloc(0) : fileBuf.subarray(lfIdx + 1);
          })();
    if (
      header.provenance &&
      typeof header.provenance.versionScope === 'string' &&
      header.provenance.versionScope.startsWith('sha256:')
    ) {
      const expectedDigest = header.provenance.versionScope.slice('sha256:'.length);
      const actualDigest = computeClaimScopeDigest(header, bodyBytes);
      if (expectedDigest !== actualDigest) {
        throw new PackIndexError(
          `Claim-scope digest mismatch in '${relPath}' for '${header.id}'`,
          { code: 'KB_VERSION_SCOPE_MISMATCH' }
        );
      }
    }

    // Index-time validation of header kb:// link targets (strict grammar, zero I/O).
    if (opts.allowMalformedLinks !== true) {
      const headerTargets = [];
      if (Array.isArray(header.edges)) {
        for (const edge of header.edges) headerTargets.push(edge?.target);
      }
      if (Array.isArray(header.refs)) {
        for (const ref of header.refs) headerTargets.push(ref);
      }
      if (Array.isArray(header.supersedes)) {
        for (const sup of header.supersedes) headerTargets.push(sup);
      }
      for (const target of headerTargets) {
        try {
          parseKbUri(target);
        } catch (err) {
          throw new PackIndexError(
            `Invalid kb:// target '${String(target)}' in '${relPath}': ${err.message}`,
            { code: err?.code ?? KB_URI_MALFORMED, cause: err }
          );
        }
      }
    }

    if (seenEntryIds.has(header.id)) {
      throw new PackIndexError(
        `Duplicate entry id '${header.id}' across '${seenEntryIds.get(header.id)}' and '${relPath}'`,
        { code: 'KB_DUPLICATE_ENTRY_ID' }
      );
    }
    seenEntryIds.set(header.id, relPath);

    entryDocs.push({
      packId,
      path: relPath,
      entryId: header.id,
      header,
      text: fileBuf.toString('utf8'),
    });

    const sortedTags = [...new Set(header.tags)].sort(compareCodeUnits);
    const sortedPhrases = [...new Set(header.phrases)].sort(compareCodeUnits);

    const entrySha256 =
      doc.metaMode === 'sidecar'
        ? computeEntrySha256(doc.canonicalDoc)
        : computeEntrySha256(fileBuf);
    const indexEntry = {
      id: header.id,
      path: relPath,
      title: header.title,
      category: header.category,
      updatedAt: header.updatedAt,
      sha256: entrySha256,
      byteLength: fileBuf.byteLength,
    };
    if (header.status !== undefined) {
      indexEntry.status = header.status;
    }
    if (header.version !== undefined) {
      indexEntry.version = header.version;
    }

    entries.push(indexEntry);

    const summaryRange = computeSummaryRange(fileBuf);
    const hashRow = {
      id: header.id,
      sha256: entrySha256,
      byteLength: fileBuf.byteLength,
      headerBytes: doc.headerBytes,
      ...(summaryRange !== null ? { summaryRange } : {}),
    };
    hashes.push(hashRow);

    if (header.evidenceTier !== undefined && header.provenance !== undefined) {
      const provRow = {
        id: header.id,
        evidenceTier: header.evidenceTier,
        observedAt: header.provenance.observedAt,
        versionScope: header.provenance.versionScope,
        sourceTrust: header.provenance.sourceTrust,
        sourceRef: header.provenance.sourceRef,
        sha256: entrySha256,
      };
      if (Buffer.byteLength(JSON.stringify(provRow), 'utf8') > 512) {
        delete provRow.sourceRef;
      }
      if (Buffer.byteLength(JSON.stringify(provRow), 'utf8') > 512) {
        delete provRow.sha256;
      }
      provenanceRows.push(provRow);
    }

    if (!categoryBuckets.has(header.category)) {
      categoryBuckets.set(header.category, new Set());
    }
    categoryBuckets.get(header.category).add(header.id);

    for (const tag of sortedTags) {
      if (!tagBuckets.has(tag)) {
        tagBuckets.set(tag, new Set());
      }
      tagBuckets.get(tag).add(header.id);
    }

    for (const rawPhrase of header.phrases) {
      const normalizedPhrase = rawPhrase.trim().toLowerCase();
      if (normalizedPhrase.length === 0) {
        throw new PackIndexError(`Empty whitespace phrase in '${relPath}' is prohibited`, {
          code: 'KB_EMPTY_PHRASE',
        });
      }
      if (!phraseBuckets.has(normalizedPhrase)) {
        phraseBuckets.set(normalizedPhrase, new Set());
      }
      phraseBuckets.get(normalizedPhrase).add(header.id);
    }
  }

  if (opts.strictEntryCount === true && entries.length !== packManifest.entryCount) {
    throw new PackIndexError(
      `pack.json entryCount (${packManifest.entryCount}) does not match indexed Markdown files (${entries.length})`,
      { code: 'KB_ENTRY_COUNT_MISMATCH' }
    );
  }

  entries.sort((a, b) => compareCodeUnits(a.id, b.id));
  hashes.sort((a, b) => compareCodeUnits(a.id, b.id));
  provenanceRows.sort((a, b) => compareCodeUnits(a.id, b.id));

  const categories = [...categoryBuckets.keys()]
    .sort(compareCodeUnits)
    .map((category) => {
      const ids = [...categoryBuckets.get(category)].sort(compareCodeUnits);
      return {
        category,
        count: ids.length,
        ids,
      };
    });

  const tags = [...tagBuckets.keys()]
    .sort(compareCodeUnits)
    .map((tag) => {
      const ids = [...tagBuckets.get(tag)].sort(compareCodeUnits);
      return {
        tag,
        count: ids.length,
        ids,
      };
    });

  const phrases = [...phraseBuckets.keys()]
    .sort(compareCodeUnits)
    .map((phrase) => {
      const ids = [...phraseBuckets.get(phrase)].sort(compareCodeUnits);
      return {
        phrase,
        count: ids.length,
        ids,
      };
    });

  const repos = readAndSortAuthoredRepos(canonicalRoot, fsImpl);
  const tombstones = readAndSortAuthoredTombstones(canonicalRoot, packId, packTrust, fsImpl);
  const linkExtraction = collectLinksFromEntries(entryDocs);
  const links = linkExtraction.links;

  if (opts.strictLinks === true && linkExtraction.errors.length > 0) {
    const first = linkExtraction.errors[0];
    throw new PackIndexError(
      `Invalid kb:// link in '${first.file ?? packId}': ${first.message}`,
      { code: first.code ?? KB_URI_MALFORMED }
    );
  }
  const linkDiagnostics = linkExtraction.diagnostics.filter(
    (d) => d.code === KB_URI_UNRESOLVABLE_ID
  );

  const serialized = {
    entries: serializeJsonl(entries, { schema: 'indexEntry' }),
    hashes: serializeJsonl(hashes, { schema: 'hashRow' }),
    categories: serializeJsonl(categories, { schema: 'indexCategory' }),
    tags: serializeJsonl(tags, { schema: 'indexTag' }),
    phrases: serializeJsonl(phrases, { schema: 'indexPhrase' }),
    links: serializeLinks(links),
    provenance: serializeJsonl(provenanceRows, { schema: 'provenanceRow' }),
    repos: serializeJsonl(repos, { schema: 'repoEdge' }),
    tombstones: serializeJsonl(tombstones, { schema: 'tombstone' }),
  };

  const indexDir = path.join(canonicalRoot, 'index');
  const files = {
    entries: path.join(indexDir, 'entries.jsonl'),
    hashes: path.join(indexDir, 'hashes.jsonl'),
    categories: path.join(indexDir, 'categories.jsonl'),
    tags: path.join(indexDir, 'tags.jsonl'),
    phrases: path.join(indexDir, 'phrases.jsonl'),
    links: path.join(indexDir, 'links.jsonl'),
    provenance: path.join(indexDir, 'provenance.jsonl'),
    repos: path.join(indexDir, ROOT_REPOS_MANIFEST),
    tombstones: path.join(indexDir, ROOT_TOMBSTONES_MANIFEST),
  };

  const shouldWrite = opts.write !== false && opts.dryRun !== true;
  let compressedFiles = null;
  if (shouldWrite) {
    try {
      const idxStat = fsImpl.lstatSync(indexDir);
      if (idxStat.isSymbolicLink()) {
        throw new PackIndexError("Symbolic link 'index' directory inside pack is prohibited", {
          code: 'KB_SYMLINK_REJECTED',
        });
      }
      if (!idxStat.isDirectory()) {
        throw new PackIndexError("Pack 'index' path must be a directory", {
          code: 'KB_INVALID_INDEX_DIR',
        });
      }
    } catch (err) {
      if (err instanceof PackIndexError) {
        throw err;
      }
      if (err && err.code === 'ENOENT') {
        fsImpl.mkdirSync(indexDir, { recursive: true });
      } else {
        throw err;
      }
    }

    const realIndexDir = fsImpl.realpathSync(indexDir);
    if (!isContainedInRoot(canonicalRoot, realIndexDir)) {
      throw new PackIndexError("Pack 'index' directory escapes pack root containment", {
        code: 'KB_PATH_CONTAINMENT_VIOLATION',
      });
    }

    atomicWriteUtf8Lf(files.entries, serialized.entries, canonicalRoot, fsImpl);
    atomicWriteUtf8Lf(files.hashes, serialized.hashes, canonicalRoot, fsImpl);
    atomicWriteUtf8Lf(files.categories, serialized.categories, canonicalRoot, fsImpl);
    atomicWriteUtf8Lf(files.tags, serialized.tags, canonicalRoot, fsImpl);
    atomicWriteUtf8Lf(files.phrases, serialized.phrases, canonicalRoot, fsImpl);
    atomicWriteUtf8Lf(files.links, serialized.links, canonicalRoot, fsImpl);
    atomicWriteUtf8Lf(files.provenance, serialized.provenance, canonicalRoot, fsImpl);
    atomicWriteUtf8Lf(files.repos, serialized.repos, canonicalRoot, fsImpl);
    atomicWriteUtf8Lf(files.tombstones, serialized.tombstones, canonicalRoot, fsImpl);

    if (opts.emitCompressedIndex === true || opts.writeCompressedIndex === true) {
      compressedFiles = writeCompressedIndex(indexDir, serialized, canonicalRoot, fsImpl);
    }
  }

  return {
    pack: packManifest,
    indexDir,
    files,
    ...(compressedFiles !== null ? { compressedFiles } : {}),
    entries,
    hashes,
    categories,
    tags,
    phrases,
    links,
    provenance: provenanceRows,
    linkErrors: linkExtraction.errors,
    linkDiagnostics,
    repos,
    tombstones,
    serialized,
  };
}

export function verifyPackIndexes(packDir, opts = {}) {
  const fsImpl = opts.fs ?? fs;
  const expected = buildPackIndexes(packDir, { ...opts, write: false });
  const mismatches = [];

  for (const [kind, filePath] of Object.entries(expected.files)) {
    let actualStat;
    try {
      actualStat = fsImpl.lstatSync(filePath);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        mismatches.push({ kind, filePath, reason: 'missing' });
        continue;
      }
      throw err;
    }

    if (actualStat.isSymbolicLink()) {
      mismatches.push({ kind, filePath, reason: 'symlink_rejected' });
      continue;
    }

    const actualBuf = fsImpl.readFileSync(filePath);
    const expectedBuf = Buffer.from(expected.serialized[kind], 'utf8');
    if (!actualBuf.equals(expectedBuf)) {
      mismatches.push({
        kind,
        filePath,
        reason: 'content_mismatch',
        expectedSha256: computeEntrySha256(expectedBuf),
        actualSha256: computeEntrySha256(actualBuf),
      });
    }
  }

  return {
    ok: mismatches.length === 0,
    mismatches,
    expected,
  };
}
