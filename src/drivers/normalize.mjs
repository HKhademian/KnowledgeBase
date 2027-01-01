import crypto from 'node:crypto';
import { resolveAuth, tlsOptions } from '../core/constants.mjs';
import { serializeLine1Header } from '../core/header.mjs';
import { serializeJsonl } from '../core/jsonl.mjs';
import {
  BACKEND_TRANSPORT_MAP,
  INDEX_ENTRY_SCHEMA,
  REPO_EDGE_SCHEMA,
  TOMBSTONE_SCHEMA,
  assertValidSchema,
  reasonCodeFor,
} from '../core/schemas.mjs';
import { computeHeaderBytes, computeSummaryRange } from '../pack/byte-range.mjs';
import { canonicalizeRepoUri } from '../pack/discovery.mjs';
import {
  canTombstone,
  effectiveTrust,
  normalizeTrust,
  validateEntryId,
  validatePackId,
} from '../pack/trust.mjs';
import { isPlainObject } from '../storage/contract.mjs';
import { WINDOWS_RESERVED_DEVICE_RE } from '../storage/path-safety.mjs';

export const INDEX_KINDS = Object.freeze([
  'entries',
  'hashes',
  'repos',
  'categories',
  'tags',
  'phrases',
  'tombstones',
]);

export const INDEX_KIND_SCHEMAS = Object.freeze(
  Object.assign(Object.create(null), {
    entries: 'indexEntry',
    hashes: 'hashRow',
    repos: 'repoEdge',
    categories: 'indexCategory',
    tags: 'indexTag',
    phrases: 'indexPhrase',
    tombstones: 'tombstone',
  })
);

const PROTOTYPE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const ENCODED_TRAVERSAL_RE = /%00|%2f|%5c|(?:^|\/)(?:\.|%2e){1,2}(?:\/|$)/i;
const REPO_EDGE_KEY_ORDER = Object.freeze(Object.keys(REPO_EDGE_SCHEMA.properties));
const TOMBSTONE_KEY_ORDER = Object.freeze(Object.keys(TOMBSTONE_SCHEMA.properties));
const INDEX_ENTRY_ALLOWED_KEYS = new Set(Object.keys(INDEX_ENTRY_SCHEMA.properties));

export class DriverError extends Error {
  constructor(
    message,
    { code = 'KB_DRIVER_ERROR', statusCode = 500, details = undefined, cause = undefined } = {}
  ) {
    super(message, cause ? { cause } : undefined);
    this.name = 'DriverError';
    this.code = code;
    this.statusCode = statusCode;
    if (details !== undefined) {
      this.details = details;
    }
  }
}

export function compareCodeUnits(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function assertValidIndexKind(kind) {
  if (typeof kind !== 'string' || !Object.prototype.hasOwnProperty.call(INDEX_KIND_SCHEMAS, kind)) {
    throw new DriverError(
      `Invalid index kind '${String(kind)}'; expected one of: ${INDEX_KINDS.join(', ')}`,
      { code: 'KB_INVALID_INDEX_KIND', statusCode: 400 }
    );
  }
  return kind;
}

function segmentStem(seg) {
  const trimmed = seg.replace(/[. ]+$/, '');
  const dotIndex = trimmed.indexOf('.');
  return dotIndex === -1 ? trimmed : trimmed.slice(0, dotIndex);
}

export function assertSafeRelativePosixPath(relPath, label = 'path') {
  if (typeof relPath !== 'string' || relPath.length === 0 || relPath.length > 1024) {
    throw new DriverError(`${label} must be a non-empty string`, {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
      statusCode: 400,
    });
  }
  if (
    relPath.includes('\0') ||
    relPath.includes('\\') ||
    relPath.startsWith('/') ||
    relPath.endsWith('/') ||
    relPath.includes('//') ||
    /^[A-Za-z]:/.test(relPath) ||
    ENCODED_TRAVERSAL_RE.test(relPath)
  ) {
    throw new DriverError(`Unsafe relative path in ${label}: '${relPath}'`, {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
      statusCode: 400,
    });
  }

  const segments = relPath.split('/');
  for (const seg of segments) {
    if (seg.length === 0 || seg === '.' || seg === '..') {
      throw new DriverError(`Traversal segment prohibited in ${label}: '${relPath}'`, {
        code: 'KB_PATH_CONTAINMENT_VIOLATION',
        statusCode: 400,
      });
    }
    if (seg.endsWith('.') || seg.endsWith(' ')) {
      throw new DriverError(`Trailing dot or space prohibited in ${label}: '${relPath}'`, {
        code: 'KB_PATH_CONTAINMENT_VIOLATION',
        statusCode: 400,
      });
    }
    if (WINDOWS_RESERVED_DEVICE_RE.test(segmentStem(seg))) {
      throw new DriverError(`Reserved Windows device name prohibited in ${label}: '${relPath}'`, {
        code: 'KB_PATH_CONTAINMENT_VIOLATION',
        statusCode: 400,
      });
    }
  }
  return relPath;
}

export function assertNoPrototypeKeys(value, pointer = '$', seen = new Set()) {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (seen.has(value)) {
    throw new DriverError(`Circular object reference at ${pointer}`, {
      code: 'KB_INVALID_PAYLOAD',
      statusCode: 400,
    });
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i += 1) {
        assertNoPrototypeKeys(value[i], `${pointer}[${i}]`, seen);
      }
      return value;
    }

    if (!isPlainObject(value)) {
      throw new DriverError(`Non-plain object at ${pointer} is prohibited`, {
        code: 'KB_INVALID_PAYLOAD',
        statusCode: 400,
      });
    }

    for (const key of Object.getOwnPropertyNames(value)) {
      if (PROTOTYPE_KEYS.has(key)) {
        throw new DriverError(`Prohibited prototype key '${key}' at ${pointer}`, {
          code: 'KB_PROTOTYPE_KEY_REJECTED',
          statusCode: 400,
        });
      }
      assertNoPrototypeKeys(value[key], `${pointer}.${key}`, seen);
    }
    return value;
  } finally {
    seen.delete(value);
  }
}

export function validateSourceConfig(source, { expectedBackend, allowedTransports } = {}) {
  if (!isPlainObject(source)) {
    throw new DriverError('Source configuration must be a plain object', {
      code: 'KB_INVALID_SOURCE',
      statusCode: 400,
    });
  }
  assertNoPrototypeKeys(source, 'source');

  const transport = source.transport;
  if (typeof transport !== 'string' || !allowedTransports.includes(transport)) {
    throw new DriverError(
      `Unsupported transport '${String(transport)}' for ${expectedBackend} driver; expected one of: ${allowedTransports.join(', ')}`,
      { code: 'KB_INVALID_TRANSPORT', statusCode: 400 }
    );
  }

  const backend = source.backend ?? expectedBackend;
  if (backend !== expectedBackend) {
    throw new DriverError(
      `Incompatible backend '${String(backend)}' for transport '${transport}' (expected '${expectedBackend}')`,
      { code: 'KB_INVALID_SOURCE', statusCode: 400 }
    );
  }

  const mappedTransports = BACKEND_TRANSPORT_MAP[backend];
  if (!mappedTransports || !mappedTransports.includes(transport)) {
    throw new DriverError(
      `Transport '${transport}' does not belong to backend family '${backend}'`,
      { code: 'KB_INVALID_TRANSPORT', statusCode: 400 }
    );
  }

  if (
    typeof source.uri !== 'string' ||
    source.uri.trim().length === 0 ||
    /[\0\r\n]/.test(source.uri)
  ) {
    throw new DriverError('source.uri must be a non-empty string without control characters', {
      code: 'KB_INVALID_SOURCE',
      statusCode: 400,
    });
  }

  const trust = source.trust !== undefined ? normalizeTrust(source.trust) : 'local';
  const mode = source.mode ?? 'ro';
  if (mode !== 'ro' && mode !== 'rw') {
    throw new DriverError(`Invalid source.mode '${String(mode)}'; expected 'ro' or 'rw'`, {
      code: 'KB_INVALID_SOURCE',
      statusCode: 400,
    });
  }

  if (source.packId !== undefined) {
    validatePackId(source.packId);
  }

  if (source.authRef !== undefined && source.authRef !== null) {
    if (
      typeof source.authRef !== 'string' ||
      source.authRef.trim().length === 0 ||
      /[\0\r\n\s]/.test(source.authRef)
    ) {
      throw new DriverError('source.authRef must be an opaque non-empty identifier without whitespace', {
        code: 'KB_INVALID_SOURCE',
        statusCode: 400,
      });
    }
  }

  if (source.pinnedRef !== undefined && source.pinnedRef !== null) {
    if (
      typeof source.pinnedRef !== 'string' ||
      source.pinnedRef.trim().length === 0 ||
      source.pinnedRef.startsWith('-') ||
      /[\0\r\n\s]/.test(source.pinnedRef)
    ) {
      throw new DriverError('source.pinnedRef must be a valid ref string without leading - or whitespace', {
        code: 'KB_INVALID_SOURCE',
        statusCode: 400,
      });
    }
  }

  const timeoutMs = source.timeoutMs ?? 15_000;
  if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 300_000) {
    throw new DriverError('source.timeoutMs must be an integer between 100 and 300000', {
      code: 'KB_INVALID_SOURCE',
      statusCode: 400,
    });
  }

  return Object.freeze({
    id: typeof source.id === 'string' && source.id.length > 0 ? source.id : undefined,
    backend,
    transport,
    uri: source.uri,
    trust,
    mode,
    enabled: source.enabled !== false,
    packId: source.packId,
    pinnedRef: source.pinnedRef ?? null,
    authRef: source.authRef ?? null,
    originAllowlist: Array.isArray(source.originAllowlist)
      ? Object.freeze([...source.originAllowlist])
      : undefined,
    timeoutMs,
  });
}

export function computeHeadEtag(sourceKey, activeSha, packJson) {
  const hash = crypto
    .createHash('sha256')
    .update(`${sourceKey}\n${activeSha}\n${JSON.stringify(packJson ?? {})}`, 'utf8')
    .digest('hex')
    .slice(0, 24);
  return `"sha256-${hash}"`;
}

export function computeContentSha256(parts) {
  const hash = crypto.createHash('sha256');
  for (const part of parts) {
    hash.update(typeof part === 'string' ? Buffer.from(part, 'utf8') : part);
    hash.update('\0');
  }
  return hash.digest('hex');
}

export function normalizeRepoHead(rawHead, defaults = {}) {
  if (!isPlainObject(rawHead)) {
    throw new DriverError('Repo head payload must be a plain object', {
      code: 'KB_INVALID_HEAD',
      statusCode: 500,
    });
  }

  const rawPackJson = rawHead.packJson ?? defaults.packJson ?? null;
  let packJson = null;
  if (rawPackJson !== null && rawPackJson !== undefined) {
    if (!isPlainObject(rawPackJson)) {
      throw new DriverError('RepoHead.packJson must be a plain object', {
        code: 'KB_INVALID_HEAD',
        statusCode: 500,
      });
    }
    assertValidSchema('pack', rawPackJson);
    packJson = structuredClone(rawPackJson);
  }

  const packId = validatePackId(rawHead.packId ?? packJson?.packId ?? defaults.packId);
  if (rawHead.sourceKey !== undefined && typeof rawHead.sourceKey !== 'string') {
    throw new DriverError('RepoHead.sourceKey must be a string', {
      code: 'KB_INVALID_HEAD',
      statusCode: 500,
    });
  }
  const sourceKey = rawHead.sourceKey ?? defaults.sourceKey ?? packId;
  if (typeof sourceKey !== 'string' || sourceKey.trim().length === 0 || sourceKey.includes('\0')) {
    throw new DriverError('RepoHead.sourceKey must be a non-empty safe string', {
      code: 'KB_INVALID_HEAD',
      statusCode: 500,
    });
  }

  if (rawHead.activeSha !== undefined && typeof rawHead.activeSha !== 'string') {
    throw new DriverError('RepoHead.activeSha must be a string', {
      code: 'KB_INVALID_HEAD',
      statusCode: 500,
    });
  }
  const activeSha = rawHead.activeSha ?? defaults.activeSha ?? '';
  if (typeof activeSha !== 'string' || activeSha.trim().length === 0 || activeSha.includes('\0')) {
    throw new DriverError('RepoHead.activeSha must be a non-empty safe string', {
      code: 'KB_INVALID_HEAD',
      statusCode: 500,
    });
  }

  const rawTrust = rawHead.trust ?? packJson?.trust ?? defaults.trust ?? 'local';
  const trust =
    defaults.sourceTrust !== undefined
      ? effectiveTrust(defaults.sourceTrust, rawTrust)
      : normalizeTrust(rawTrust);

  if (rawHead.updatedAt !== undefined && typeof rawHead.updatedAt !== 'string') {
    throw new DriverError('RepoHead.updatedAt must be a string', {
      code: 'KB_INVALID_HEAD',
      statusCode: 500,
    });
  }
  const updatedAt =
    rawHead.updatedAt ?? packJson?.updatedAt ?? defaults.updatedAt ?? new Date(0).toISOString();
  if (typeof updatedAt !== 'string' || updatedAt.trim().length === 0 || updatedAt.includes('\0')) {
    throw new DriverError('RepoHead.updatedAt must be a non-empty safe string', {
      code: 'KB_INVALID_HEAD',
      statusCode: 500,
    });
  }
  const etag =
    typeof rawHead.etag === 'string' && rawHead.etag.length > 0
      ? rawHead.etag
      : computeHeadEtag(sourceKey, activeSha, packJson);

  const normalized = {
    sourceKey,
    packId,
    activeSha,
    trust,
    etag,
    updatedAt,
  };
  if (packJson !== null) {
    normalized.packJson = packJson;
  }
  return normalized;
}

export function normalizeEntryMeta(rawMeta, packId) {
  if (!isPlainObject(rawMeta)) {
    throw new DriverError('Entry metadata must be a plain object', {
      code: 'KB_INVALID_ENTRY',
      statusCode: 500,
    });
  }

  const id = rawMeta.id;
  if (typeof id !== 'string' || id.length === 0) {
    throw new DriverError('Entry metadata missing required string id', {
      code: 'KB_INVALID_ENTRY',
      statusCode: 500,
    });
  }

  const resolvedPackId =
    packId !== undefined ? validatePackId(packId) : validatePackId(id.slice(0, id.indexOf('/')));
  validateEntryId(resolvedPackId, id);

  const tags = Array.isArray(rawMeta.tags)
    ? [...new Set(rawMeta.tags.map((t) => String(t)))].sort(compareCodeUnits)
    : [];
  const phrases = Array.isArray(rawMeta.phrases)
    ? [...new Set(rawMeta.phrases.map((p) => String(p)))].sort(compareCodeUnits)
    : [];

  const meta = {
    id,
    title: typeof rawMeta.title === 'string' ? rawMeta.title : '',
    category: typeof rawMeta.category === 'string' ? rawMeta.category : '',
    tags,
    phrases,
    updatedAt: typeof rawMeta.updatedAt === 'string' ? rawMeta.updatedAt : '',
  };

  if (typeof rawMeta.path === 'string' && rawMeta.path.length > 0) {
    meta.path = rawMeta.path;
  }
  if (typeof rawMeta.sha256 === 'string' && rawMeta.sha256.length > 0) {
    meta.sha256 = rawMeta.sha256;
  }
  if (Number.isInteger(rawMeta.byteLength) && rawMeta.byteLength >= 0) {
    meta.byteLength = rawMeta.byteLength;
  }
  if (typeof rawMeta.status === 'string') {
    meta.status = rawMeta.status;
  }
  if (typeof rawMeta.version === 'string') {
    meta.version = rawMeta.version;
  }
  if (Array.isArray(rawMeta.aliases)) {
    meta.aliases = [...new Set(rawMeta.aliases.map((a) => String(a)))].sort(compareCodeUnits);
  }

  return meta;
}

export function normalizeEntryRecord(rawEntry, opts = {}) {
  if (!isPlainObject(rawEntry)) {
    throw new DriverError('Entry record must be a plain object', {
      code: 'KB_INVALID_ENTRY',
      statusCode: 500,
    });
  }

  const includeBody = opts.includeBody === true;
  const baseMeta = isPlainObject(rawEntry.meta) ? rawEntry.meta : rawEntry;
  const id = rawEntry.id ?? rawEntry.entryId ?? baseMeta.id;
  if (typeof id !== 'string' || id.length === 0) {
    throw new DriverError('Entry record missing required string id', {
      code: 'KB_INVALID_ENTRY',
      statusCode: 500,
    });
  }

  const derivedPackId = id.includes('/') ? id.slice(0, id.indexOf('/')) : '';
  const packId = validatePackId(opts.packId ?? rawEntry.packId ?? derivedPackId);
  validateEntryId(packId, id);

  const meta = normalizeEntryMeta({ ...baseMeta, id }, packId);
  const rawTrust =
    opts.trust ??
    rawEntry.effectiveTrust ??
    rawEntry.trust ??
    baseMeta.effectiveTrust ??
    baseMeta.trust ??
    'local';
  const trust = normalizeTrust(rawTrust);
  const sourceId = String(opts.sourceId ?? rawEntry.sourceId ?? packId);
  const tombstoned =
    opts.tombstoned !== undefined ? Boolean(opts.tombstoned) : rawEntry.tombstoned === true;

  const normalized = {
    id,
    packId,
    sourceId,
    trust,
    effectiveTrust: trust,
    meta,
    tombstoned,
  };

  if (includeBody) {
    const rawBody =
      opts.bodyMd !== undefined
        ? opts.bodyMd
        : rawEntry.bodyMd !== undefined
          ? rawEntry.bodyMd
          : baseMeta.bodyMd;
    normalized.bodyMd = typeof rawBody === 'string' ? rawBody : '';
  }

  return normalized;
}

export function normalizeQueryResult(rawResult, opts = {}) {
  if (!isPlainObject(rawResult) || !Array.isArray(rawResult.entries)) {
    throw new DriverError('Query result must be a plain object with an entries array', {
      code: 'KB_INVALID_QUERY_RESULT',
      statusCode: 500,
    });
  }

  const includeBody = opts.includeBody === true;
  const includeTombstoned = opts.includeTombstoned === true;

  const entries = rawResult.entries.map((entry) => {
    const packId = validatePackId(opts.packId ?? entry.packId ?? entry.id.slice(0, entry.id.indexOf('/')));
    const meta = normalizeEntryMeta(entry, packId);
    const trust = normalizeTrust(opts.trust ?? entry.effectiveTrust ?? entry.trust ?? 'local');
    const sourceId = String(opts.sourceId ?? entry.sourceId ?? packId);

    const projected = {
      id: meta.id,
      packId,
      sourceId,
      trust,
      effectiveTrust: trust,
      title: meta.title,
      category: meta.category,
      tags: [...meta.tags],
      phrases: [...meta.phrases],
      updatedAt: meta.updatedAt,
    };

    if (meta.path !== undefined) projected.path = meta.path;
    if (meta.sha256 !== undefined) projected.sha256 = meta.sha256;
    if (meta.byteLength !== undefined) projected.byteLength = meta.byteLength;
    if (meta.status !== undefined) projected.status = meta.status;
    if (meta.version !== undefined) projected.version = meta.version;
    if (meta.aliases !== undefined) projected.aliases = [...meta.aliases];
    if (includeTombstoned) projected.tombstoned = entry.tombstoned === true;

    if (includeBody) {
      projected.bodyMd = typeof entry.bodyMd === 'string' ? entry.bodyMd : '';
    }

    return projected;
  });

  return {
    entries,
    total: Number.isInteger(rawResult.total) ? rawResult.total : entries.length,
    offset: Number.isInteger(rawResult.offset) ? rawResult.offset : 0,
    limit:
      rawResult.limit === null || rawResult.limit === undefined
        ? null
        : Number(rawResult.limit),
    hasMore: Boolean(rawResult.hasMore),
  };
}

export async function resolveDriverAuthAndTls(source, opts = {}) {
  const resolveAuthFn =
    typeof opts.resolveAuthFn === 'function' ? opts.resolveAuthFn : resolveAuth;
  const tlsOptionsFn = typeof opts.tlsOptions === 'function' ? opts.tlsOptions : tlsOptions;

  const tls = opts.tls
    ? tlsOptionsFn(opts.tls)
    : opts.caFile
      ? tlsOptionsFn({ caFile: opts.caFile, env: opts.env })
      : tlsOptionsFn({ env: opts.env });

  if (!source?.authRef) {
    return {
      auth: { ok: false, token: null, reason: 'no_auth_ref' },
      token: null,
      tls,
    };
  }

  const authCtx =
    typeof opts.resolveAuth === 'function'
      ? { resolveAuth: opts.resolveAuth }
      : isPlainObject(opts.authContext)
        ? opts.authContext
        : undefined;

  const auth = await resolveAuthFn(source.authRef, authCtx);
  if (!auth?.ok || typeof auth.token !== 'string' || auth.token.length === 0) {
    if (opts.failOnMissingAuth !== false) {
      throw new DriverError(
        `Failed to resolve credential for authRef '${source.authRef}': ${auth?.reason ?? 'not_found'}`,
        {
          code: 'KB_AUTH_RESOLUTION_FAILED',
          statusCode: 401,
        }
      );
    }
    return {
      auth: auth ?? { ok: false, token: null, reason: 'not_found' },
      token: null,
      tls,
    };
  }

  return {
    auth,
    token: auth.token,
    tls,
  };
}

function canonicalizeKeyOrder(record, keyOrder) {
  const ordered = {};
  for (const key of keyOrder) {
    if (Object.prototype.hasOwnProperty.call(record, key) && record[key] !== undefined) {
      ordered[key] = record[key];
    }
  }
  return ordered;
}

export function joinEntryRollups(entryRows = [], tagRows = [], phraseRows = []) {
  const tagsById = new Map();
  const phrasesById = new Map();
  for (const row of tagRows) {
    if (!isPlainObject(row) || typeof row.tag !== 'string' || !Array.isArray(row.ids)) continue;
    for (const id of row.ids) {
      if (!tagsById.has(id)) tagsById.set(id, []);
      tagsById.get(id).push(row.tag);
    }
  }
  for (const row of phraseRows) {
    if (!isPlainObject(row) || typeof row.phrase !== 'string' || !Array.isArray(row.ids)) continue;
    for (const id of row.ids) {
      if (!phrasesById.has(id)) phrasesById.set(id, []);
      phrasesById.get(id).push(row.phrase);
    }
  }
  return entryRows.map((row) => {
    const tags = [...new Set(tagsById.get(row.id) ?? [])].sort(compareCodeUnits);
    const phrases = [...new Set(phrasesById.get(row.id) ?? [])].sort(compareCodeUnits);
    return { ...row, tags, phrases };
  });
}

export function computePackIndexProjections(
  packId,
  packTrust,
  entryRows = [],
  edges = [],
  explicitTombstones = []
) {
  validatePackId(packId);
  const normTrust = normalizeTrust(packTrust);

  const entries = [];
  const hashes = [];
  const categoryBuckets = new Map();
  const tagBuckets = new Map();
  const phraseBuckets = new Map();
  const tombstoneMap = new Map();

  for (const row of entryRows) {
    const rawMeta = isPlainObject(row.meta) ? row.meta : row;
    const entryId = row.entryId ?? rawMeta.id;
    validateEntryId(packId, entryId);

    if (row.tombstoned === true) {
      const rawReasonText =
        typeof rawMeta.tombstoneReason === 'string'
          ? rawMeta.tombstoneReason
          : typeof rawMeta.reasonCode === 'string'
            ? rawMeta.reasonCode
            : 'withdrawn';
      const tsRecord = {
        id: entryId,
        reasonCode: reasonCodeFor(rawReasonText),
        deletedAt:
          typeof rawMeta.deletedAt === 'string' && rawMeta.deletedAt.length > 0
            ? rawMeta.deletedAt
            : typeof rawMeta.updatedAt === 'string' && rawMeta.updatedAt.length > 0
              ? rawMeta.updatedAt
              : new Date(0).toISOString(),
        emitterPackId: packId,
      };
      if (typeof rawMeta.replacedBy === 'string' && rawMeta.replacedBy.length > 0) {
        tsRecord.replacedBy = rawMeta.replacedBy;
      }
      if (typeof rawMeta.targetTrust === 'string' && rawMeta.targetTrust.length > 0) {
        tsRecord.targetTrust = normalizeTrust(rawMeta.targetTrust);
      }
      const targetTrust = tsRecord.targetTrust ?? normTrust;
      if (canTombstone(packId, normTrust, tsRecord.id, targetTrust)) {
        tombstoneMap.set(tsRecord.id, canonicalizeKeyOrder(tsRecord, TOMBSTONE_KEY_ORDER));
      }
      continue;
    }

    const cleanMeta = normalizeEntryMeta({ ...rawMeta, id: entryId }, packId);
    const slug = entryId.slice(packId.length + 1);
    const indexEntry = {
      id: cleanMeta.id,
      path: cleanMeta.path ?? `${slug}.md`,
      title: cleanMeta.title,
      category: cleanMeta.category,
      updatedAt: cleanMeta.updatedAt,
    };
    for (const optKey of ['sha256', 'byteLength', 'status', 'version']) {
      if (cleanMeta[optKey] !== undefined && INDEX_ENTRY_ALLOWED_KEYS.has(optKey)) {
        indexEntry[optKey] = cleanMeta[optKey];
      }
    }
    assertValidSchema('indexEntry', indexEntry);
    entries.push(indexEntry);

    const headerCandidate = {
      id: cleanMeta.id,
      title: cleanMeta.title,
      category: cleanMeta.category,
      tags: cleanMeta.tags,
      phrases: cleanMeta.phrases,
      updatedAt: cleanMeta.updatedAt,
      ...(cleanMeta.status !== undefined ? { status: cleanMeta.status } : {}),
      ...(cleanMeta.version !== undefined ? { version: cleanMeta.version } : {}),
      ...(cleanMeta.aliases !== undefined ? { aliases: cleanMeta.aliases } : {}),
      ...(rawMeta.evidenceTier !== undefined ? { evidenceTier: rawMeta.evidenceTier } : {}),
      ...(rawMeta.provenance !== undefined ? { provenance: rawMeta.provenance } : {}),
    };

    let hashSha256 = cleanMeta.sha256;
    let hashByteLength = cleanMeta.byteLength;
    let hashHeaderBytes = Number.isInteger(rawMeta.headerBytes) ? rawMeta.headerBytes : undefined;
    let hashSummaryRange =
      Array.isArray(rawMeta.summaryRange) && rawMeta.summaryRange.length === 2
        ? rawMeta.summaryRange
        : null;

    if (typeof row.bodyMd === 'string') {
      const canonicalDoc = serializeLine1Header(headerCandidate, row.bodyMd, {
        packId,
        strictBody: false,
      });
      const canonicalBuf = Buffer.from(canonicalDoc, 'utf8');
      if (!hashSha256) {
        hashSha256 = crypto.createHash('sha256').update(canonicalBuf).digest('hex');
      }
      if (!Number.isInteger(hashHeaderBytes)) {
        hashHeaderBytes = computeHeaderBytes(canonicalBuf);
      }
      if (!Number.isInteger(hashByteLength) || hashByteLength < hashHeaderBytes) {
        hashByteLength = canonicalBuf.byteLength;
      }
      if (hashSummaryRange === null) {
        const candidateRange = computeSummaryRange(canonicalBuf);
        if (candidateRange !== null && candidateRange[1] <= hashByteLength) {
          hashSummaryRange = candidateRange;
        }
      }
    } else {
      const headerOnlyDoc = serializeLine1Header(headerCandidate, '', {
        packId,
        strictBody: false,
      });
      const headerOnlyBuf = Buffer.from(headerOnlyDoc, 'utf8');
      if (!hashSha256) {
        hashSha256 = crypto.createHash('sha256').update(headerOnlyBuf).digest('hex');
      }
      if (!Number.isInteger(hashHeaderBytes)) {
        hashHeaderBytes = computeHeaderBytes(headerOnlyBuf);
      }
      if (!Number.isInteger(hashByteLength) || hashByteLength < hashHeaderBytes) {
        hashByteLength = hashHeaderBytes;
      }
      if (hashSummaryRange !== null && hashSummaryRange[1] > hashByteLength) {
        hashSummaryRange = null;
      }
    }

    const hashRow = {
      id: cleanMeta.id,
      sha256: hashSha256,
      byteLength: hashByteLength,
      headerBytes: hashHeaderBytes,
      ...(hashSummaryRange !== null ? { summaryRange: hashSummaryRange } : {}),
    };
    assertValidSchema('hashRow', hashRow);
    hashes.push(hashRow);

    if (!categoryBuckets.has(cleanMeta.category)) {
      categoryBuckets.set(cleanMeta.category, new Set());
    }
    categoryBuckets.get(cleanMeta.category).add(cleanMeta.id);

    for (const tag of cleanMeta.tags) {
      if (!tagBuckets.has(tag)) {
        tagBuckets.set(tag, new Set());
      }
      tagBuckets.get(tag).add(cleanMeta.id);
    }

    for (const rawPhrase of cleanMeta.phrases) {
      const normalizedPhrase = rawPhrase.trim().toLowerCase();
      if (normalizedPhrase.length === 0) continue;
      if (!phraseBuckets.has(normalizedPhrase)) {
        phraseBuckets.set(normalizedPhrase, new Set());
      }
      phraseBuckets.get(normalizedPhrase).add(cleanMeta.id);
    }
  }

  for (const ts of explicitTombstones) {
    if (!isPlainObject(ts) || typeof ts.id !== 'string') continue;
    const targetTrust = ts.targetTrust ? normalizeTrust(ts.targetTrust) : normTrust;
    if (!canTombstone(packId, normTrust, ts.id, targetTrust)) continue;
    const ordered = canonicalizeKeyOrder(ts, TOMBSTONE_KEY_ORDER);
    assertValidSchema('tombstone', ordered);
    tombstoneMap.set(ordered.id, ordered);
  }

  entries.sort((a, b) => compareCodeUnits(a.id, b.id));
  hashes.sort((a, b) => compareCodeUnits(a.id, b.id));

  const categories = [...categoryBuckets.keys()].sort(compareCodeUnits).map((category) => {
    const ids = [...categoryBuckets.get(category)].sort(compareCodeUnits);
    return { category, count: ids.length, ids };
  });

  const tags = [...tagBuckets.keys()].sort(compareCodeUnits).map((tag) => {
    const ids = [...tagBuckets.get(tag)].sort(compareCodeUnits);
    return { tag, count: ids.length, ids };
  });

  const phrases = [...phraseBuckets.keys()].sort(compareCodeUnits).map((phrase) => {
    const ids = [...phraseBuckets.get(phrase)].sort(compareCodeUnits);
    return { phrase, count: ids.length, ids };
  });

  const reposDecorated = edges.map((edge) => {
    const row = canonicalizeKeyOrder(
      {
        uri: edge.childUri ?? edge.uri,
        trust: normalizeTrust(edge.declaredTrust ?? edge.trust),
        ...(edge.packId !== undefined ? { packId: edge.packId } : {}),
        ...(edge.label !== undefined ? { label: edge.label } : {}),
        ...(edge.transport !== undefined ? { transport: edge.transport } : {}),
        ...(edge.pinnedRef !== undefined ? { pinnedRef: edge.pinnedRef } : {}),
        ...(edge.authRef !== undefined ? { authRef: edge.authRef } : {}),
        ...(edge.enabled !== undefined ? { enabled: edge.enabled } : {}),
      },
      REPO_EDGE_KEY_ORDER
    );
    assertValidSchema('repoEdge', row);
    let canonicalUri = row.uri;
    try {
      canonicalUri = canonicalizeRepoUri(row.uri);
    } catch {
      canonicalUri = row.uri;
    }
    return { canonicalUri, row, serialized: JSON.stringify(row) };
  });
  reposDecorated.sort(
    (a, b) =>
      compareCodeUnits(a.canonicalUri, b.canonicalUri) ||
      compareCodeUnits(a.row.trust, b.row.trust) ||
      compareCodeUnits(a.row.uri, b.row.uri) ||
      compareCodeUnits(a.serialized, b.serialized)
  );
  const repos = reposDecorated.map((item) => item.row);

  const tombstones = [...tombstoneMap.values()].sort(
    (a, b) =>
      compareCodeUnits(a.id, b.id) ||
      compareCodeUnits(a.deletedAt, b.deletedAt) ||
      compareCodeUnits(a.reasonCode, b.reasonCode)
  );

  const serialized = {
    entries: serializeJsonl(entries, { schema: 'indexEntry' }),
    hashes: serializeJsonl(hashes, { schema: 'hashRow' }),
    repos: serializeJsonl(repos, { schema: 'repoEdge' }),
    categories: serializeJsonl(categories, { schema: 'indexCategory' }),
    tags: serializeJsonl(tags, { schema: 'indexTag' }),
    phrases: serializeJsonl(phrases, { schema: 'indexPhrase' }),
    tombstones: serializeJsonl(tombstones, { schema: 'tombstone' }),
  };

  return {
    entries,
    hashes,
    repos,
    categories,
    tags,
    phrases,
    tombstones,
    serialized,
  };
}
