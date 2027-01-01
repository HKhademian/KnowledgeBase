import crypto from 'node:crypto';
import http from 'node:http';
import { serializeLine1Header } from '../core/header.mjs';
import { assertUtf8LfNoBom } from '../core/jsonl.mjs';
import { assertValidSchema, reasonCodeFor } from '../core/schemas.mjs';
import { formatContentRange, parseHttpRangeHeader } from '../pack/byte-range.mjs';
import { computeEntrySha256 } from '../pack/indexer.mjs';
import {
  canTombstone,
  compareTrust,
  effectiveTrust,
  normalizeTrust,
  validateEntryId,
  validatePackId,
} from '../pack/trust.mjs';
import { AclCache, PartitionedShardCache } from '../security/acl-cache.mjs';
import { MutationWall, MutationWallError, validateAntiCsrf } from '../security/mutation-wall.mjs';
import { assertKbStorageImplementation, isPlainObject } from '../storage/contract.mjs';
import {
  DriverError,
  assertNoPrototypeKeys,
  assertSafeRelativePosixPath,
  assertValidIndexKind,
  compareCodeUnits,
  computeHeadEtag,
  computePackIndexProjections,
  normalizeEntryMeta,
} from '../drivers/normalize.mjs';

const DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024;
export const KB_RAW_ENTRY_MAX_BYTES = 1_048_576;
const RAW_TRAVERSAL_RE = /%00|%5c|\\|\0|(?:^|\/|%2f)(?:\.|%2e){1,2}(?:$|\/|%2f)/i;
const MUTATING_METHODS = new Set(['POST', 'PUT', 'DELETE', 'PATCH']);
const ALLOWED_MUTATION_CONTENT_TYPES = new Set([
  'application/json',
  'application/jsonl',
  'application/x-ndjson',
]);
const SIMPLE_CONTENT_TYPES = new Set([
  'application/x-www-form-urlencoded',
  'multipart/form-data',
  'text/plain',
]);

// Canonical Phase 1 REST route templates (SPEC §1.1.D):
//   GET    /v1/catalog/heads
//   GET    /v1/packs/{packId}/manifest
//   GET    /v1/packs/{packId}/index/{kind}
//   GET    /v1/packs/{packId}/entries/{entryId}
//   POST   /v1/packs/{packId}/entries
//   DELETE /v1/packs/{packId}/entries/{entryId}
//   GET    /v1/catalog/sources
//   PUT    /v1/catalog/sources
export const CANONICAL_REST_ROUTES = Object.freeze([
  'GET /v1/catalog/heads',
  'GET /v1/packs/{packId}/manifest',
  'GET /v1/packs/{packId}/index/{kind}',
  'GET /v1/packs/{packId}/entries/{entryId}',
  'POST /v1/packs/{packId}/entries',
  'DELETE /v1/packs/{packId}/entries/{entryId}',
  'GET /v1/catalog/sources',
  'PUT /v1/catalog/sources',
]);

export class RestApiError extends Error {
  constructor(
    message,
    { code = 'KB_REST_API_ERROR', statusCode = 500, details = undefined, cause = undefined } = {}
  ) {
    super(message, cause ? { cause } : undefined);
    this.name = 'RestApiError';
    this.code = code;
    this.statusCode = statusCode;
    if (details !== undefined) {
      this.details = details;
    }
  }
}

function normalizeEtagValue(raw) {
  if (typeof raw !== 'string') return '';
  let trimmed = raw.trim();
  if (trimmed.startsWith('W/')) {
    trimmed = trimmed.slice(2).trim();
  }
  return trimmed;
}

function etagMatchesIfNoneMatch(ifNoneMatchHeader, currentEtag) {
  if (typeof ifNoneMatchHeader !== 'string' || ifNoneMatchHeader.trim().length === 0) {
    return false;
  }
  const target = normalizeEtagValue(currentEtag);
  if (!target) return false;
  const candidates = ifNoneMatchHeader.split(',');
  for (const cand of candidates) {
    const norm = normalizeEtagValue(cand);
    if (norm === '*' || norm === target) {
      return true;
    }
  }
  return false;
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'private, no-cache',
    'X-Content-Type-Options': 'nosniff',
    'Content-Length': String(Buffer.byteLength(body, 'utf8')),
    ...extraHeaders,
  });
  res.end(body);
}

function sendJsonl(res, statusCode, text, extraHeaders = {}) {
  const body = typeof text === 'string' ? text : '';
  res.writeHead(statusCode, {
    'Content-Type': 'application/x-ndjson; charset=utf-8',
    'Cache-Control': 'private, no-cache',
    'X-Content-Type-Options': 'nosniff',
    'Content-Length': String(Buffer.byteLength(body, 'utf8')),
    ...extraHeaders,
  });
  res.end(body);
}

function sendNotModified(res, etag) {
  res.writeHead(304, {
    ETag: etag,
    'Cache-Control': 'private, no-cache',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end();
}

function sendMarkdown(res, statusCode, bodyInput, etag, extraHeaders = {}) {
  const body = Buffer.isBuffer(bodyInput) ? bodyInput : Buffer.from(String(bodyInput ?? ''), 'utf8');
  res.writeHead(statusCode, {
    'Content-Type': 'text/markdown; charset=utf-8',
    'Cache-Control': 'private, no-cache',
    'X-Content-Type-Options': 'nosniff',
    'Accept-Ranges': 'bytes',
    ETag: etag,
    'Content-Length': String(body.byteLength),
    ...extraHeaders,
  });
  res.end(body);
}

function parseRawRequestTarget(rawUrl) {
  if (typeof rawUrl !== 'string' || rawUrl.length === 0 || /[\0\r\n]/.test(rawUrl)) {
    throw new RestApiError('Invalid request URL', {
      code: 'KB_INVALID_URL',
      statusCode: 400,
    });
  }

  const queryIdx = rawUrl.indexOf('?');
  const rawPath = queryIdx === -1 ? rawUrl : rawUrl.slice(0, queryIdx);
  const rawQuery = queryIdx === -1 ? '' : rawUrl.slice(queryIdx + 1);

  if (
    !rawPath.startsWith('/') ||
    rawPath.includes('//') ||
    RAW_TRAVERSAL_RE.test(rawPath)
  ) {
    throw new RestApiError('Path traversal or prohibited character sequence in request path', {
      code: 'KB_PATH_TRAVERSAL_REJECTED',
      statusCode: 400,
    });
  }

  const searchParams = new URLSearchParams(rawQuery);
  return { rawPath, searchParams };
}

function decodeStrictSegment(rawSegment, label) {
  if (
    typeof rawSegment !== 'string' ||
    rawSegment.length === 0 ||
    /%2f|%5c|%00|%2e/i.test(rawSegment)
  ) {
    throw new RestApiError(`Prohibited encoding or empty segment in ${label}`, {
      code: 'KB_PATH_TRAVERSAL_REJECTED',
      statusCode: 400,
    });
  }
  let decoded;
  try {
    decoded = decodeURIComponent(rawSegment);
  } catch (err) {
    throw new RestApiError(`Malformed percent-encoding in ${label}`, {
      code: 'KB_INVALID_URL',
      statusCode: 400,
      cause: err,
    });
  }
  if (
    decoded.includes('\0') ||
    decoded.includes('/') ||
    decoded.includes('\\') ||
    decoded === '.' ||
    decoded === '..'
  ) {
    throw new RestApiError(`Invalid characters or traversal in ${label}`, {
      code: 'KB_PATH_TRAVERSAL_REJECTED',
      statusCode: 400,
    });
  }
  return decoded;
}

function decodeEntryIdParam(rawEntryParam) {
  if (
    typeof rawEntryParam !== 'string' ||
    rawEntryParam.length === 0 ||
    RAW_TRAVERSAL_RE.test(rawEntryParam)
  ) {
    throw new RestApiError('Malformed or traversal entryId path parameter', {
      code: 'KB_PATH_TRAVERSAL_REJECTED',
      statusCode: 400,
    });
  }
  let decoded;
  try {
    decoded = decodeURIComponent(rawEntryParam);
  } catch (err) {
    throw new RestApiError('Malformed percent-encoding in entryId', {
      code: 'KB_INVALID_URL',
      statusCode: 400,
      cause: err,
    });
  }
  if (
    decoded.includes('\0') ||
    decoded.includes('\\') ||
    decoded.startsWith('/') ||
    decoded.endsWith('/') ||
    decoded.includes('//')
  ) {
    throw new RestApiError('Invalid or traversal entryId', {
      code: 'KB_PATH_TRAVERSAL_REJECTED',
      statusCode: 400,
    });
  }
  for (const seg of decoded.split('/')) {
    if (seg === '.' || seg === '..' || seg.length === 0) {
      throw new RestApiError('Path traversal segment prohibited in entryId', {
        code: 'KB_PATH_TRAVERSAL_REJECTED',
        statusCode: 400,
      });
    }
  }
  return decoded;
}

async function readJsonBody(req, maxBodyBytes, { optional = false } = {}) {
  const chunks = [];
  let total = 0;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.byteLength;
    if (total > maxBodyBytes) {
      throw new RestApiError(`Request body exceeds ${maxBodyBytes} bytes`, {
        code: 'KB_BODY_TOO_LARGE',
        statusCode: 413,
      });
    }
    chunks.push(buf);
  }

  if (total === 0) {
    if (optional) return {};
    throw new RestApiError('Request body is required', {
      code: 'KB_INVALID_BODY',
      statusCode: 400,
    });
  }

  const rawBuf = Buffer.concat(chunks);
  let text;
  try {
    text = assertUtf8LfNoBom(rawBuf);
  } catch (err) {
    throw new RestApiError(`Invalid UTF-8/LF request body: ${err.message}`, {
      code: err.code ?? 'KB_INVALID_BODY',
      statusCode: 400,
      cause: err,
    });
  }

  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    throw new RestApiError(`Invalid JSON request body: ${err.message}`, {
      code: 'KB_INVALID_JSON',
      statusCode: 400,
      cause: err,
    });
  }

  if (!isPlainObject(parsed)) {
    throw new RestApiError('Request body must be a JSON object', {
      code: 'KB_INVALID_BODY',
      statusCode: 400,
    });
  }

  assertNoPrototypeKeys(parsed, 'body');
  return parsed;
}

function computeNextCommitSha(packId, prevSha, rows, edges) {
  const hash = crypto.createHash('sha256');
  hash.update(packId, 'utf8');
  hash.update('\0');
  hash.update(prevSha ?? '', 'utf8');
  hash.update('\0');
  hash.update(JSON.stringify(rows), 'utf8');
  hash.update('\0');
  hash.update(JSON.stringify(edges), 'utf8');
  return hash.digest('hex');
}

function computeHeadsEtag(heads) {
  const digest = crypto
    .createHash('sha256')
    .update(JSON.stringify(heads), 'utf8')
    .digest('hex')
    .slice(0, 24);
  return `"sha256-${digest}"`;
}

function mapErrorToHttp(err) {
  if (err instanceof RestApiError || err instanceof DriverError) {
    return {
      statusCode: err.statusCode ?? 500,
      code: err.code ?? 'KB_REST_API_ERROR',
      message: err.message,
    };
  }
  if (err instanceof MutationWallError) {
    const statusCode =
      err.code === 'KB_TOKEN_MISSING'
        ? 400
        : err.code === 'KB_CSRF_INVALID'
          ? 403
          : 409;
    return {
      statusCode,
      code: err.code,
      message: err.message,
    };
  }
  if (err && typeof err.statusCode === 'number' && err.statusCode >= 400 && err.statusCode < 600) {
    return {
      statusCode: err.statusCode,
      code: err.code ?? 'KB_ERROR',
      message: err.message,
    };
  }
  if (err?.name === 'TrustError' || err?.name === 'ValidationError' || err?.name === 'HeaderValidationError') {
    const statusCode =
      err.code === 'KB_TOMBSTONE_UNAUTHORIZED' || err.code === 'KB_ENTRY_NAMESPACE_MISMATCH'
        ? 403
        : 400;
    return {
      statusCode,
      code: err.code ?? 'KB_VALIDATION_ERROR',
      message: err.message,
    };
  }
  return {
    statusCode: 500,
    code: 'KB_INTERNAL_ERROR',
    message: err?.message ?? 'Internal server error',
  };
}

export function createRestApiRouter(opts = {}) {
  if (!isPlainObject(opts)) {
    throw new RestApiError('createRestApiRouter opts must be a plain object', {
      code: 'KB_INVALID_OPTIONS',
      statusCode: 400,
    });
  }

  const storage = assertKbStorageImplementation(opts.storage);
  if (typeof opts.authenticate !== 'function') {
    throw new RestApiError('createRestApiRouter requires an authenticate(req) function', {
      code: 'KB_INVALID_OPTIONS',
      statusCode: 400,
    });
  }

  const authenticate = opts.authenticate;
  const authorize = typeof opts.authorize === 'function' ? opts.authorize : null;
  const validateCsrf = opts.validateCsrf ?? null;
  const nowFn = typeof opts.now === 'function' ? opts.now : () => Date.now();
  const maxBodyBytes = opts.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  const aclCache = opts.aclCache ?? new AclCache({ now: nowFn });
  const shardCache = opts.shardCache ?? new PartitionedShardCache();
  const cacheHostKey =
    typeof opts.cacheHostKey === 'string' && opts.cacheHostKey.trim().length > 0
      ? opts.cacheHostKey.trim().toLowerCase()
      : 'local-server';
  const mutationWall = opts.mutationWall ?? new MutationWall({ now: nowFn });
  const trackedSourceKeys = new Set(Array.isArray(opts.sourceKeys) ? opts.sourceKeys : []);
  const listSourceKeys = typeof opts.listSourceKeys === 'function' ? opts.listSourceKeys : null;

  async function authenticateCaller(req) {
    let result;
    try {
      result = await authenticate(req);
    } catch (err) {
      const status = err?.statusCode === 403 ? 403 : 401;
      aclCache.invalidateOnStatus(status, err?.principalId ? { principalId: err.principalId } : undefined);
      throw new RestApiError(err?.message || 'Authentication failed', {
        code: status === 403 ? 'KB_FORBIDDEN' : 'KB_UNAUTHORIZED',
        statusCode: status,
        cause: err,
      });
    }

    if (!result || result.ok === false || typeof result.principalId !== 'string' || result.principalId.trim().length === 0) {
      const status = result?.status === 403 ? 403 : 401;
      if (typeof result?.principalId === 'string' && result.principalId.trim().length > 0) {
        aclCache.invalidateOnStatus(status, { principalId: result.principalId });
      }
      throw new RestApiError(result?.reason || 'Authentication required', {
        code: status === 403 ? 'KB_FORBIDDEN' : 'KB_UNAUTHORIZED',
        statusCode: status,
      });
    }

    return {
      principalId: result.principalId,
      trust: result.trust !== undefined ? normalizeTrust(result.trust) : undefined,
      scopes: Array.isArray(result.scopes) ? result.scopes : null,
    };
  }

  async function enforceAcl(caller, sourceId, aclScope, req, { throwOnDeny = true } = {}) {
    const cached = aclCache.get(caller.principalId, sourceId, aclScope);
    if (cached !== undefined) {
      if (cached.allowed === true) {
        return true;
      }
      if (throwOnDeny) {
        throw new RestApiError('Access denied by ACL policy', {
          code: 'KB_FORBIDDEN',
          statusCode: cached.status ?? 403,
        });
      }
      return false;
    }

    let allowed = false;
    let denyStatus = 403;

    if (authorize) {
      const decision = await authorize({
        principalId: caller.principalId,
        sourceId,
        packId: sourceId,
        scope: aclScope,
        action: aclScope.endsWith(':write') ? 'write' : 'read',
        req,
        caller,
      });
      if (typeof decision === 'boolean') {
        allowed = decision;
      } else if (isPlainObject(decision)) {
        allowed = decision.allowed === true;
        if (decision.status === 401 || decision.status === 403) {
          denyStatus = decision.status;
        }
      } else {
        allowed = false;
      }
    } else if (Array.isArray(caller.scopes)) {
      allowed =
        caller.scopes.includes('*') ||
        caller.scopes.includes(aclScope) ||
        caller.scopes.includes(`${sourceId}:${aclScope}`);
    }

    if (!allowed) {
      aclCache.invalidateOnStatus(denyStatus, {
        principalId: caller.principalId,
        sourceId,
        aclScope,
      });
      if (throwOnDeny) {
        throw new RestApiError(`Caller '${caller.principalId}' is not authorized for '${aclScope}' on '${sourceId}'`, {
          code: denyStatus === 401 ? 'KB_UNAUTHORIZED' : 'KB_FORBIDDEN',
          statusCode: denyStatus,
        });
      }
      return false;
    }

    aclCache.set(caller.principalId, sourceId, aclScope, { allowed: true });
    return true;
  }

  function enforceMutationContentType(req) {
    const method = String(req.method ?? '').toUpperCase();
    if (!MUTATING_METHODS.has(method)) {
      return;
    }
    const rawContentType = req.headers?.['content-type'];
    const contentLength = req.headers?.['content-length'];
    const transferEncoding = req.headers?.['transfer-encoding'];
    const hasBodySignal =
      (typeof contentLength === 'string' &&
        contentLength.trim().length > 0 &&
        contentLength.trim() !== '0') ||
      (typeof transferEncoding === 'string' && transferEncoding.trim().length > 0);
    if (typeof rawContentType !== 'string' || rawContentType.trim().length === 0) {
      if (hasBodySignal) {
        throw new RestApiError('Content-Type header is required for mutating requests with a body', {
          code: 'KB_CSRF_INVALID',
          statusCode: 403,
        });
      }
      return;
    }
    const mediaType = rawContentType.split(';')[0].trim().toLowerCase();
    if (SIMPLE_CONTENT_TYPES.has(mediaType) || !ALLOWED_MUTATION_CONTENT_TYPES.has(mediaType)) {
      throw new RestApiError(
        `Disallowed or simple Content-Type '${mediaType}' for mutating request`,
        { code: 'KB_CSRF_INVALID', statusCode: 403 }
      );
    }
  }

  async function enforceCsrfIfConfigured(req) {
    enforceMutationContentType(req);
    if (!validateCsrf || !MUTATING_METHODS.has(String(req.method ?? '').toUpperCase())) {
      return;
    }
    if (typeof validateCsrf === 'function') {
      const ok = await validateCsrf(req);
      if (ok === false) {
        throw new RestApiError('Anti-CSRF validation failed', {
          code: 'KB_CSRF_INVALID',
          statusCode: 403,
        });
      }
      return;
    }
    if (isPlainObject(validateCsrf)) {
      const expectedCsrfToken =
        typeof validateCsrf.getExpectedToken === 'function'
          ? await validateCsrf.getExpectedToken(req)
          : validateCsrf.expectedCsrfToken;
      validateAntiCsrf({
        method: req.method,
        contentType: req.headers['content-type'],
        origin: req.headers.origin,
        allowedOrigins: validateCsrf.allowedOrigins,
        csrfToken: req.headers['x-csrf-token'],
        expectedCsrfToken,
      });
    }
  }

  async function resolveCandidateSourceKeys(caller, searchParams) {
    const keys = new Set(trackedSourceKeys);
    if (listSourceKeys) {
      const listed = await listSourceKeys(caller);
      if (Array.isArray(listed)) {
        for (const k of listed) {
          if (typeof k === 'string' && k.length > 0) keys.add(k);
        }
      }
    }

    const subs = await storage.syncUserSubs(caller.principalId);
    for (const sub of subs) {
      if (sub && sub.enabled !== false && typeof sub.sourceId === 'string') {
        keys.add(sub.sourceId);
      }
    }

    const explicitSources = searchParams.get('sources');
    const explicitPackId = searchParams.get('packId');

    if (explicitSources !== null && explicitSources.trim().length > 0) {
      const requested = explicitSources
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      for (const id of requested) {
        validatePackId(id);
      }
      return [...new Set(requested)].sort(compareCodeUnits);
    }

    if (explicitPackId !== null && explicitPackId.trim().length > 0) {
      const packId = validatePackId(explicitPackId.trim());
      return [packId];
    }

    return [...keys].sort(compareCodeUnits);
  }

  async function handleGetCatalogHeads(req, res, caller, searchParams) {
    const candidateKeys = await resolveCandidateSourceKeys(caller, searchParams);
    const heads = [];

    for (const sourceKey of candidateKeys) {
      const allowed = await enforceAcl(caller, sourceKey, 'pack:read', req, {
        throwOnDeny: false,
      });
      if (!allowed) continue;

      const head = await storage.getRepoHead(sourceKey);
      if (!head) continue;

      heads.push({
        sourceKey: head.sourceKey,
        packId: head.packJson?.packId ?? head.sourceKey,
        activeSha: head.activeSha,
        trust: head.trust,
        etag: head.etag,
        updatedAt: head.updatedAt,
      });
    }

    heads.sort(
      (a, b) =>
        compareCodeUnits(a.sourceKey, b.sourceKey) ||
        compareCodeUnits(a.packId, b.packId)
    );

    const etag = computeHeadsEtag(heads);
    if (etagMatchesIfNoneMatch(req.headers['if-none-match'], etag)) {
      sendNotModified(res, etag);
      return;
    }

    sendJson(res, 200, { heads, etag }, { ETag: etag });
  }

  async function handleGetPackManifest(req, res, caller, packId) {
    validatePackId(packId);
    await enforceAcl(caller, packId, 'pack:read', req);

    const head = await storage.getRepoHead(packId);
    if (!head) {
      throw new RestApiError(`Pack '${packId}' not found`, {
        code: 'KB_PACK_NOT_FOUND',
        statusCode: 404,
      });
    }

    if (etagMatchesIfNoneMatch(req.headers['if-none-match'], head.etag)) {
      sendNotModified(res, head.etag);
      return;
    }

    sendJson(
      res,
      200,
      {
        sourceKey: head.sourceKey,
        packId: head.packJson?.packId ?? packId,
        activeSha: head.activeSha,
        trust: head.trust,
        etag: head.etag,
        updatedAt: head.updatedAt,
        packJson: head.packJson,
      },
      {
        ETag: head.etag,
        'X-KB-Active-Sha': head.activeSha,
      }
    );
  }

  async function handleGetPackIndex(req, res, caller, packId, kind) {
    validatePackId(packId);
    assertValidIndexKind(kind);
    await enforceAcl(caller, packId, 'pack:read', req);

    const head = await storage.getRepoHead(packId);
    if (!head) {
      throw new RestApiError(`Pack '${packId}' not found`, {
        code: 'KB_PACK_NOT_FOUND',
        statusCode: 404,
      });
    }

    const shardKey = {
      host: cacheHostKey,
      projectId: packId,
      activeSha: head.activeSha,
      shardKind: `index:${kind}`,
    };

    let jsonlPayload = shardCache.get(shardKey);
    if (jsonlPayload === undefined) {
      if (kind === 'repos') {
        const edges = await storage.readEdges(packId, head.activeSha);
        const projections = computePackIndexProjections(packId, head.trust, [], edges);
        jsonlPayload = projections.serialized.repos;
      } else {
        // Strictly metadata-only read (includeBody: false) for all index kinds except
        // hashes, which needs body bytes solely to compute exact byte ranges without
        // ever exposing body prose in the emitted hashRow JSONL.
        const entryRows = await storage.readEntryShard(packId, head.activeSha, {
          includeBody: kind === 'hashes',
          includeTombstoned: true,
        });
        const projections = computePackIndexProjections(packId, head.trust, entryRows, []);
        jsonlPayload = projections.serialized[kind];
      }
      shardCache.set(shardKey, jsonlPayload);
    }

    const etag = `"sha256-${crypto
      .createHash('sha256')
      .update(`${head.activeSha}:${kind}:${jsonlPayload}`, 'utf8')
      .digest('hex')
      .slice(0, 24)}"`;

    if (etagMatchesIfNoneMatch(req.headers['if-none-match'], etag)) {
      sendNotModified(res, etag);
      return;
    }

    sendJsonl(res, 200, jsonlPayload, {
      ETag: etag,
      'X-KB-Active-Sha': head.activeSha,
    });
  }

  async function handleGetPackEntry(req, res, caller, packId, entryId) {
    validatePackId(packId);
    validateEntryId(packId, entryId);
    await enforceAcl(caller, packId, 'pack:read', req);

    const head = await storage.getRepoHead(packId);
    if (!head) {
      throw new RestApiError(`Pack '${packId}' not found`, {
        code: 'KB_PACK_NOT_FOUND',
        statusCode: 404,
      });
    }

    const rows = await storage.readEntryShard(packId, head.activeSha, {
      entryId,
      includeBody: true,
      includeTombstoned: true,
    });

    if (rows.length === 0) {
      throw new RestApiError(`Entry '${entryId}' not found in pack '${packId}'`, {
        code: 'KB_ENTRY_NOT_FOUND',
        statusCode: 404,
      });
    }

    const row = rows[0];
    const cleanMeta = normalizeEntryMeta({ ...row.meta, id: row.entryId }, packId);
    const headerCandidate = {
      id: row.entryId,
      title: cleanMeta.title,
      category: cleanMeta.category,
      tags: cleanMeta.tags,
      phrases: cleanMeta.phrases,
      updatedAt: cleanMeta.updatedAt,
      ...(cleanMeta.status !== undefined ? { status: cleanMeta.status } : {}),
      ...(cleanMeta.version !== undefined ? { version: cleanMeta.version } : {}),
      ...(cleanMeta.aliases !== undefined ? { aliases: cleanMeta.aliases } : {}),
      ...(row.meta?.evidenceTier !== undefined ? { evidenceTier: row.meta.evidenceTier } : {}),
      ...(row.meta?.provenance !== undefined ? { provenance: row.meta.provenance } : {}),
    };
    assertValidSchema('header', headerCandidate);
    const doc = serializeLine1Header(headerCandidate, row.bodyMd ?? '', { packId });
    const docBytes = Buffer.from(doc, 'utf8');
    if (docBytes.byteLength > KB_RAW_ENTRY_MAX_BYTES) {
      throw new RestApiError(`Entry '${entryId}' exceeds maximum raw size of ${KB_RAW_ENTRY_MAX_BYTES} bytes`, {
        code: 'KB_ENTRY_TOO_LARGE',
        statusCode: 413,
      });
    }
    const etag = `"sha256:${computeEntrySha256(docBytes)}"`;
    if (etagMatchesIfNoneMatch(req.headers['if-none-match'], etag)) {
      sendNotModified(res, etag);
      return;
    }
    const rangeHeader = req.headers.range;
    if (typeof rangeHeader === 'string' && rangeHeader.trim().length > 0) {
      const parsedRange = parseHttpRangeHeader(rangeHeader, docBytes.byteLength);
      if (parsedRange && parsedRange.unsatisfiable) {
        res.writeHead(416, {
          'Content-Type': 'text/plain; charset=utf-8',
          'Cache-Control': 'private, no-cache',
          'X-Content-Type-Options': 'nosniff',
          'Accept-Ranges': 'bytes',
          'Content-Range': `bytes */${docBytes.byteLength}`,
          ETag: etag,
        });
        res.end();
        return;
      }
      if (parsedRange) {
        const slice = docBytes.subarray(parsedRange.start, parsedRange.end + 1);
        sendMarkdown(res, 206, slice, etag, {
          'X-KB-Active-Sha': head.activeSha,
          'Content-Range': formatContentRange(parsedRange.start, parsedRange.end, docBytes.byteLength),
        });
        return;
      }
    }
    sendMarkdown(res, 200, docBytes, etag, { 'X-KB-Active-Sha': head.activeSha });
  }

  async function handlePostPackEntry(req, res, caller, packId) {
    await enforceCsrfIfConfigured(req);
    validatePackId(packId);
    await enforceAcl(caller, packId, 'pack:write', req);

    const body = await readJsonBody(req, maxBodyBytes, { optional: false });
    if (!isPlainObject(body.meta)) {
      throw new RestApiError('POST /v1/packs/{packId}/entries requires a meta object', {
        code: 'KB_INVALID_BODY',
        statusCode: 400,
      });
    }
    if (typeof body.bodyMd !== 'string') {
      throw new RestApiError('POST /v1/packs/{packId}/entries requires a string bodyMd', {
        code: 'KB_INVALID_BODY',
        statusCode: 400,
      });
    }

    assertUtf8LfNoBom(body.bodyMd);
    const rawMeta = body.meta;
    const entryId = rawMeta.id;
    validateEntryId(packId, entryId);

    const head = await storage.getRepoHead(packId);
    if (!head) {
      throw new RestApiError(`Pack '${packId}' not found`, {
        code: 'KB_PACK_NOT_FOUND',
        statusCode: 404,
      });
    }

    let existingMeta = null;
    if (rawMeta.evidenceTier === undefined || rawMeta.provenance === undefined) {
      const existingForInherit = await storage.readEntryShard(packId, head.activeSha, {
        entryId,
        includeBody: false,
        includeTombstoned: true,
      });
      if (existingForInherit[0] && !existingForInherit[0].tombstoned) {
        existingMeta = existingForInherit[0].meta ?? null;
      }
    }

    const evidenceTier =
      rawMeta.evidenceTier !== undefined ? rawMeta.evidenceTier : existingMeta?.evidenceTier;
    const provenance =
      rawMeta.provenance !== undefined ? rawMeta.provenance : existingMeta?.provenance;

    const headerCandidate = {
      id: entryId,
      title: rawMeta.title,
      category: rawMeta.category,
      tags: rawMeta.tags,
      phrases: rawMeta.phrases,
      updatedAt: rawMeta.updatedAt ?? new Date(nowFn()).toISOString(),
      ...(rawMeta.status !== undefined ? { status: rawMeta.status } : {}),
      ...(rawMeta.version !== undefined ? { version: rawMeta.version } : {}),
      ...(rawMeta.aliases !== undefined ? { aliases: rawMeta.aliases } : {}),
      ...(evidenceTier !== undefined ? { evidenceTier } : {}),
      ...(provenance !== undefined ? { provenance } : {}),
    };
    assertValidSchema('header', headerCandidate);

    const serializedDoc = serializeLine1Header(headerCandidate, body.bodyMd, { packId });
    const slug = entryId.slice(packId.length + 1);
    const entryPath =
      typeof rawMeta.path === 'string' && rawMeta.path.length > 0
        ? assertSafeRelativePosixPath(rawMeta.path, 'meta.path')
        : typeof body.path === 'string' && body.path.length > 0
          ? assertSafeRelativePosixPath(body.path, 'path')
          : `${slug}.md`;

    const normalizedMeta = normalizeEntryMeta(
      {
        ...headerCandidate,
        path: entryPath,
        sha256: computeEntrySha256(serializedDoc),
        byteLength: Buffer.byteLength(serializedDoc, 'utf8'),
      },
      packId
    );
    const savedMeta = {
      ...normalizedMeta,
      ...(headerCandidate.evidenceTier !== undefined
        ? { evidenceTier: headerCandidate.evidenceTier }
        : {}),
      ...(headerCandidate.provenance !== undefined
        ? { provenance: headerCandidate.provenance }
        : {}),
    };
    const scalarIndexEntry = {
      id: savedMeta.id,
      path: savedMeta.path,
      title: savedMeta.title,
      category: savedMeta.category,
      updatedAt: savedMeta.updatedAt,
      sha256: savedMeta.sha256,
      byteLength: savedMeta.byteLength,
      ...(savedMeta.status !== undefined ? { status: savedMeta.status } : {}),
      ...(savedMeta.version !== undefined ? { version: savedMeta.version } : {}),
    };
    assertValidSchema('indexEntry', scalarIndexEntry);

    const expectedSha256 = body.expectedSha256;
    const ifAbsent = body.ifAbsent === true;
    const canonicalArgs = {
      principalId: caller.principalId,
      packId,
      entryId,
      meta: savedMeta,
      bodyMd: body.bodyMd,
      ...(expectedSha256 !== undefined ? { expectedSha256 } : {}),
      ...(ifAbsent ? { ifAbsent: true } : {}),
    };

    if (body.dryRun === true) {
      const existing = await storage.readEntryShard(packId, head.activeSha, {
        entryId,
        includeBody: false,
        includeTombstoned: true,
      });
      const existingRow = existing[0] && !existing[0].tombstoned ? existing[0] : null;
      const currentSha = existingRow?.meta?.sha256 ?? null;
      if (ifAbsent && currentSha !== null) {
        throw new RestApiError('Entry already exists (--if-absent rejected overwrite)', {
          code: 'KB_ENTRY_CONFLICT',
          statusCode: 409,
        });
      }
      if (
        expectedSha256 !== undefined &&
        ((expectedSha256 === null && currentSha !== null) ||
          (typeof expectedSha256 === 'string' &&
            expectedSha256.length > 0 &&
            currentSha !== expectedSha256.toLowerCase()))
      ) {
        throw new RestApiError(
          `Entry conflict: expected sha256 '${expectedSha256 ?? 'null'}', found '${currentSha ?? 'absent'}'`,
          {
            code: 'KB_ENTRY_CONFLICT',
            statusCode: 409,
          }
        );
      }
      const issued = mutationWall.issueDryRunToken('pack.entry.save', canonicalArgs);
      sendJson(res, 200, {
        dryRun: true,
        dryRunToken: issued.dryRunToken,
        operation: issued.operation,
        canonicalArgsSha256: issued.canonicalArgsSha256,
        expiresAt: issued.expiresAt,
        preview: {
          packId,
          entryId,
          action: existing.length > 0 ? 'update' : 'create',
        },
      });
      return;
    }

    const token =
      typeof body.dryRunToken === 'string'
        ? body.dryRunToken
        : typeof req.headers['x-kb-dry-run-token'] === 'string'
          ? req.headers['x-kb-dry-run-token']
          : '';
    mutationWall.consumeDryRunToken(token, 'pack.entry.save', canonicalArgs);

    const existingRows = await storage.readEntryShard(packId, head.activeSha, {
      includeBody: true,
      includeTombstoned: true,
    });
    const existingTarget = existingRows.find((row) => row.entryId === entryId && !row.tombstoned);
    const currentSha256 = existingTarget?.meta?.sha256 ?? null;
    if (ifAbsent && currentSha256 !== null) {
      throw new RestApiError('Entry already exists (--if-absent rejected overwrite)', {
        code: 'KB_ENTRY_CONFLICT',
        statusCode: 409,
      });
    }
    if (expectedSha256 === null && currentSha256 !== null) {
      throw new RestApiError('Entry already exists (expectedSha256 null conflict)', {
        code: 'KB_ENTRY_CONFLICT',
        statusCode: 409,
      });
    }
    if (
      typeof expectedSha256 === 'string' &&
      expectedSha256.length > 0 &&
      currentSha256 !== expectedSha256.toLowerCase()
    ) {
      throw new RestApiError(
        `Entry conflict: expected sha256 '${expectedSha256.toLowerCase()}', found '${currentSha256 ?? 'absent'}'`,
        {
          code: 'KB_ENTRY_CONFLICT',
          statusCode: 409,
        }
      );
    }
    const existingEdges = await storage.readEdges(packId, head.activeSha);

    const rowMap = new Map();
    let existed = false;
    for (const row of existingRows) {
      if (row.entryId === entryId) existed = true;
      rowMap.set(row.entryId, {
        entryId: row.entryId,
        meta: row.meta,
        bodyMd: row.bodyMd,
        tombstoned: row.tombstoned === true,
      });
    }

    rowMap.set(entryId, {
      entryId,
      meta: savedMeta,
      bodyMd: body.bodyMd,
      tombstoned: false,
    });

    const nextRows = [...rowMap.values()].sort((a, b) => compareCodeUnits(a.entryId, b.entryId));
    const activeCount = nextRows.filter((r) => !r.tombstoned).length;
    const updatedAt = new Date(nowFn()).toISOString();
    const nextSha = computeNextCommitSha(packId, head.activeSha, nextRows, existingEdges);

    await storage.writeEntryShard(packId, nextSha, nextRows);
    await storage.writeEdges(packId, nextSha, existingEdges);

    const nextPackJson = {
      ...head.packJson,
      entryCount: activeCount,
      updatedAt,
    };
    assertValidSchema('pack', nextPackJson);

    const nextHead = await storage.putRepoHead(
      {
        sourceKey: head.sourceKey,
        activeSha: nextSha,
        trust: head.trust,
        packJson: nextPackJson,
        updatedAt,
        etag: computeHeadEtag(head.sourceKey, nextSha, nextPackJson),
      },
      head.activeSha
    );

    trackedSourceKeys.add(packId);
    shardCache.invalidatePartition(cacheHostKey, packId);

    sendJson(res, existed ? 200 : 201, {
      ok: true,
      packId,
      entryId,
      activeSha: nextHead.activeSha,
      etag: nextHead.etag,
      meta: savedMeta,
      tombstoned: false,
    });
  }

  async function handleDeletePackEntry(req, res, caller, packId, entryId, searchParams) {
    await enforceCsrfIfConfigured(req);
    validatePackId(packId);

    // Check namespace prefix explicitly so cross-pack tombstone attempts return 403
    if (typeof entryId !== 'string' || !entryId.includes('/')) {
      throw new RestApiError(`Invalid entryId '${String(entryId)}'`, {
        code: 'KB_INVALID_ENTRY_ID',
        statusCode: 400,
      });
    }
    if (!entryId.startsWith(`${packId}/`)) {
      throw new RestApiError(
        `Cross-pack tombstone denied: pack '${packId}' cannot tombstone '${entryId}'`,
        {
          code: 'KB_TOMBSTONE_UNAUTHORIZED',
          statusCode: 403,
        }
      );
    }
    validateEntryId(packId, entryId);
    await enforceAcl(caller, packId, 'pack:write', req);

    const body = await readJsonBody(req, maxBodyBytes, { optional: true });
    const head = await storage.getRepoHead(packId);
    if (!head) {
      throw new RestApiError(`Pack '${packId}' not found`, {
        code: 'KB_PACK_NOT_FOUND',
        statusCode: 404,
      });
    }

    const existingRows = await storage.readEntryShard(packId, head.activeSha, {
      includeBody: true,
      includeTombstoned: true,
    });
    const targetRow = existingRows.find((r) => r.entryId === entryId);
    if (!targetRow) {
      throw new RestApiError(`Entry '${entryId}' not found in pack '${packId}'`, {
        code: 'KB_ENTRY_NOT_FOUND',
        statusCode: 404,
      });
    }

    const emitterPackId =
      typeof body.emitterPackId === 'string' && body.emitterPackId.length > 0
        ? body.emitterPackId
        : packId;

    let emitterTrust = head.trust;
    if (caller.trust !== undefined) {
      emitterTrust = effectiveTrust(caller.trust, emitterTrust);
    }
    if (body.emitterTrust !== undefined) {
      emitterTrust = effectiveTrust(emitterTrust, normalizeTrust(body.emitterTrust));
    }

    let targetTrust =
      typeof targetRow.meta?.trust === 'string' ? normalizeTrust(targetRow.meta.trust) : head.trust;
    if (body.targetTrust !== undefined) {
      const requestedTargetTrust = normalizeTrust(body.targetTrust);
      // Never allow caller to downgrade targetTrust below actual entry/pack trust
      if (compareTrust(requestedTargetTrust, targetTrust) > 0) {
        targetTrust = requestedTargetTrust;
      }
    }

    if (
      emitterPackId !== packId ||
      !canTombstone(emitterPackId, emitterTrust, entryId, targetTrust)
    ) {
      throw new RestApiError(
        `Tombstone rejected for '${entryId}': emitter '${emitterPackId}' (${emitterTrust}) cannot tombstone target (${targetTrust})`,
        {
          code: 'KB_TOMBSTONE_UNAUTHORIZED',
          statusCode: 403,
        }
      );
    }

    const reasonCode = reasonCodeFor(
      typeof body.reasonCode === 'string' && body.reasonCode.length > 0 ? body.reasonCode : body.reason
    );
    const replacedBy =
      typeof body.replacedBy === 'string' && body.replacedBy.length > 0
        ? body.replacedBy
        : undefined;
    if (replacedBy !== undefined) {
      validateEntryId(packId, replacedBy);
    }
    if (reasonCode === 'superseded' && replacedBy === undefined) {
      throw new RestApiError('superseded requires replacedBy', {
        code: 'KB_INVALID_TOOL_ARGS',
        statusCode: 400,
      });
    }

    const isDryRun = body.dryRun === true || searchParams.get('dryRun') === 'true';
    const canonicalArgs = {
      principalId: caller.principalId,
      packId,
      entryId,
      reasonCode,
      targetTrust,
      ...(replacedBy !== undefined ? { replacedBy } : {}),
    };

    if (isDryRun) {
      const issued = mutationWall.issueDryRunToken('pack.entry.remove', canonicalArgs);
      sendJson(res, 200, {
        dryRun: true,
        dryRunToken: issued.dryRunToken,
        operation: issued.operation,
        canonicalArgsSha256: issued.canonicalArgsSha256,
        expiresAt: issued.expiresAt,
        preview: {
          packId,
          entryId,
          action: 'tombstone',
          reasonCode,
          ...(replacedBy !== undefined ? { replacedBy } : {}),
          targetTrust,
        },
      });
      return;
    }

    const token =
      typeof body.dryRunToken === 'string'
        ? body.dryRunToken
        : typeof req.headers['x-kb-dry-run-token'] === 'string'
          ? req.headers['x-kb-dry-run-token']
          : '';
    mutationWall.consumeDryRunToken(token, 'pack.entry.remove', canonicalArgs);

    const deletedAt = new Date(nowFn()).toISOString();
    const existingEdges = await storage.readEdges(packId, head.activeSha);

    const nextRows = existingRows
      .map((row) => {
        if (row.entryId !== entryId) {
          return {
            entryId: row.entryId,
            meta: row.meta,
            bodyMd: row.bodyMd,
            tombstoned: row.tombstoned === true,
          };
        }
        return {
          entryId: row.entryId,
          meta: {
            ...row.meta,
            reasonCode,
            deletedAt,
            targetTrust,
            ...(replacedBy !== undefined ? { replacedBy } : {}),
          },
          bodyMd: '',
          tombstoned: true,
        };
      })
      .sort((a, b) => compareCodeUnits(a.entryId, b.entryId));

    const activeCount = nextRows.filter((r) => !r.tombstoned).length;
    const nextSha = computeNextCommitSha(packId, head.activeSha, nextRows, existingEdges);

    await storage.writeEntryShard(packId, nextSha, nextRows);
    await storage.writeEdges(packId, nextSha, existingEdges);

    const nextPackJson = {
      ...head.packJson,
      entryCount: activeCount,
      updatedAt: deletedAt,
    };
    assertValidSchema('pack', nextPackJson);

    const nextHead = await storage.putRepoHead(
      {
        sourceKey: head.sourceKey,
        activeSha: nextSha,
        trust: head.trust,
        packJson: nextPackJson,
        updatedAt: deletedAt,
        etag: computeHeadEtag(head.sourceKey, nextSha, nextPackJson),
      },
      head.activeSha
    );

    const tombstone = {
      id: entryId,
      reasonCode,
      deletedAt,
      emitterPackId: packId,
      targetTrust,
      ...(replacedBy !== undefined ? { replacedBy } : {}),
    };
    assertValidSchema('tombstone', tombstone);

    shardCache.invalidatePartition(cacheHostKey, packId);

    sendJson(res, 200, {
      ok: true,
      packId,
      entryId,
      activeSha: nextHead.activeSha,
      etag: nextHead.etag,
      tombstoned: true,
      tombstone,
    });
  }

  async function handleGetCatalogSources(_req, res, caller) {
    const subs = await storage.syncUserSubs(caller.principalId);
    sendJson(res, 200, {
      principalId: caller.principalId,
      sources: subs,
    });
  }

  async function handlePutCatalogSources(req, res, caller) {
    await enforceCsrfIfConfigured(req);
    const body = await readJsonBody(req, maxBodyBytes, { optional: false });
    if (!Array.isArray(body.ops)) {
      throw new RestApiError('PUT /v1/catalog/sources requires an ops array', {
        code: 'KB_INVALID_BODY',
        statusCode: 400,
      });
    }
    for (let i = 0; i < body.ops.length; i += 1) {
      const op = body.ops[i];
      if (!isPlainObject(op)) {
        throw new RestApiError(`PUT /v1/catalog/sources ops[${i}] must be a plain object`, {
          code: 'KB_INVALID_BODY',
          statusCode: 400,
        });
      }
      validatePackId(op.sourceId);
    }
    const updated = await storage.syncUserSubs(caller.principalId, body.ops);
    sendJson(res, 200, {
      principalId: caller.principalId,
      sources: updated,
    });
  }

  async function handleRequest(req, res) {
    try {
      const method = (req.method ?? 'GET').toUpperCase();
      const { rawPath, searchParams } = parseRawRequestTarget(req.url ?? '/');

      // Authenticate caller for all canonical endpoints
      const caller = await authenticateCaller(req);

      // Route 1: GET /v1/catalog/heads
      if (rawPath === '/v1/catalog/heads') {
        if (method !== 'GET') {
          throw new RestApiError(`Method ${method} not allowed on /v1/catalog/heads`, {
            code: 'KB_METHOD_NOT_ALLOWED',
            statusCode: 405,
          });
        }
        await handleGetCatalogHeads(req, res, caller, searchParams);
        return;
      }

      // Routes 7 & 8: GET / PUT /v1/catalog/sources
      if (rawPath === '/v1/catalog/sources') {
        if (method === 'GET') {
          await handleGetCatalogSources(req, res, caller);
          return;
        }
        if (method === 'PUT') {
          await handlePutCatalogSources(req, res, caller);
          return;
        }
        throw new RestApiError(`Method ${method} not allowed on /v1/catalog/sources`, {
          code: 'KB_METHOD_NOT_ALLOWED',
          statusCode: 405,
        });
      }

      // Routes 2–6: /v1/packs/{packId}/...
      if (rawPath.startsWith('/v1/packs/')) {
        const afterPacks = rawPath.slice('/v1/packs/'.length);
        const firstSlash = afterPacks.indexOf('/');
        if (firstSlash === -1) {
          throw new RestApiError('Unknown /v1/packs route', {
            code: 'KB_NOT_FOUND',
            statusCode: 404,
          });
        }

        const rawPackId = afterPacks.slice(0, firstSlash);
        const packId = decodeStrictSegment(rawPackId, 'packId');
        const remainder = afterPacks.slice(firstSlash + 1);

        // Route 2: GET /v1/packs/{packId}/manifest
        if (remainder === 'manifest') {
          if (method !== 'GET') {
            throw new RestApiError(`Method ${method} not allowed on manifest`, {
              code: 'KB_METHOD_NOT_ALLOWED',
              statusCode: 405,
            });
          }
          await handleGetPackManifest(req, res, caller, packId);
          return;
        }

        // Route 3: GET /v1/packs/{packId}/index/{kind}
        if (remainder.startsWith('index/')) {
          const rawKind = remainder.slice('index/'.length);
          if (rawKind.includes('/')) {
            throw new RestApiError('Invalid index route', {
              code: 'KB_NOT_FOUND',
              statusCode: 404,
            });
          }
          const kind = decodeStrictSegment(rawKind, 'index kind');
          if (method !== 'GET') {
            throw new RestApiError(`Method ${method} not allowed on index`, {
              code: 'KB_METHOD_NOT_ALLOWED',
              statusCode: 405,
            });
          }
          await handleGetPackIndex(req, res, caller, packId, kind);
          return;
        }

        // Route 5: POST /v1/packs/{packId}/entries
        if (remainder === 'entries') {
          if (method !== 'POST') {
            throw new RestApiError(`Method ${method} not allowed on entries collection`, {
              code: 'KB_METHOD_NOT_ALLOWED',
              statusCode: 405,
            });
          }
          await handlePostPackEntry(req, res, caller, packId);
          return;
        }

        // Routes 4 & 6: GET / DELETE /v1/packs/{packId}/entries/{entryId}
        if (remainder.startsWith('entries/')) {
          const rawEntryId = remainder.slice('entries/'.length);
          const entryId = decodeEntryIdParam(rawEntryId);
          if (method === 'GET') {
            await handleGetPackEntry(req, res, caller, packId, entryId);
            return;
          }
          if (method === 'DELETE') {
            await handleDeletePackEntry(req, res, caller, packId, entryId, searchParams);
            return;
          }
          throw new RestApiError(`Method ${method} not allowed on entry resource`, {
            code: 'KB_METHOD_NOT_ALLOWED',
            statusCode: 405,
          });
        }
      }

      throw new RestApiError(`Route not found: ${method} ${rawPath}`, {
        code: 'KB_NOT_FOUND',
        statusCode: 404,
      });
    } catch (err) {
      const mapped = mapErrorToHttp(err);
      if (!res.headersSent) {
        sendJson(res, mapped.statusCode, {
          error: mapped.message,
          code: mapped.code,
        });
      }
    }
  }

  handleRequest.handleRequest = handleRequest;
  handleRequest.aclCache = aclCache;
  handleRequest.shardCache = shardCache;
  handleRequest.mutationWall = mutationWall;
  handleRequest.routes = CANONICAL_REST_ROUTES;
  handleRequest.registerSourceKey = (sourceKey) => {
    if (typeof sourceKey === 'string' && sourceKey.length > 0) {
      trackedSourceKeys.add(sourceKey);
    }
  };

  return handleRequest;
}

export function createRestApiServer(opts = {}) {
  const router = createRestApiRouter(opts);
  const server = http.createServer((req, res) => {
    router(req, res);
  });
  server.router = router;
  return server;
}
