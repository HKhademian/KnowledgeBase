import crypto from 'node:crypto';
import { resolveAuth, tlsOptions } from '../core/constants.mjs';
import { parseLine1Header } from '../core/header.mjs';
import { parseJsonl } from '../core/jsonl.mjs';
import { assertValidSchema, reasonCodeFor } from '../core/schemas.mjs';
import { queryPack } from '../pack/query.mjs';
import { canTombstone, effectiveTrust, validateEntryId, validatePackId } from '../pack/trust.mjs';
import { AclCache, PartitionedShardCache } from '../security/acl-cache.mjs';
import { KbSsrfGuard, extractOrigin } from '../security/ssrf-guard.mjs';
import { isPlainObject } from '../storage/contract.mjs';
import {
  DriverError,
  INDEX_KIND_SCHEMAS,
  assertValidIndexKind,
  joinEntryRollups,
  normalizeEntryRecord,
  normalizeQueryResult,
  normalizeRepoHead,
  resolveDriverAuthAndTls,
  validateSourceConfig,
} from './normalize.mjs';

const DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;

function normalizeBaseUrl(rawUri) {
  const parsed = new URL(rawUri);
  // Strip trailing slash so route paths starting with /v1/... join cleanly
  parsed.pathname = parsed.pathname.replace(/\/+$/, '');
  return parsed.toString().replace(/\/+$/, '');
}

async function readBoundedText(response, maxBytes) {
  const arrBuf = await response.arrayBuffer();
  const buf = Buffer.from(arrBuf);
  if (buf.byteLength > maxBytes) {
    throw new DriverError(`Dynamic REST API response exceeded ${maxBytes} bytes`, {
      code: 'KB_RESPONSE_TOO_LARGE',
      statusCode: 413,
    });
  }
  return buf.toString('utf8');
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

export function createDynamicDriver(source, opts = {}) {
  if (opts !== undefined && !isPlainObject(opts)) {
    throw new DriverError('createDynamicDriver opts must be a plain object', {
      code: 'KB_INVALID_OPTIONS',
      statusCode: 400,
    });
  }

  const normalizedSource = validateSourceConfig(source, {
    expectedBackend: 'dynamic',
    allowedTransports: ['rest-api'],
  });

  const pinnedOrigin = extractOrigin(normalizedSource.uri);
  const baseUrl = normalizeBaseUrl(normalizedSource.uri);
  const hostKey = new URL(pinnedOrigin).host.toLowerCase();
  const maxBytes = opts.maxBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  const aclCache = opts.aclCache ?? new AclCache();
  const shardCache = opts.shardCache ?? new PartitionedShardCache();
  const pinnedUpdatedAtByToken = new Map();

  let ssrfGuard;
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

  let cachedHeads = null;
  let cachedHeadsEtag = null;
  let cachedManifest = null;
  let cachedManifestEtag = null;
  let cachedActiveSha = null;

  function resolvePackIdForRequest(explicitPackId) {
    const candidate = explicitPackId ?? normalizedSource.packId ?? normalizedSource.id;
    if (!candidate) {
      throw new DriverError(
        'Dynamic driver requires source.packId (or source.id) to address pack routes',
        { code: 'KB_PACK_ID_REQUIRED', statusCode: 400 }
      );
    }
    return validatePackId(candidate);
  }

  function invalidateAclOnAuthError(status, aclScope) {
    if (status !== 401 && status !== 403) return;
    const sourceId = normalizedSource.id ?? normalizedSource.packId ?? pinnedOrigin;
    const selector = opts.principalId
      ? { principalId: opts.principalId, sourceId, aclScope }
      : { sourceId };
    aclCache.invalidateOnStatus(status, selector);
  }

  async function apiFetch(method, routePath, { body, ifNoneMatch, aclScope = 'pack:read', extraHeaders = {} } = {}) {
    const targetUrl = `${baseUrl}${routePath}`;
    const targetOrigin = extractOrigin(targetUrl);
    if (targetOrigin !== pinnedOrigin) {
      throw new DriverError(
        `Dynamic REST API request origin '${targetOrigin}' escaped pinned origin '${pinnedOrigin}'`,
        { code: 'KB_SSRF_ORIGIN_DENIED', statusCode: 403 }
      );
    }

    const { token } = await resolveDriverAuthAndTls(normalizedSource, {
      ...opts,
      resolveAuthFn: resolveAuth,
      tlsOptions: opts.tlsOptions ?? tlsOptions,
    });

    const headers = {
      Accept: 'application/json, application/x-ndjson',
      ...extraHeaders,
    };

    if (token && targetOrigin === pinnedOrigin) {
      headers.Authorization = `Bearer ${token}`;
    }
    if (typeof ifNoneMatch === 'string' && ifNoneMatch.length > 0) {
      headers['If-None-Match'] = ifNoneMatch;
    }

    let encodedBody;
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json; charset=utf-8';
      encodedBody = JSON.stringify(body);
    }

    const signal =
      opts.signal ??
      (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
        ? AbortSignal.timeout(normalizedSource.timeoutMs)
        : undefined);

    const response = await ssrfGuard.safeFetch(targetUrl, {
      method,
      headers,
      redirect: 'manual',
      ...(encodedBody !== undefined ? { body: encodedBody } : {}),
      ...(signal ? { signal } : {}),
    });

    if (response.status === 401 || response.status === 403) {
      invalidateAclOnAuthError(response.status, aclScope);
      let errPayload = null;
      try {
        errPayload = JSON.parse(await readBoundedText(response, maxBytes));
      } catch {
        // Ignore parse failure on error body
      }
      throw new DriverError(
        errPayload?.error || `Dynamic REST API rejected request with status ${response.status}`,
        {
          code: errPayload?.code || (response.status === 401 ? 'KB_UNAUTHORIZED' : 'KB_FORBIDDEN'),
          statusCode: response.status,
        }
      );
    }

    return response;
  }

  async function parseErrorAndThrow(response, fallbackMessage) {
    let errPayload = null;
    try {
      errPayload = JSON.parse(await readBoundedText(response, maxBytes));
    } catch {
      // Ignore parse failure
    }
    const defaultCode = response.status === 409 ? 'KB_ENTRY_CONFLICT' : 'KB_HTTP_ERROR';
    throw new DriverError(errPayload?.error || `${fallbackMessage} (status ${response.status})`, {
      code: errPayload?.code || defaultCode,
      statusCode: response.status,
    });
  }

  async function getCatalogHeads(reqOpts = {}) {
    const queryParts = [];
    if (typeof reqOpts.packId === 'string' && reqOpts.packId.length > 0) {
      queryParts.push(`packId=${encodeURIComponent(validatePackId(reqOpts.packId))}`);
    } else if (Array.isArray(reqOpts.sources) && reqOpts.sources.length > 0) {
      const cleaned = reqOpts.sources.map((s) => validatePackId(s));
      queryParts.push(`sources=${encodeURIComponent(cleaned.join(','))}`);
    }
    const qs = queryParts.length > 0 ? `?${queryParts.join('&')}` : '';
    const ifNoneMatch =
      reqOpts.ifNoneMatch !== undefined ? reqOpts.ifNoneMatch : reqOpts.useCachedEtag ? cachedHeadsEtag : undefined;

    const response = await apiFetch('GET', `/v1/catalog/heads${qs}`, {
      ifNoneMatch,
      aclScope: 'pack:read',
    });

    if (response.status === 304) {
      return {
        notModified: true,
        etag: response.headers.get('etag') ?? cachedHeadsEtag,
        heads: cachedHeads ?? [],
      };
    }

    if (response.status !== 200) {
      await parseErrorAndThrow(response, 'GET /v1/catalog/heads failed');
    }

    const payload = JSON.parse(await readBoundedText(response, maxBytes));
    const etag = response.headers.get('etag') ?? payload.etag ?? null;
    const heads = Array.isArray(payload.heads) ? payload.heads : [];
    cachedHeads = heads;
    cachedHeadsEtag = etag;
    return {
      notModified: false,
      etag,
      heads,
    };
  }

  async function fetchManifestEnvelope(reqOpts = {}) {
    const packId = resolvePackIdForRequest(reqOpts.packId);
    const ifNoneMatch =
      reqOpts.ifNoneMatch !== undefined
        ? reqOpts.ifNoneMatch
        : reqOpts.useCachedEtag
          ? cachedManifestEtag
          : undefined;

    const response = await apiFetch('GET', `/v1/packs/${encodeURIComponent(packId)}/manifest`, {
      ifNoneMatch,
      aclScope: 'pack:read',
    });

    if (response.status === 304 && cachedManifest) {
      return {
        ...cachedManifest,
        notModified: true,
      };
    }

    if (response.status !== 200) {
      await parseErrorAndThrow(response, `GET /v1/packs/${packId}/manifest failed`);
    }

    const payload = JSON.parse(await readBoundedText(response, maxBytes));
    assertValidSchema('pack', payload.packJson);
    const envelope = {
      sourceKey: payload.sourceKey ?? normalizedSource.id ?? packId,
      packId: payload.packJson.packId,
      activeSha: payload.activeSha,
      trust: effectiveTrust(normalizedSource.trust, payload.trust ?? payload.packJson.trust),
      etag: response.headers.get('etag') ?? payload.etag,
      updatedAt: payload.updatedAt ?? payload.packJson.updatedAt,
      packJson: payload.packJson,
      notModified: false,
    };
    cachedManifest = envelope;
    cachedManifestEtag = envelope.etag;
    cachedActiveSha = envelope.activeSha;
    return envelope;
  }

  async function getManifest(reqOpts = {}) {
    const env = await fetchManifestEnvelope(reqOpts);
    return env.packJson;
  }

  async function getHead(reqOpts = {}) {
    const env = await fetchManifestEnvelope(reqOpts);
    return normalizeRepoHead(
      {
        sourceKey: normalizedSource.id ?? env.sourceKey ?? env.packId,
        packId: env.packId,
        activeSha: env.activeSha,
        trust: env.trust,
        etag: env.etag,
        updatedAt: env.updatedAt,
        packJson: env.packJson,
      },
      { sourceTrust: normalizedSource.trust }
    );
  }

  async function getIndex(kind, reqOpts = {}) {
    assertValidIndexKind(kind);
    const packId = resolvePackIdForRequest(reqOpts.packId);
    const activeSha = reqOpts.activeSha ?? cachedActiveSha ?? (await fetchManifestEnvelope({ packId })).activeSha;

    const cacheKey = {
      host: hostKey,
      projectId: packId,
      activeSha,
      shardKind: `index:${kind}`,
    };

    if (reqOpts.bypassCache !== true) {
      const cached = shardCache.get(cacheKey);
      if (cached !== undefined) {
        return cached;
      }
    }

    const response = await apiFetch(
      'GET',
      `/v1/packs/${encodeURIComponent(packId)}/index/${encodeURIComponent(kind)}`,
      { aclScope: 'pack:read' }
    );

    if (response.status !== 200) {
      await parseErrorAndThrow(response, `GET /v1/packs/${packId}/index/${kind} failed`);
    }

    const text = await readBoundedText(response, maxBytes);
    const parsed = parseJsonl(text, { schema: INDEX_KIND_SCHEMAS[kind] });
    const headerSha = response.headers.get('x-kb-active-sha') ?? activeSha;
    shardCache.set(
      { host: hostKey, projectId: packId, activeSha: headerSha, shardKind: `index:${kind}` },
      parsed
    );
    return parsed;
  }

  async function readEntry(entryId, readOpts = {}) {
    if (readOpts !== undefined && !isPlainObject(readOpts)) {
      throw new DriverError('readEntry opts must be a plain object', {
        code: 'KB_INVALID_OPTIONS',
        statusCode: 400,
      });
    }

    const env = await fetchManifestEnvelope({ packId: readOpts.packId });
    const packId = env.packId;
    const effective = env.trust;
    const sourceId = normalizedSource.id ?? packId;
    validateEntryId(packId, entryId);

    const [rawEntries, tombstones, tagRows, phraseRows] = await Promise.all([
      getIndex('entries', { packId, activeSha: env.activeSha }),
      getIndex('tombstones', { packId, activeSha: env.activeSha }),
      getIndex('tags', { packId, activeSha: env.activeSha }),
      getIndex('phrases', { packId, activeSha: env.activeSha }),
    ]);
    const entries = joinEntryRollups(rawEntries, tagRows, phraseRows);
    const matched = entries.find((item) => item.id === entryId);
    const tombstoned = isEntryTombstoned(packId, effective, entryId, tombstones);

    const includeBody = readOpts.includeBody === true;
    if (!includeBody) {
      if (!matched) {
        if (tombstoned && readOpts.includeTombstoned === true) {
          return normalizeEntryRecord(
            { id: entryId, title: '', category: '', tags: [], phrases: [], updatedAt: env.updatedAt },
            {
              includeBody: false,
              packId,
              sourceId,
              trust: effective,
              tombstoned: true,
            }
          );
        }
        return null;
      }
      if (tombstoned && readOpts.includeTombstoned !== true) {
        return null;
      }

      return normalizeEntryRecord(matched, {
        includeBody: false,
        packId,
        sourceId,
        trust: effective,
        tombstoned,
      });
    }

    if (tombstoned && readOpts.includeTombstoned !== true) {
      return null;
    }

    const response = await apiFetch(
      'GET',
      `/v1/packs/${encodeURIComponent(packId)}/entries/${encodeURIComponent(entryId)}`,
      { aclScope: 'pack:read', extraHeaders: { Accept: 'text/markdown' } }
    );

    if (response.status === 404) {
      return null;
    }
    if (response.status !== 200) {
      await parseErrorAndThrow(response, `GET /v1/packs/${packId}/entries/${entryId} failed`);
    }

    const received = Buffer.from(await response.arrayBuffer());
    if (received.byteLength > maxBytes) {
      throw new DriverError(`Dynamic REST API response exceeded ${maxBytes} bytes`, {
        code: 'KB_RESPONSE_TOO_LARGE',
        statusCode: 413,
      });
    }
    const etag = response.headers.get('etag') ?? '';
    const etagMatch = /^"sha256:([0-9a-f]{64})"$/.exec(etag.trim());
    const actualDigest = crypto.createHash('sha256').update(received).digest('hex');
    if (!etagMatch || etagMatch[1] !== actualDigest) {
      throw new DriverError('Dynamic entry digest does not match the ETag sha256 header', {
        code: 'KB_ENTRY_DIGEST_MISMATCH',
        statusCode: 502,
      });
    }
    const parsed = parseLine1Header(received, { packId });
    if (parsed.header.id !== entryId) {
      throw new DriverError(
        `Dynamic entry header id '${parsed.header.id}' does not match requested '${entryId}'`,
        { code: 'KB_ENTRY_ID_MISMATCH', statusCode: 502 }
      );
    }
    const baseMeta = matched ?? { ...parsed.header, path: `${entryId.slice(packId.length + 1)}.md` };
    return normalizeEntryRecord(baseMeta, {
      includeBody: true,
      packId,
      sourceId,
      trust: effective,
      tombstoned,
      bodyMd: parsed.bodyMd,
    });
  }

  async function query(queryOpts = {}) {
    if (queryOpts !== undefined && !isPlainObject(queryOpts)) {
      throw new DriverError('query opts must be a plain object', {
        code: 'KB_INVALID_OPTIONS',
        statusCode: 400,
      });
    }

    const env = await fetchManifestEnvelope({ packId: queryOpts.packId });
    const packId = env.packId;
    const effective = env.trust;
    const sourceId = normalizedSource.id ?? packId;

    const [rawEntries, tombstones, tagRows, phraseRows] = await Promise.all([
      getIndex('entries', { packId, activeSha: env.activeSha }),
      getIndex('tombstones', { packId, activeSha: env.activeSha }),
      getIndex('tags', { packId, activeSha: env.activeSha }),
      getIndex('phrases', { packId, activeSha: env.activeSha }),
    ]);
    const entries = joinEntryRollups(rawEntries, tagRows, phraseRows);

    const includeBody = queryOpts.includeBody === true;
    const rawResult = queryPack(
      {
        pack: env.packJson,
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
        const full = await readEntry(entry.id, {
          packId,
          includeBody: true,
          includeTombstoned: queryOpts.includeTombstoned === true,
        });
        entry.bodyMd = full ? full.bodyMd : '';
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

  async function saveEntry(entry, saveOpts = {}) {
    if (normalizedSource.mode !== 'rw') {
      throw new DriverError("Dynamic source is configured as read-only ('ro'); saveEntry rejected", {
        code: 'KB_DRIVER_READ_ONLY',
        statusCode: 405,
      });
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

    const packId = resolvePackIdForRequest(saveOpts.packId);
    validateEntryId(packId, entry.meta.id);

    const isDryRun = saveOpts.dryRun === true;
    const dryRunToken = saveOpts.dryRunToken;
    if (!isDryRun && (typeof dryRunToken !== 'string' || dryRunToken.trim().length === 0)) {
      throw new DriverError('Remote saveEntry requires a 2-step dryRunToken confirmation', {
        code: 'KB_TOKEN_MISSING',
        statusCode: 400,
      });
    }

    const pinnedMeta = { ...entry.meta };
    if (entry.meta.evidenceTier !== undefined) {
      pinnedMeta.evidenceTier = entry.meta.evidenceTier;
    }
    if (entry.meta.provenance !== undefined) {
      pinnedMeta.provenance = entry.meta.provenance;
    }
    if (pinnedMeta.updatedAt === undefined) {
      const pinnedExisting =
        typeof dryRunToken === 'string' ? pinnedUpdatedAtByToken.get(dryRunToken) : undefined;
      const pinnedUpdatedAt = pinnedExisting ?? new Date().toISOString();
      pinnedMeta.updatedAt = pinnedUpdatedAt;
      if (Object.isExtensible(entry.meta)) {
        entry.meta.updatedAt = pinnedUpdatedAt;
      }
    }
    const payload = {
      meta: pinnedMeta,
      bodyMd: entry.bodyMd ?? '',
      ...(entry.path !== undefined ? { path: entry.path } : {}),
      ...(saveOpts.expectedSha256 !== undefined ? { expectedSha256: saveOpts.expectedSha256 } : {}),
      ...(saveOpts.ifAbsent === true ? { ifAbsent: true } : {}),
      ...(isDryRun ? { dryRun: true } : { dryRunToken }),
    };

    const response = await apiFetch('POST', `/v1/packs/${encodeURIComponent(packId)}/entries`, {
      body: payload,
      aclScope: 'pack:write',
    });

    if (response.status !== 200 && response.status !== 201) {
      await parseErrorAndThrow(response, `POST /v1/packs/${packId}/entries failed`);
    }

    const result = JSON.parse(await readBoundedText(response, maxBytes));
    if (isDryRun) {
      if (typeof result?.dryRunToken === 'string' && typeof pinnedMeta.updatedAt === 'string') {
        if (pinnedUpdatedAtByToken.size >= 1000) {
          const oldestKey = pinnedUpdatedAtByToken.keys().next().value;
          if (oldestKey !== undefined) pinnedUpdatedAtByToken.delete(oldestKey);
        }
        pinnedUpdatedAtByToken.set(result.dryRunToken, pinnedMeta.updatedAt);
      }
    } else {
      if (typeof dryRunToken === 'string') {
        pinnedUpdatedAtByToken.delete(dryRunToken);
      }
      cachedManifest = null;
      cachedManifestEtag = null;
      cachedActiveSha = result.activeSha ?? null;
      shardCache.invalidatePartition(hostKey, packId);
    }
    return result;
  }

  async function removeEntry(entryId, removeOpts = {}) {
    if (normalizedSource.mode !== 'rw') {
      throw new DriverError("Dynamic source is configured as read-only ('ro'); removeEntry rejected", {
        code: 'KB_DRIVER_READ_ONLY',
        statusCode: 405,
      });
    }
    if (!isPlainObject(removeOpts)) {
      throw new DriverError('removeEntry opts must be a plain object', {
        code: 'KB_INVALID_OPTIONS',
        statusCode: 400,
      });
    }

    const packId = resolvePackIdForRequest(removeOpts.packId);
    validateEntryId(packId, entryId);

    const isDryRun = removeOpts.dryRun === true;
    const dryRunToken = removeOpts.dryRunToken;
    if (!isDryRun && (typeof dryRunToken !== 'string' || dryRunToken.trim().length === 0)) {
      throw new DriverError('Remote removeEntry requires a 2-step dryRunToken confirmation', {
        code: 'KB_TOKEN_MISSING',
        statusCode: 400,
      });
    }

    const reasonCode = reasonCodeFor(removeOpts.reasonCode ?? removeOpts.reason ?? 'removed');
    if (reasonCode === 'superseded' && (typeof removeOpts.replacedBy !== 'string' || removeOpts.replacedBy.length === 0)) {
      throw new DriverError('superseded requires replacedBy', { code: 'KB_INVALID_TOOL_ARGS', statusCode: 400 });
    }
    const payload = {
      reasonCode,
      ...(removeOpts.targetTrust !== undefined ? { targetTrust: removeOpts.targetTrust } : {}),
      ...(removeOpts.emitterTrust !== undefined ? { emitterTrust: removeOpts.emitterTrust } : {}),
      ...(removeOpts.emitterPackId !== undefined ? { emitterPackId: removeOpts.emitterPackId } : {}),
      ...(removeOpts.replacedBy !== undefined ? { replacedBy: removeOpts.replacedBy } : {}),
      ...(isDryRun ? { dryRun: true } : { dryRunToken }),
    };

    const response = await apiFetch(
      'DELETE',
      `/v1/packs/${encodeURIComponent(packId)}/entries/${encodeURIComponent(entryId)}`,
      {
        body: payload,
        aclScope: 'pack:write',
      }
    );

    if (response.status !== 200) {
      await parseErrorAndThrow(response, `DELETE /v1/packs/${packId}/entries/${entryId} failed`);
    }

    const result = JSON.parse(await readBoundedText(response, maxBytes));
    if (!isDryRun) {
      cachedManifest = null;
      cachedManifestEtag = null;
      cachedActiveSha = result.activeSha ?? null;
      shardCache.invalidatePartition(hostKey, packId);
    }
    return result;
  }

  async function getCatalogSources() {
    const response = await apiFetch('GET', '/v1/catalog/sources', {
      aclScope: 'catalog:read',
    });
    if (response.status !== 200) {
      await parseErrorAndThrow(response, 'GET /v1/catalog/sources failed');
    }
    return JSON.parse(await readBoundedText(response, maxBytes));
  }

  async function putCatalogSources(ops) {
    if (!Array.isArray(ops)) {
      throw new DriverError('putCatalogSources expects an array of subscription operations', {
        code: 'KB_INVALID_OPTIONS',
        statusCode: 400,
      });
    }
    const response = await apiFetch('PUT', '/v1/catalog/sources', {
      body: { ops },
      aclScope: 'catalog:write',
    });
    if (response.status !== 200) {
      await parseErrorAndThrow(response, 'PUT /v1/catalog/sources failed');
    }
    return JSON.parse(await readBoundedText(response, maxBytes));
  }

  async function sync() {
    cachedManifest = null;
    const head = await getHead();
    return {
      ok: true,
      head,
    };
  }

  return Object.freeze({
    backend: 'dynamic',
    transport: 'rest-api',
    source: normalizedSource,
    aclCache,
    shardCache,
    getCatalogHeads,
    getCatalogSources,
    putCatalogSources,
    getHead,
    getManifest,
    getIndex,
    readEntry,
    query,
    saveEntry,
    removeEntry,
    sync,
  });
}
