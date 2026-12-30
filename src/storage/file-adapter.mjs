import crypto from 'node:crypto';

import {
  KB_STORAGE_METHODS,
  MAX_LEASE_TTL_MS,
  StorageError,
  assertKbStorageImplementation,
  isPlainObject,
} from './contract.mjs';
import {
  assertValidEntityRow,
  cloneValidatedJsonValue,
  isUlid,
  isValidIsoDateTime,
  normalizeJsonObject,
} from './entities.mjs';
import {
  claimDueScheduleCas as execClaimDueScheduleCas,
  reapExpiredLeases as execReapExpiredLeases,
  releaseLease as execReleaseLease,
  renewLease as execRenewLease,
  tryAcquireLease as execTryAcquireLease,
  tryConsumeDailyQuota as execTryConsumeDailyQuota,
} from './file-leases-schedules.mjs';
import {
  assertSafeKeyString,
  atomicWriteJsonl,
  encodeCompoundKey,
  ensureSafeStorageRoot,
  readJsonlIfExists,
  resolveSafeStoragePath,
  safeUnlinkIfExists,
} from './path-safety.mjs';
import { serializeJsonl } from '../core/jsonl.mjs';

const RECEIPT_LOG_KEY = '__global_receipt_log__';
const DEFAULT_RECEIPT_QUERY_LIMIT = 50;
const MAX_RECEIPT_QUERY_LIMIT = 500;

const FILE_ADAPTER_CAPABILITIES = Object.freeze({
  multiPod: false,
  scheduler: false,
});

function computeDefaultHeadEtag(sourceKey, activeSha, packJson) {
  const hash = crypto
    .createHash('sha256')
    .update(`${sourceKey}\n${activeSha}\n${JSON.stringify(packJson)}`, 'utf8')
    .digest('hex')
    .slice(0, 24);
  return `"sha256-${hash}"`;
}

function normalizeEntryShardInputRow(sourceKey, commitSha, rawRow, idx) {
  if (!isPlainObject(rawRow) || Object.getOwnPropertySymbols(rawRow).length > 0) {
    throw new StorageError(`Entry row at index ${idx} must be a plain object`, {
      code: 'KB_VALIDATION_ERROR',
      statusCode: 400,
    });
  }

  let entryId;
  let payload;

  if (Object.prototype.hasOwnProperty.call(rawRow, 'payloadJson')) {
    for (const key of Object.keys(rawRow)) {
      if (
        key !== 'sourceKey' &&
        key !== 'commitSha' &&
        key !== 'entryId' &&
        key !== 'payloadJson'
      ) {
        throw new StorageError(`Unexpected property '${key}' in KbEntryRow at index ${idx}`, {
          code: 'KB_VALIDATION_ERROR',
          statusCode: 400,
        });
      }
    }
    if (rawRow.sourceKey !== undefined && rawRow.sourceKey !== sourceKey) {
      throw new StorageError(`KbEntryRow.sourceKey mismatch at index ${idx}`, {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
      });
    }
    if (rawRow.commitSha !== undefined && rawRow.commitSha !== commitSha) {
      throw new StorageError(`KbEntryRow.commitSha mismatch at index ${idx}`, {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
      });
    }
    payload = normalizeJsonObject(rawRow.payloadJson, `rows[${idx}].payloadJson`);
    entryId = rawRow.entryId ?? payload.meta?.id;
  } else {
    for (const key of Object.keys(rawRow)) {
      if (
        key !== 'entryId' &&
        key !== 'meta' &&
        key !== 'bodyMd' &&
        key !== 'tombstoned'
      ) {
        throw new StorageError(`Unexpected property '${key}' in entry shard row at index ${idx}`, {
          code: 'KB_VALIDATION_ERROR',
          statusCode: 400,
        });
      }
    }
    const meta = normalizeJsonObject(rawRow.meta, `rows[${idx}].meta`, {
      allowJsonString: false,
    });
    entryId = rawRow.entryId ?? meta.id;
    payload = {
      meta,
      bodyMd:
        rawRow.bodyMd === undefined && rawRow.tombstoned === true ? '' : rawRow.bodyMd,
      tombstoned: rawRow.tombstoned === undefined ? false : rawRow.tombstoned,
    };
  }

  if (
    typeof rawRow.entryId === 'string' &&
    isPlainObject(payload?.meta) &&
    typeof payload.meta.id === 'string' &&
    rawRow.entryId !== payload.meta.id
  ) {
    throw new StorageError(
      `Entry row at index ${idx} has mismatched entryId ('${rawRow.entryId}') vs meta.id ('${payload.meta.id}')`,
      {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
      }
    );
  }

  const canonical = {
    sourceKey,
    commitSha,
    entryId,
    payloadJson: payload,
  };
  assertValidEntityRow('KbEntryRow', canonical);
  return canonical;
}

function normalizeEdgeInputRow(sourceKey, commitSha, rawEdge, idx) {
  if (!isPlainObject(rawEdge) || Object.getOwnPropertySymbols(rawEdge).length > 0) {
    throw new StorageError(`Edge row at index ${idx} must be a plain object`, {
      code: 'KB_VALIDATION_ERROR',
      statusCode: 400,
    });
  }

  if (rawEdge.sourceKey !== undefined && rawEdge.sourceKey !== sourceKey) {
    throw new StorageError(`RepoEdgeRow.sourceKey mismatch at index ${idx}`, {
      code: 'KB_VALIDATION_ERROR',
      statusCode: 400,
    });
  }
  if (rawEdge.commitSha !== undefined && rawEdge.commitSha !== commitSha) {
    throw new StorageError(`RepoEdgeRow.commitSha mismatch at index ${idx}`, {
      code: 'KB_VALIDATION_ERROR',
      statusCode: 400,
    });
  }

  const hasCanonical =
    Object.prototype.hasOwnProperty.call(rawEdge, 'childUri') ||
    Object.prototype.hasOwnProperty.call(rawEdge, 'declaredTrust');

  if (hasCanonical) {
    for (const key of Object.keys(rawEdge)) {
      if (
        key !== 'sourceKey' &&
        key !== 'commitSha' &&
        key !== 'childUri' &&
        key !== 'declaredTrust'
      ) {
        throw new StorageError(`Unexpected property '${key}' in RepoEdgeRow at index ${idx}`, {
          code: 'KB_VALIDATION_ERROR',
          statusCode: 400,
        });
      }
    }
    const row = {
      sourceKey,
      commitSha,
      childUri: rawEdge.childUri,
      declaredTrust: rawEdge.declaredTrust,
    };
    assertValidEntityRow('RepoEdgeRow', row);
    return row;
  }

  const row = {
    sourceKey,
    commitSha,
    childUri: rawEdge.uri,
    declaredTrust: rawEdge.trust,
  };
  assertValidEntityRow('RepoEdgeRow', row);
  return row;
}

export class KbStorage_File {
  static capabilities = FILE_ADAPTER_CAPABILITIES;
  static methods = KB_STORAGE_METHODS;
  static maxLeaseTtlMs = MAX_LEASE_TTL_MS;

  constructor(rootDir, opts = {}) {
    if (opts !== undefined && !isPlainObject(opts)) {
      throw new StorageError('KbStorage_File options must be a plain object', {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
      });
    }
    if (opts.now !== undefined && typeof opts.now !== 'function') {
      throw new StorageError('opts.now must be a clock function returning Date, epoch ms, or ISO string', {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
      });
    }

    ensureSafeStorageRoot(rootDir);
    this.rootDir = rootDir;
    this._nowFn = opts.now ?? (() => new Date());

    Object.defineProperty(this, 'capabilities', {
      value: FILE_ADAPTER_CAPABILITIES,
      writable: false,
      enumerable: true,
      configurable: false,
    });

    this._leaseCtx = Object.freeze({
      rootDir: this.rootDir,
      nowMs: () => this._nowMs(),
      nowIso: () => this._nowIso(),
    });

    assertKbStorageImplementation(this);
  }

  _nowDate() {
    const raw = this._nowFn();
    const date = raw instanceof Date ? raw : new Date(raw);
    if (Number.isNaN(date.getTime())) {
      throw new StorageError('Injectable clock opts.now() returned an invalid timestamp', {
        code: 'KB_INVALID_CLOCK',
        statusCode: 500,
      });
    }
    return date;
  }

  _nowMs() {
    return this._nowDate().getTime();
  }

  _nowIso() {
    return this._nowDate().toISOString();
  }

  _registerShardCommit(sourceKey, commitSha) {
    const refPath = resolveSafeStoragePath(this.rootDir, 'shard_refs', sourceKey);
    const existing = readJsonlIfExists(refPath) ?? [];
    const shas = new Set();
    for (const r of existing) {
      if (r && typeof r.commitSha === 'string' && r.commitSha.length > 0) {
        shas.add(r.commitSha);
      }
    }
    if (!shas.has(commitSha)) {
      shas.add(commitSha);
      const next = [...shas].sort().map((sha) => ({ sourceKey, commitSha: sha }));
      atomicWriteJsonl(refPath, next);
    }
  }

  async getRepoHead(sourceKey) {
    assertSafeKeyString(sourceKey, 'sourceKey');
    const filePath = resolveSafeStoragePath(this.rootDir, 'heads', sourceKey);
    const rows = readJsonlIfExists(filePath);
    if (!rows || rows.length === 0) {
      return null;
    }
    const row = rows[0];
    assertValidEntityRow('RepoHead', row);
    return structuredClone(row);
  }

  async putRepoHead(head, expectedActiveSha) {
    if (!isPlainObject(head) || Object.getOwnPropertySymbols(head).length > 0) {
      throw new StorageError('putRepoHead head must be a plain object', {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
      });
    }
    if (
      expectedActiveSha !== undefined &&
      expectedActiveSha !== null &&
      (typeof expectedActiveSha !== 'string' ||
        expectedActiveSha.length === 0 ||
        expectedActiveSha.includes('\0'))
    ) {
      throw new StorageError(
        'putRepoHead expectedActiveSha must be null, undefined, or a non-empty safe string',
        {
          code: 'KB_VALIDATION_ERROR',
          statusCode: 400,
        }
      );
    }

    const sourceKey = assertSafeKeyString(head.sourceKey, 'head.sourceKey');
    const packJson = normalizeJsonObject(head.packJson, 'head.packJson');
    const updatedAt = head.updatedAt !== undefined ? head.updatedAt : this._nowIso();
    const etag =
      head.etag !== undefined
        ? head.etag
        : computeDefaultHeadEtag(sourceKey, head.activeSha, packJson);

    const candidate = {
      ...head,
      packJson,
      updatedAt,
      etag,
    };
    assertValidEntityRow('RepoHead', candidate);

    const filePath = resolveSafeStoragePath(this.rootDir, 'heads', sourceKey);
    const existingRows = readJsonlIfExists(filePath);
    const current = existingRows && existingRows.length > 0 ? existingRows[0] : null;

    const currentSha = current ? current.activeSha : null;
    const expectedSha = expectedActiveSha === undefined ? null : expectedActiveSha;
    if (currentSha !== expectedSha) {
      throw new StorageError(
        `RepoHead CAS conflict for '${sourceKey}': expected activeSha=${String(expectedSha)}, actual=${String(currentSha)}`,
        {
          code: 'KB_CAS_CONFLICT',
          statusCode: 409,
          details: {
            sourceKey,
            expectedActiveSha: expectedSha,
            actualActiveSha: currentSha,
          },
        }
      );
    }

    atomicWriteJsonl(filePath, [candidate]);
    return cloneValidatedJsonValue(candidate, 'RepoHead');
  }

  async writeEntryShard(sourceKey, commitSha, rows) {
    assertSafeKeyString(sourceKey, 'sourceKey');
    assertSafeKeyString(commitSha, 'commitSha');
    if (!Array.isArray(rows)) {
      throw new StorageError('writeEntryShard rows must be an array', {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
      });
    }

    const seenIds = new Set();
    const normalized = [];
    for (let i = 0; i < rows.length; i += 1) {
      const canonicalRow = normalizeEntryShardInputRow(sourceKey, commitSha, rows[i], i);
      if (seenIds.has(canonicalRow.entryId)) {
        throw new StorageError(
          `Duplicate entryId '${canonicalRow.entryId}' in shard (${sourceKey}, ${commitSha})`,
          {
            code: 'KB_DUPLICATE_ENTRY_ID',
            statusCode: 400,
          }
        );
      }
      seenIds.add(canonicalRow.entryId);
      normalized.push(canonicalRow);
    }

    normalized.sort((a, b) => (a.entryId < b.entryId ? -1 : a.entryId > b.entryId ? 1 : 0));

    const shardKey = encodeCompoundKey(sourceKey, commitSha);
    const shardPath = resolveSafeStoragePath(this.rootDir, 'entries', shardKey);
    const existing = readJsonlIfExists(shardPath);

    if (existing !== null) {
      if (serializeJsonl(existing) === serializeJsonl(normalized)) {
        this._registerShardCommit(sourceKey, commitSha);
        return {
          sourceKey,
          commitSha,
          count: normalized.length,
          idempotent: true,
        };
      }
      throw new StorageError(
        `Entry shard (${sourceKey}, ${commitSha}) is immutable and already exists with different content`,
        {
          code: 'KB_SHARD_IMMUTABLE_CONFLICT',
          statusCode: 409,
        }
      );
    }

    atomicWriteJsonl(shardPath, normalized);
    this._registerShardCommit(sourceKey, commitSha);

    return {
      sourceKey,
      commitSha,
      count: normalized.length,
      idempotent: false,
    };
  }

  async readEntryShard(sourceKey, commitSha, filter = {}) {
    assertSafeKeyString(sourceKey, 'sourceKey');
    assertSafeKeyString(commitSha, 'commitSha');
    if (!isPlainObject(filter)) {
      throw new StorageError('readEntryShard filter must be a plain object', {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
      });
    }

    if (filter.includeBody !== undefined && typeof filter.includeBody !== 'boolean') {
      throw new StorageError('filter.includeBody must be a boolean when provided', {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
      });
    }
    if (filter.includeTombstoned !== undefined && typeof filter.includeTombstoned !== 'boolean') {
      throw new StorageError('filter.includeTombstoned must be a boolean when provided', {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
      });
    }
    if (filter.offset !== undefined && (!Number.isSafeInteger(filter.offset) || filter.offset < 0)) {
      throw new StorageError('filter.offset must be a non-negative integer', {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
      });
    }
    if (filter.limit !== undefined && (!Number.isSafeInteger(filter.limit) || filter.limit < 0)) {
      throw new StorageError('filter.limit must be a non-negative integer', {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
      });
    }

    const shardKey = encodeCompoundKey(sourceKey, commitSha);
    const shardPath = resolveSafeStoragePath(this.rootDir, 'entries', shardKey);
    const rows = readJsonlIfExists(shardPath);
    if (!rows || rows.length === 0) {
      return [];
    }

    const includeBody = filter.includeBody === true;
    const includeTombstoned = filter.includeTombstoned !== false;

    const matched = [];
    for (const row of rows) {
      if (filter.entryId !== undefined && row.entryId !== filter.entryId) {
        continue;
      }

      const payload =
        typeof row.payloadJson === 'string' ? JSON.parse(row.payloadJson) : row.payloadJson;

      if (!includeTombstoned && payload.tombstoned === true) {
        continue;
      }
      if (filter.category !== undefined && payload.meta?.category !== filter.category) {
        continue;
      }
      if (
        filter.tag !== undefined &&
        !(Array.isArray(payload.meta?.tags) && payload.meta.tags.includes(filter.tag))
      ) {
        continue;
      }

      if (includeBody) {
        matched.push({
          entryId: row.entryId,
          meta: structuredClone(payload.meta),
          bodyMd: payload.bodyMd,
          tombstoned: payload.tombstoned,
        });
      } else {
        matched.push({
          entryId: row.entryId,
          meta: structuredClone(payload.meta),
          tombstoned: payload.tombstoned,
        });
      }
    }

    const offset = filter.offset ?? 0;
    if (filter.limit !== undefined) {
      return matched.slice(offset, offset + filter.limit);
    }
    return offset > 0 ? matched.slice(offset) : matched;
  }

  async pruneOldShards(sourceKey, keepShas = []) {
    assertSafeKeyString(sourceKey, 'sourceKey');
    if (!Array.isArray(keepShas) && !(keepShas instanceof Set)) {
      throw new StorageError('pruneOldShards keepShas must be an Array or Set of commit SHAs', {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
      });
    }

    const protectedShas = new Set();
    for (const sha of keepShas) {
      assertSafeKeyString(sha, 'keepShas item');
      protectedShas.add(sha);
    }

    const currentHead = await this.getRepoHead(sourceKey);
    if (currentHead && typeof currentHead.activeSha === 'string') {
      protectedShas.add(currentHead.activeSha);
    }

    const refPath = resolveSafeStoragePath(this.rootDir, 'shard_refs', sourceKey);
    const refRows = readJsonlIfExists(refPath) ?? [];
    const knownShas = new Set();
    for (const r of refRows) {
      if (r && typeof r.commitSha === 'string' && r.commitSha.length > 0) {
        knownShas.add(r.commitSha);
      }
    }

    const prunedShas = [];
    const keptShas = [];

    for (const sha of [...knownShas].sort()) {
      if (protectedShas.has(sha)) {
        keptShas.push(sha);
        continue;
      }

      const shardKey = encodeCompoundKey(sourceKey, sha);
      const entryPath = resolveSafeStoragePath(this.rootDir, 'entries', shardKey);
      const edgePath = resolveSafeStoragePath(this.rootDir, 'edges', shardKey);

      safeUnlinkIfExists(entryPath);
      safeUnlinkIfExists(edgePath);
      prunedShas.push(sha);
    }

    const remainingRefRows = keptShas.map((commitSha) => ({ sourceKey, commitSha }));
    atomicWriteJsonl(refPath, remainingRefRows);

    return {
      sourceKey,
      prunedShas,
      keptShas,
    };
  }

  async writeEdges(sourceKey, commitSha, edges) {
    assertSafeKeyString(sourceKey, 'sourceKey');
    assertSafeKeyString(commitSha, 'commitSha');
    if (!Array.isArray(edges)) {
      throw new StorageError('writeEdges edges must be an array', {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
      });
    }

    const seenUris = new Map();
    const normalized = [];
    for (let i = 0; i < edges.length; i += 1) {
      const row = normalizeEdgeInputRow(sourceKey, commitSha, edges[i], i);
      if (seenUris.has(row.childUri)) {
        const prevTrust = seenUris.get(row.childUri);
        if (prevTrust !== row.declaredTrust) {
          throw new StorageError(
            `Conflicting declaredTrust for duplicate childUri '${row.childUri}' in shard`,
            {
              code: 'KB_DUPLICATE_EDGE_URI',
              statusCode: 400,
            }
          );
        }
        continue;
      }
      seenUris.set(row.childUri, row.declaredTrust);
      normalized.push(row);
    }

    normalized.sort((a, b) => (a.childUri < b.childUri ? -1 : a.childUri > b.childUri ? 1 : 0));

    const shardKey = encodeCompoundKey(sourceKey, commitSha);
    const edgePath = resolveSafeStoragePath(this.rootDir, 'edges', shardKey);
    const existing = readJsonlIfExists(edgePath);

    if (existing !== null) {
      if (serializeJsonl(existing) === serializeJsonl(normalized)) {
        this._registerShardCommit(sourceKey, commitSha);
        return {
          sourceKey,
          commitSha,
          count: normalized.length,
          idempotent: true,
        };
      }
      throw new StorageError(
        `Edge shard (${sourceKey}, ${commitSha}) is immutable and already exists with different content`,
        {
          code: 'KB_SHARD_IMMUTABLE_CONFLICT',
          statusCode: 409,
        }
      );
    }

    atomicWriteJsonl(edgePath, normalized);
    this._registerShardCommit(sourceKey, commitSha);

    return {
      sourceKey,
      commitSha,
      count: normalized.length,
      idempotent: false,
    };
  }

  async readEdges(sourceKey, commitSha) {
    assertSafeKeyString(sourceKey, 'sourceKey');
    assertSafeKeyString(commitSha, 'commitSha');
    const shardKey = encodeCompoundKey(sourceKey, commitSha);
    const edgePath = resolveSafeStoragePath(this.rootDir, 'edges', shardKey);
    const rows = readJsonlIfExists(edgePath);
    if (!rows || rows.length === 0) {
      return [];
    }
    return structuredClone(rows);
  }

  async syncUserSubs(principalId, ops) {
    assertSafeKeyString(principalId, 'principalId');
    const subsPath = resolveSafeStoragePath(this.rootDir, 'subs', principalId);
    const existingRows = readJsonlIfExists(subsPath) ?? [];

    if (ops === undefined) {
      const sorted = structuredClone(existingRows).sort((a, b) =>
        a.sourceId < b.sourceId ? -1 : a.sourceId > b.sourceId ? 1 : 0
      );
      return sorted;
    }

    if (!Array.isArray(ops)) {
      throw new StorageError('syncUserSubs ops must be an array when provided', {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
      });
    }

    const bySource = new Map();
    for (const row of existingRows) {
      bySource.set(row.sourceId, structuredClone(row));
    }

    const nowIso = this._nowIso();

    for (let i = 0; i < ops.length; i += 1) {
      const item = ops[i];
      if (!isPlainObject(item) || Object.getOwnPropertySymbols(item).length > 0) {
        throw new StorageError(`Subscription op at index ${i} must be a plain object`, {
          code: 'KB_VALIDATION_ERROR',
          statusCode: 400,
        });
      }

      const kind = item.op ?? item.type;
      const sourceId = assertSafeKeyString(item.sourceId, `ops[${i}].sourceId`);
      const current = bySource.get(sourceId) ?? null;

      if (kind === 'upsert') {
        const enabled =
          item.enabled !== undefined ? item.enabled : current ? current.enabled : true;
        const pinnedRef =
          item.pinnedRef !== undefined ? item.pinnedRef : current ? current.pinnedRef : null;
        const updatedAt = item.updatedAt !== undefined ? item.updatedAt : nowIso;

        const nextRow = {
          principalId,
          sourceId,
          enabled,
          pinnedRef,
          updatedAt,
        };
        assertValidEntityRow('UserSubRow', nextRow);
        bySource.set(sourceId, nextRow);
      } else if (kind === 'toggle') {
        if (!current) {
          throw new StorageError(
            `Cannot toggle non-existent subscription '${sourceId}' for principal '${principalId}'`,
            {
              code: 'KB_SUB_NOT_FOUND',
              statusCode: 404,
            }
          );
        }
        if (item.enabled !== undefined && typeof item.enabled !== 'boolean') {
          throw new StorageError(`ops[${i}].enabled must be a boolean when provided`, {
            code: 'KB_VALIDATION_ERROR',
            statusCode: 400,
          });
        }
        const nextRow = {
          principalId,
          sourceId,
          enabled: item.enabled !== undefined ? item.enabled : !current.enabled,
          pinnedRef: current.pinnedRef,
          updatedAt: item.updatedAt !== undefined ? item.updatedAt : nowIso,
        };
        assertValidEntityRow('UserSubRow', nextRow);
        bySource.set(sourceId, nextRow);
      } else if (kind === 'remove') {
        bySource.delete(sourceId);
      } else {
        throw new StorageError(`Unsupported subscription operation kind: ${String(kind)}`, {
          code: 'KB_VALIDATION_ERROR',
          statusCode: 400,
        });
      }
    }

    const finalRows = [...bySource.values()].sort((a, b) =>
      a.sourceId < b.sourceId ? -1 : a.sourceId > b.sourceId ? 1 : 0
    );
    atomicWriteJsonl(subsPath, finalRows);
    return structuredClone(finalRows);
  }

  async readPolicySnapshot(scopeKey) {
    assertSafeKeyString(scopeKey, 'scopeKey');
    const policyPath = resolveSafeStoragePath(this.rootDir, 'policies', scopeKey);
    const rows = readJsonlIfExists(policyPath);
    if (!rows || rows.length === 0) {
      return null;
    }
    const row = rows[0];
    assertValidEntityRow('RegPolicyRow', row);
    return structuredClone(row);
  }

  async writePolicySnapshot(scopeKey, policy, expectedVersion) {
    assertSafeKeyString(scopeKey, 'scopeKey');
    const policyJson = normalizeJsonObject(policy, 'policy');

    if (
      expectedVersion !== undefined &&
      expectedVersion !== null &&
      (!Number.isSafeInteger(expectedVersion) || expectedVersion < 0)
    ) {
      throw new StorageError(
        'writePolicySnapshot expectedVersion must be null, undefined, or a non-negative integer',
        {
          code: 'KB_VALIDATION_ERROR',
          statusCode: 400,
        }
      );
    }

    const policyPath = resolveSafeStoragePath(this.rootDir, 'policies', scopeKey);
    const existingRows = readJsonlIfExists(policyPath);
    const current = existingRows && existingRows.length > 0 ? existingRows[0] : null;

    const currentVersion = current ? current.version : 0;
    const expected =
      expectedVersion === undefined || expectedVersion === null ? 0 : expectedVersion;

    if (currentVersion !== expected) {
      throw new StorageError(
        `Policy snapshot CAS conflict for '${scopeKey}': expected version=${expected}, actual=${currentVersion}`,
        {
          code: 'KB_CAS_CONFLICT',
          statusCode: 409,
          details: {
            scopeKey,
            expectedVersion: expected,
            actualVersion: currentVersion,
          },
        }
      );
    }

    const nextRow = {
      scopeKey,
      version: currentVersion + 1,
      policyJson,
      updatedAt: this._nowIso(),
    };
    assertValidEntityRow('RegPolicyRow', nextRow);
    atomicWriteJsonl(policyPath, [nextRow]);
    return cloneValidatedJsonValue(nextRow, 'RegPolicyRow');
  }

  async appendReceipt(receipt) {
    if (!isPlainObject(receipt) || Object.getOwnPropertySymbols(receipt).length > 0) {
      throw new StorageError('appendReceipt receipt must be a plain object', {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
      });
    }
    if (!isUlid(receipt.receiptId)) {
      throw new StorageError(
        `appendReceipt receiptId '${String(receipt.receiptId)}' is not a valid canonical 26-char Crockford ULID`,
        {
          code: 'KB_INVALID_ULID',
          statusCode: 400,
        }
      );
    }

    const payloadJson = normalizeJsonObject(receipt.payloadJson, 'receipt.payloadJson');
    const createdAt = receipt.createdAt !== undefined ? receipt.createdAt : this._nowIso();

    const candidate = {
      ...receipt,
      createdAt,
      payloadJson,
    };
    assertValidEntityRow('ReceiptRow', candidate);

    const logPath = resolveSafeStoragePath(this.rootDir, 'receipts', RECEIPT_LOG_KEY);
    const existingRows = readJsonlIfExists(logPath) ?? [];

    for (const existing of existingRows) {
      if (existing.receiptId === candidate.receiptId) {
        return structuredClone(existing);
      }
    }

    existingRows.push(candidate);
    atomicWriteJsonl(logPath, existingRows);
    return cloneValidatedJsonValue(candidate, 'ReceiptRow');
  }

  async queryReceipts(filter = {}) {
    if (!isPlainObject(filter)) {
      throw new StorageError('queryReceipts filter must be a plain object', {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
      });
    }

    if (filter.scopeKey !== undefined) {
      assertSafeKeyString(filter.scopeKey, 'filter.scopeKey');
    }
    if (filter.since !== undefined && !isValidIsoDateTime(filter.since)) {
      throw new StorageError('filter.since must be a valid ISO-8601 date-time string', {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
      });
    }
    if (filter.until !== undefined && !isValidIsoDateTime(filter.until)) {
      throw new StorageError('filter.until must be a valid ISO-8601 date-time string', {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
      });
    }
    if (filter.limit !== undefined && (!Number.isSafeInteger(filter.limit) || filter.limit < 1)) {
      throw new StorageError('filter.limit must be a positive integer >= 1', {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
      });
    }
    if (
      filter.cursor !== undefined &&
      filter.cursor !== null &&
      (typeof filter.cursor !== 'string' || filter.cursor.length === 0)
    ) {
      throw new StorageError('filter.cursor must be a non-empty string when provided', {
        code: 'KB_INVALID_CURSOR',
        statusCode: 400,
      });
    }

    const logPath = resolveSafeStoragePath(this.rootDir, 'receipts', RECEIPT_LOG_KEY);
    const rows = readJsonlIfExists(logPath) ?? [];

    const sinceMs = filter.since !== undefined ? Date.parse(filter.since) : null;
    const untilMs = filter.until !== undefined ? Date.parse(filter.until) : null;

    const matched = [];
    for (const row of rows) {
      if (filter.scopeKey !== undefined && row.scopeKey !== filter.scopeKey) {
        continue;
      }
      const createdMs = Date.parse(row.createdAt);
      if (sinceMs !== null && createdMs < sinceMs) {
        continue;
      }
      if (untilMs !== null && createdMs > untilMs) {
        continue;
      }
      matched.push(row);
    }

    matched.sort((a, b) => {
      const diff = Date.parse(a.createdAt) - Date.parse(b.createdAt);
      if (diff !== 0) return diff;
      return a.receiptId < b.receiptId ? -1 : a.receiptId > b.receiptId ? 1 : 0;
    });

    let startIndex = 0;
    if (filter.cursor !== undefined && filter.cursor !== null) {
      const cursorIdx = matched.findIndex((r) => r.receiptId === filter.cursor);
      if (cursorIdx === -1) {
        throw new StorageError(`Pagination cursor '${filter.cursor}' not found in receipt scope`, {
          code: 'KB_INVALID_CURSOR',
          statusCode: 400,
        });
      }
      startIndex = cursorIdx + 1;
    }

    const effectiveLimit =
      filter.limit !== undefined
        ? Math.min(filter.limit, MAX_RECEIPT_QUERY_LIMIT)
        : DEFAULT_RECEIPT_QUERY_LIMIT;

    const page = matched.slice(startIndex, startIndex + effectiveLimit);
    const nextCursor =
      startIndex + effectiveLimit < matched.length && page.length > 0
        ? page[page.length - 1].receiptId
        : null;

    return {
      items: structuredClone(page),
      nextCursor,
    };
  }

  async tryAcquireLease(leaseKey, holderId, ttlMs) {
    return execTryAcquireLease(this._leaseCtx, leaseKey, holderId, ttlMs);
  }

  async renewLease(leaseKey, holderId, fencingToken, ttlMs) {
    return execRenewLease(this._leaseCtx, leaseKey, holderId, fencingToken, ttlMs);
  }

  async releaseLease(leaseKey, holderId, fencingToken) {
    return execReleaseLease(this._leaseCtx, leaseKey, holderId, fencingToken);
  }

  async reapExpiredLeases(nowIso, limit) {
    return execReapExpiredLeases(this._leaseCtx, nowIso, limit);
  }

  async claimDueScheduleCas(nowIso, holderId, fencingToken, limit, ops) {
    return execClaimDueScheduleCas(this._leaseCtx, nowIso, holderId, fencingToken, limit, ops);
  }

  async tryConsumeDailyQuota(principalId, bucketDay, cost, dailyLimit) {
    return execTryConsumeDailyQuota(this._leaseCtx, principalId, bucketDay, cost, dailyLimit);
  }
}

export function createKbStorageFile(rootDir, opts = {}) {
  return new KbStorage_File(rootDir, opts);
}
