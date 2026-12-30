import { MAX_LEASE_TTL_MS, StorageError, isPlainObject } from './contract.mjs';
import {
  assertValidEntityRow,
  cloneValidatedJsonValue,
  isValidBucketDay,
  isValidIsoDateTime,
  normalizeJsonObject,
} from './entities.mjs';
import {
  assertSafeKeyString,
  atomicWriteJsonl,
  encodeCompoundKey,
  readJsonlIfExists,
  resolveSafeStoragePath,
  safeUnlinkIfExists,
} from './path-safety.mjs';

const LEASE_MAX_TTL_CEILING_MS = 180_000;
const FENCING_SEQ_KEY = '__fencing_sequence__';
const LEASE_KEYS_KEY = '__active_lease_keys__';
const LEASE_LEDGER_KEY = '__lease_token_ledger__';
const SCHEDULE_FENCE_KEY = '__schedule_fencing_state__';
const SCHEDULES_TABLE_KEY = '__schedules_table__';

function assertValidLeaseTtl(ttlMs) {
  const ceiling = Math.min(MAX_LEASE_TTL_MS, LEASE_MAX_TTL_CEILING_MS);
  if (
    typeof ttlMs !== 'number' ||
    !Number.isFinite(ttlMs) ||
    !Number.isInteger(ttlMs) ||
    ttlMs <= 0 ||
    ttlMs > ceiling
  ) {
    throw new StorageError(`Lease ttlMs must be an integer satisfying 0 < ttlMs <= ${ceiling}`, {
      code: 'KB_INVALID_LEASE_TTL',
      statusCode: 400,
      details: { ttlMs, maxLeaseTtlMs: ceiling },
    });
  }
}

function assertPositiveFencingToken(fencingToken) {
  if (!Number.isSafeInteger(fencingToken) || fencingToken < 1) {
    throw new StorageError('fencingToken must be a positive safe integer >= 1', {
      code: 'KB_VALIDATION_ERROR',
      statusCode: 400,
    });
  }
}

function readLeaseKeySet(rootDir) {
  const indexPath = resolveSafeStoragePath(rootDir, 'meta', LEASE_KEYS_KEY);
  const rows = readJsonlIfExists(indexPath) ?? [];
  const keys = new Set();
  for (const r of rows) {
    if (r && typeof r.leaseKey === 'string' && r.leaseKey.length > 0) {
      keys.add(r.leaseKey);
    }
  }
  return { indexPath, keys };
}

function writeLeaseKeySet(indexPath, keys) {
  const sorted = [...keys].sort().map((leaseKey) => ({ leaseKey }));
  atomicWriteJsonl(indexPath, sorted);
}

function readTokenLedger(rootDir) {
  const ledgerPath = resolveSafeStoragePath(rootDir, 'meta', LEASE_LEDGER_KEY);
  const rows = readJsonlIfExists(ledgerPath) ?? [];
  const byToken = new Map();
  for (const row of rows) {
    if (row && Number.isSafeInteger(row.fencingToken)) {
      byToken.set(row.fencingToken, { ...row });
    }
  }
  return { ledgerPath, byToken };
}

function writeTokenLedger(ledgerPath, byToken) {
  const sorted = [...byToken.values()].sort((a, b) => a.fencingToken - b.fencingToken);
  atomicWriteJsonl(ledgerPath, sorted);
}

function allocateNextFencingToken(rootDir) {
  const seqPath = resolveSafeStoragePath(rootDir, 'meta', FENCING_SEQ_KEY);
  const rows = readJsonlIfExists(seqPath);
  const prev =
    rows && rows.length > 0 && Number.isSafeInteger(rows[0].lastToken) && rows[0].lastToken >= 0
      ? rows[0].lastToken
      : 0;
  const nextToken = prev + 1;
  atomicWriteJsonl(seqPath, [{ lastToken: nextToken }]);
  return nextToken;
}

export function tryAcquireLease(ctx, leaseKey, holderId, ttlMs) {
  assertSafeKeyString(leaseKey, 'leaseKey');
  assertSafeKeyString(holderId, 'holderId');
  assertValidLeaseTtl(ttlMs);

  const nowMs = ctx.nowMs();
  const leasePath = resolveSafeStoragePath(ctx.rootDir, 'leases', leaseKey);
  const existingRows = readJsonlIfExists(leasePath);
  const existing = existingRows && existingRows.length > 0 ? existingRows[0] : null;

  if (existing && Date.parse(existing.expiresAt) > nowMs) {
    return {
      acquired: false,
      lease: structuredClone(existing),
    };
  }

  const { ledgerPath, byToken } = readTokenLedger(ctx.rootDir);
  if (existing && Number.isSafeInteger(existing.fencingToken)) {
    const oldEntry = byToken.get(existing.fencingToken);
    if (oldEntry) {
      oldEntry.status = 'superseded';
    }
  }

  const fencingToken = allocateNextFencingToken(ctx.rootDir);
  const expiresAt = new Date(nowMs + ttlMs).toISOString();
  const lease = {
    leaseKey,
    holderId,
    fencingToken,
    expiresAt,
  };
  assertValidEntityRow('LeaseRow', lease);

  atomicWriteJsonl(leasePath, [lease]);

  const { indexPath, keys } = readLeaseKeySet(ctx.rootDir);
  keys.add(leaseKey);
  writeLeaseKeySet(indexPath, keys);

  byToken.set(fencingToken, {
    fencingToken,
    leaseKey,
    holderId,
    status: 'active',
  });
  writeTokenLedger(ledgerPath, byToken);

  return {
    acquired: true,
    lease: structuredClone(lease),
  };
}

export function renewLease(ctx, leaseKey, holderId, fencingToken, ttlMs) {
  assertSafeKeyString(leaseKey, 'leaseKey');
  assertSafeKeyString(holderId, 'holderId');
  assertPositiveFencingToken(fencingToken);
  assertValidLeaseTtl(ttlMs);

  const nowMs = ctx.nowMs();
  const leasePath = resolveSafeStoragePath(ctx.rootDir, 'leases', leaseKey);
  const existingRows = readJsonlIfExists(leasePath);
  const existing = existingRows && existingRows.length > 0 ? existingRows[0] : null;

  if (!existing) {
    throw new StorageError(`Cannot renew missing or released lease '${leaseKey}'`, {
      code: 'KB_FENCING_CONFLICT',
      statusCode: 409,
    });
  }

  if (existing.holderId !== holderId || existing.fencingToken !== fencingToken) {
    throw new StorageError(
      `Lease renewal rejected due to stale or mismatched (holderId, fencingToken) on '${leaseKey}'`,
      {
        code: 'KB_FENCING_CONFLICT',
        statusCode: 409,
      }
    );
  }

  if (Date.parse(existing.expiresAt) <= nowMs) {
    throw new StorageError(`Cannot renew expired lease '${leaseKey}'`, {
      code: 'KB_LEASE_EXPIRED',
      statusCode: 409,
    });
  }

  const updated = {
    leaseKey,
    holderId,
    fencingToken,
    expiresAt: new Date(nowMs + ttlMs).toISOString(),
  };
  assertValidEntityRow('LeaseRow', updated);
  atomicWriteJsonl(leasePath, [updated]);

  return structuredClone(updated);
}

export function releaseLease(ctx, leaseKey, holderId, fencingToken) {
  assertSafeKeyString(leaseKey, 'leaseKey');
  assertSafeKeyString(holderId, 'holderId');
  assertPositiveFencingToken(fencingToken);

  const leasePath = resolveSafeStoragePath(ctx.rootDir, 'leases', leaseKey);
  const existingRows = readJsonlIfExists(leasePath);
  const existing = existingRows && existingRows.length > 0 ? existingRows[0] : null;

  if (!existing || existing.holderId !== holderId || existing.fencingToken !== fencingToken) {
    throw new StorageError(
      `Lease release rejected due to missing, stale, or mismatched (holderId, fencingToken) on '${leaseKey}'`,
      {
        code: 'KB_FENCING_CONFLICT',
        statusCode: 409,
      }
    );
  }

  safeUnlinkIfExists(leasePath);

  const { indexPath, keys } = readLeaseKeySet(ctx.rootDir);
  keys.delete(leaseKey);
  writeLeaseKeySet(indexPath, keys);

  const { ledgerPath, byToken } = readTokenLedger(ctx.rootDir);
  const entry = byToken.get(fencingToken);
  if (entry) {
    entry.status = 'released';
    writeTokenLedger(ledgerPath, byToken);
  }

  return {
    released: true,
    leaseKey,
    holderId,
    fencingToken,
  };
}

export function reapExpiredLeases(ctx, nowIso, limit = 100) {
  const effectiveNowIso = nowIso === undefined ? ctx.nowIso() : nowIso;
  if (!isValidIsoDateTime(effectiveNowIso)) {
    throw new StorageError('reapExpiredLeases nowIso must be a valid ISO-8601 date-time string', {
      code: 'KB_VALIDATION_ERROR',
      statusCode: 400,
    });
  }
  if (!Number.isSafeInteger(limit) || limit < 1) {
    throw new StorageError('reapExpiredLeases limit must be a positive integer >= 1', {
      code: 'KB_VALIDATION_ERROR',
      statusCode: 400,
    });
  }

  const cutoffMs = Date.parse(effectiveNowIso);
  const { indexPath, keys } = readLeaseKeySet(ctx.rootDir);
  const sortedKeys = [...keys].sort();
  const reaped = [];

  let ledgerState = null;

  for (const leaseKey of sortedKeys) {
    if (reaped.length >= limit) {
      break;
    }
    const leasePath = resolveSafeStoragePath(ctx.rootDir, 'leases', leaseKey);
    const rows = readJsonlIfExists(leasePath);
    if (!rows || rows.length === 0) {
      keys.delete(leaseKey);
      continue;
    }
    const lease = rows[0];
    if (Date.parse(lease.expiresAt) <= cutoffMs) {
      safeUnlinkIfExists(leasePath);
      keys.delete(leaseKey);
      reaped.push(structuredClone(lease));

      if (!ledgerState) {
        ledgerState = readTokenLedger(ctx.rootDir);
      }
      const entry = ledgerState.byToken.get(lease.fencingToken);
      if (entry) {
        entry.status = 'reaped';
      }
    }
  }

  writeLeaseKeySet(indexPath, keys);
  if (ledgerState) {
    writeTokenLedger(ledgerState.ledgerPath, ledgerState.byToken);
  }

  return reaped;
}

export function claimDueScheduleCas(ctx, nowIso, holderId, fencingToken, limit, ops) {
  if (!isValidIsoDateTime(nowIso)) {
    throw new StorageError('claimDueScheduleCas nowIso must be a valid ISO-8601 date-time string', {
      code: 'KB_VALIDATION_ERROR',
      statusCode: 400,
    });
  }
  assertSafeKeyString(holderId, 'holderId');
  assertPositiveFencingToken(fencingToken);

  if (!Number.isSafeInteger(limit) || limit < 0) {
    throw new StorageError('claimDueScheduleCas limit must be a non-negative integer >= 0', {
      code: 'KB_VALIDATION_ERROR',
      statusCode: 400,
    });
  }
  if (ops !== undefined && !Array.isArray(ops)) {
    throw new StorageError('claimDueScheduleCas ops must be an array when provided', {
      code: 'KB_VALIDATION_ERROR',
      statusCode: 400,
    });
  }

  // 1. Verify token against lease ledger if this fencingToken originated from a lease
  const { byToken } = readTokenLedger(ctx.rootDir);
  const leaseLedgerEntry = byToken.get(fencingToken);
  if (leaseLedgerEntry) {
    if (leaseLedgerEntry.holderId !== holderId || leaseLedgerEntry.status !== 'active') {
      throw new StorageError(
        'claimDueScheduleCas rejected stale, released, or holder-mismatched lease fencingToken',
        {
          code: 'KB_FENCING_CONFLICT',
          statusCode: 409,
        }
      );
    }
    const leasePath = resolveSafeStoragePath(ctx.rootDir, 'leases', leaseLedgerEntry.leaseKey);
    const currentLeaseRows = readJsonlIfExists(leasePath);
    const currentLease =
      currentLeaseRows && currentLeaseRows.length > 0 ? currentLeaseRows[0] : null;
    if (
      !currentLease ||
      currentLease.fencingToken !== fencingToken ||
      currentLease.holderId !== holderId ||
      Date.parse(currentLease.expiresAt) <= ctx.nowMs()
    ) {
      throw new StorageError(
        'claimDueScheduleCas rejected expired or superseded lease fencingToken',
        {
          code: 'KB_FENCING_CONFLICT',
          statusCode: 409,
        }
      );
    }
  }

  // 2. Verify token against monotonic schedule fencing high-water mark
  const fencePath = resolveSafeStoragePath(ctx.rootDir, 'meta', SCHEDULE_FENCE_KEY);
  const fenceRows = readJsonlIfExists(fencePath);
  const fenceState =
    fenceRows && fenceRows.length > 0
      ? fenceRows[0]
      : { maxFencingToken: 0, holderId: null };

  if (fencingToken < fenceState.maxFencingToken) {
    throw new StorageError(
      `claimDueScheduleCas rejected stale fencingToken ${fencingToken} (< ${fenceState.maxFencingToken})`,
      {
        code: 'KB_FENCING_CONFLICT',
        statusCode: 409,
      }
    );
  }
  if (
    fencingToken === fenceState.maxFencingToken &&
    fenceState.holderId !== null &&
    fenceState.holderId !== holderId
  ) {
    throw new StorageError(
      `claimDueScheduleCas rejected mismatched holderId '${holderId}' for fencingToken ${fencingToken}`,
      {
        code: 'KB_FENCING_CONFLICT',
        statusCode: 409,
      }
    );
  }

  // 3. Load current schedule table
  const schedulesPath = resolveSafeStoragePath(ctx.rootDir, 'schedules', SCHEDULES_TABLE_KEY);
  const existingRows = readJsonlIfExists(schedulesPath) ?? [];
  const byId = new Map();
  for (const row of existingRows) {
    if ((row.fencingToken ?? 0) > fencingToken) {
      throw new StorageError('Schedule row has higher fencingToken than caller', {
        code: 'KB_FENCING_CONFLICT',
        statusCode: 409,
      });
    }
    byId.set(row.scheduleId, structuredClone(row));
  }

  // 4. Validate and apply optional ops atomically in memory before committing
  if (Array.isArray(ops)) {
    for (let idx = 0; idx < ops.length; idx += 1) {
      const item = ops[idx];
      if (!isPlainObject(item) || Object.getOwnPropertySymbols(item).length > 0) {
        throw new StorageError(`Schedule op at index ${idx} must be a plain object`, {
          code: 'KB_VALIDATION_ERROR',
          statusCode: 400,
        });
      }
      const kind = item.op ?? item.type;
      const scheduleId = assertSafeKeyString(item.scheduleId, `ops[${idx}].scheduleId`);
      const current = byId.get(scheduleId) ?? null;

      if (kind === 'upsert') {
        if (!isValidIsoDateTime(item.nextRunAt)) {
          throw new StorageError(`ops[${idx}].nextRunAt must be a valid ISO-8601 date-time`, {
            code: 'KB_VALIDATION_ERROR',
            statusCode: 400,
          });
        }
        if (current && (current.fencingToken ?? 0) > fencingToken) {
          throw new StorageError(`Cannot upsert schedule '${scheduleId}' with stale fencingToken`, {
            code: 'KB_FENCING_CONFLICT',
            statusCode: 409,
          });
        }
        const rawPayload =
          item.payloadJson !== undefined
            ? item.payloadJson
            : item.payload !== undefined
              ? item.payload
              : current
                ? current.payloadJson
                : undefined;
        const payloadJson = normalizeJsonObject(rawPayload, `ops[${idx}].payloadJson`);
        const nextRow = {
          scheduleId,
          nextRunAt: item.nextRunAt,
          claimedBy: null,
          fencingToken: 0,
          payloadJson,
        };
        assertValidEntityRow('ScheduleRow', nextRow);
        byId.set(scheduleId, nextRow);
      } else if (kind === 'advance') {
        if (!isValidIsoDateTime(item.nextRunAt)) {
          throw new StorageError(`ops[${idx}].nextRunAt must be a valid ISO-8601 date-time`, {
            code: 'KB_VALIDATION_ERROR',
            statusCode: 400,
          });
        }
        if (!current) {
          throw new StorageError(`Cannot advance non-existent schedule '${scheduleId}'`, {
            code: 'KB_CAS_CONFLICT',
            statusCode: 409,
          });
        }
        if (
          (current.fencingToken ?? 0) > fencingToken ||
          (current.claimedBy !== null &&
            current.claimedBy !== holderId &&
            current.fencingToken === fencingToken)
        ) {
          throw new StorageError(
            `Cannot advance schedule '${scheduleId}' owned by another holder or newer token`,
            {
              code: 'KB_FENCING_CONFLICT',
              statusCode: 409,
            }
          );
        }
        const payloadJson =
          item.payloadJson !== undefined
            ? normalizeJsonObject(item.payloadJson, `ops[${idx}].payloadJson`)
            : item.payload !== undefined
              ? normalizeJsonObject(item.payload, `ops[${idx}].payload`)
              : cloneValidatedJsonValue(current.payloadJson, `ops[${idx}].payloadJson`);
        const advancedRow = {
          scheduleId,
          nextRunAt: item.nextRunAt,
          claimedBy: null,
          fencingToken,
          payloadJson,
        };
        assertValidEntityRow('ScheduleRow', advancedRow);
        byId.set(scheduleId, advancedRow);
      } else if (kind === 'remove') {
        if (current) {
          if (
            (current.fencingToken ?? 0) > fencingToken ||
            (current.claimedBy !== null &&
              current.claimedBy !== holderId &&
              current.fencingToken === fencingToken)
          ) {
            throw new StorageError(
              `Cannot remove schedule '${scheduleId}' owned by another holder or newer token`,
              {
                code: 'KB_FENCING_CONFLICT',
                statusCode: 409,
              }
            );
          }
          byId.delete(scheduleId);
        }
      } else {
        throw new StorageError(`Unsupported schedule operation kind: ${String(kind)}`, {
          code: 'KB_VALIDATION_ERROR',
          statusCode: 400,
        });
      }
    }
  }

  // 5. Deterministically CAS-claim up to limit due items
  const cutoffMs = Date.parse(nowIso);
  const dueCandidates = [];
  for (const row of byId.values()) {
    const rowRunMs = Date.parse(row.nextRunAt);
    const rowToken = row.fencingToken ?? 0;
    const isClaimable = row.claimedBy === null || rowToken < fencingToken;
    if (rowRunMs <= cutoffMs && isClaimable) {
      dueCandidates.push(row);
    }
  }

  dueCandidates.sort((a, b) => {
    const diff = Date.parse(a.nextRunAt) - Date.parse(b.nextRunAt);
    if (diff !== 0) return diff;
    return a.scheduleId < b.scheduleId ? -1 : a.scheduleId > b.scheduleId ? 1 : 0;
  });

  const claimed = [];
  const toClaimCount = Math.min(limit, dueCandidates.length);
  for (let i = 0; i < toClaimCount; i += 1) {
    const candidate = dueCandidates[i];
    const claimedRow = {
      scheduleId: candidate.scheduleId,
      nextRunAt: candidate.nextRunAt,
      claimedBy: holderId,
      fencingToken,
      payloadJson: structuredClone(candidate.payloadJson),
    };
    assertValidEntityRow('ScheduleRow', claimedRow);
    byId.set(claimedRow.scheduleId, claimedRow);
    claimed.push(structuredClone(claimedRow));
  }

  // 6. Atomically persist fencing state and schedule table
  const persistedRows = [...byId.values()].sort((a, b) =>
    a.scheduleId < b.scheduleId ? -1 : a.scheduleId > b.scheduleId ? 1 : 0
  );
  atomicWriteJsonl(schedulesPath, persistedRows);
  atomicWriteJsonl(fencePath, [{ maxFencingToken: fencingToken, holderId }]);

  return claimed;
}

export function tryConsumeDailyQuota(ctx, principalId, bucketDay, cost, dailyLimit) {
  assertSafeKeyString(principalId, 'principalId');
  if (!isValidBucketDay(bucketDay)) {
    throw new StorageError('bucketDay must be a valid YYYY-MM-DD calendar date', {
      code: 'KB_VALIDATION_ERROR',
      statusCode: 400,
    });
  }
  if (!Number.isSafeInteger(cost) || cost < 0) {
    throw new StorageError('cost must be a non-negative safe integer >= 0', {
      code: 'KB_INVALID_QUOTA_ARGS',
      statusCode: 400,
    });
  }
  if (!Number.isSafeInteger(dailyLimit) || dailyLimit < 0) {
    throw new StorageError('dailyLimit must be a non-negative safe integer >= 0', {
      code: 'KB_INVALID_QUOTA_ARGS',
      statusCode: 400,
    });
  }

  const quotaKey = encodeCompoundKey(principalId, bucketDay);
  const quotaPath = resolveSafeStoragePath(ctx.rootDir, 'quotas', quotaKey);
  const existingRows = readJsonlIfExists(quotaPath);
  const currentUsed =
    existingRows && existingRows.length > 0 ? existingRows[0].usedCount : 0;

  if (currentUsed + cost > dailyLimit) {
    return {
      allowed: false,
      usedCount: currentUsed,
      limitCount: dailyLimit,
      remaining: Math.max(0, dailyLimit - currentUsed),
    };
  }

  const nextUsed = currentUsed + cost;
  const row = {
    principalId,
    bucketDay,
    usedCount: nextUsed,
    limitCount: dailyLimit,
  };
  assertValidEntityRow('QuotaRow', row);
  atomicWriteJsonl(quotaPath, [row]);

  return {
    allowed: true,
    usedCount: nextUsed,
    limitCount: dailyLimit,
    remaining: Math.max(0, dailyLimit - nextUsed),
  };
}
