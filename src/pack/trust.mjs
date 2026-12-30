import { TRUST_NAMES, TRUST_TIERS } from '../core/schemas.mjs';

export const TRUST_RANK = Object.freeze({
  official: 4,
  team: 3,
  project: 2,
  personal: 1,
  local: 0,
});

const TRUST_RANK_LOOKUP = Object.freeze(
  Object.assign(Object.create(null), {
    official: TRUST_TIERS.official,
    team: TRUST_TIERS.team,
    project: TRUST_TIERS.project,
    personal: TRUST_TIERS.personal,
    local: TRUST_TIERS.local,
  })
);

const RANK_TO_TRUST = Object.freeze(['local', 'personal', 'project', 'team', 'official']);

for (const tier of TRUST_NAMES) {
  if (
    !Object.prototype.hasOwnProperty.call(TRUST_RANK, tier) ||
    TRUST_RANK[tier] !== TRUST_TIERS[tier] ||
    RANK_TO_TRUST[TRUST_RANK[tier]] !== tier
  ) {
    throw new Error(`TRUST_RANK mismatch with core TRUST_TIERS for tier '${tier}'`);
  }
}

const PACK_ID_RE = /^[a-z0-9][a-z0-9._-]*$/;
const ENTRY_SEGMENT_RE = /^[a-z0-9][a-z0-9._-]*$/;

export class TrustError extends Error {
  constructor(message, { code = 'KB_TRUST_ERROR' } = {}) {
    super(message);
    this.name = 'TrustError';
    this.code = code;
  }
}

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function compareCodeUnits(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function normalizeTrust(trust) {
  if (typeof trust !== 'string') {
    throw new TrustError(`Trust tier must be a string (received ${typeof trust})`, {
      code: 'KB_INVALID_TRUST',
    });
  }
  const normalized = trust.trim().toLowerCase();
  if (!Object.prototype.hasOwnProperty.call(TRUST_RANK_LOOKUP, normalized)) {
    throw new TrustError(
      `Invalid trust tier '${trust}'; expected one of: ${TRUST_NAMES.join(', ')}`,
      { code: 'KB_INVALID_TRUST' }
    );
  }
  return normalized;
}

export function trustRank(trust) {
  const normalized = normalizeTrust(trust);
  return TRUST_RANK_LOOKUP[normalized];
}

export function compareTrust(a, b) {
  const rankA = trustRank(a);
  const rankB = trustRank(b);
  if (rankA > rankB) return 1;
  if (rankA < rankB) return -1;
  return 0;
}

export function effectiveTrust(parentTrust, childTrust) {
  const minRank = Math.min(trustRank(parentTrust), trustRank(childTrust));
  return RANK_TO_TRUST[minRank];
}

export function validatePackId(packId) {
  if (typeof packId !== 'string' || packId.length < 1 || packId.length > 128) {
    throw new TrustError('packId must be a string between 1 and 128 characters', {
      code: 'KB_INVALID_PACK_ID',
    });
  }
  if (packId.includes('\0') || !PACK_ID_RE.test(packId)) {
    throw new TrustError(`Invalid packId '${packId}'`, {
      code: 'KB_INVALID_PACK_ID',
    });
  }
  return packId;
}

function isSafeEntryIdStructure(entryId) {
  if (typeof entryId !== 'string' || entryId.length < 3 || entryId.length > 256) {
    return false;
  }
  if (
    entryId.includes('\0') ||
    entryId.includes('\\') ||
    entryId.startsWith('/') ||
    entryId.endsWith('/') ||
    entryId.includes('//')
  ) {
    return false;
  }
  const segments = entryId.split('/');
  if (segments.length < 2) {
    return false;
  }
  for (const seg of segments) {
    if (seg.length === 0 || seg === '.' || seg === '..' || !ENTRY_SEGMENT_RE.test(seg)) {
      return false;
    }
  }
  return true;
}

export function validateEntryId(packId, entryId) {
  validatePackId(packId);

  if (typeof entryId !== 'string') {
    throw new TrustError('entryId must be a string', {
      code: 'KB_INVALID_ENTRY_ID',
    });
  }

  if (
    entryId.includes('\0') ||
    entryId.includes('\\') ||
    entryId.startsWith('/') ||
    entryId.endsWith('/') ||
    entryId.includes('//')
  ) {
    throw new TrustError(`Malformed or traversal entryId '${entryId}'`, {
      code: 'KB_INVALID_ENTRY_ID',
    });
  }

  const segments = entryId.split('/');
  for (const seg of segments) {
    if (seg === '.' || seg === '..') {
      throw new TrustError(`Path traversal segment in entryId '${entryId}' is prohibited`, {
        code: 'KB_ENTRY_ID_TRAVERSAL',
      });
    }
  }

  const requiredPrefix = `${packId}/`;
  if (!entryId.startsWith(requiredPrefix)) {
    throw new TrustError(
      `Entry id '${entryId}' must start with pack namespace '${requiredPrefix}'`,
      { code: 'KB_ENTRY_NAMESPACE_MISMATCH' }
    );
  }

  if (!isSafeEntryIdStructure(entryId)) {
    throw new TrustError(`Invalid entryId format '${entryId}'`, {
      code: 'KB_INVALID_ENTRY_ID',
    });
  }

  return entryId;
}

export function canTombstone(emitterPackId, emitterTrust, targetId, targetTrust) {
  const normEmitterRank = trustRank(emitterTrust);
  const normTargetRank = trustRank(targetTrust);

  if (
    typeof emitterPackId !== 'string' ||
    emitterPackId.length < 1 ||
    emitterPackId.length > 128 ||
    emitterPackId.includes('\0') ||
    !PACK_ID_RE.test(emitterPackId)
  ) {
    return false;
  }

  if (!isSafeEntryIdStructure(targetId)) {
    return false;
  }

  const requiredPrefix = `${emitterPackId}/`;
  if (!targetId.startsWith(requiredPrefix)) {
    return false;
  }

  return normEmitterRank >= normTargetRank;
}

function extractEffectiveTrust(entry, label) {
  if (!isPlainObject(entry)) {
    throw new TrustError(`${label} must be an entry object`, {
      code: 'KB_INVALID_COLLISION_ENTRY',
    });
  }
  if (typeof entry.packId === 'string' && typeof entry.id === 'string') {
    validateEntryId(entry.packId, entry.id);
  }
  const rawTrust = entry.effectiveTrust ?? entry.trust;
  return normalizeTrust(rawTrust);
}

function compareCollisionTieBreaker(a, b) {
  // 1. Newer valid ISO-8601 updatedAt wins
  const aUpdated = typeof a.updatedAt === 'string' ? Date.parse(a.updatedAt) : Number.NaN;
  const bUpdated = typeof b.updatedAt === 'string' ? Date.parse(b.updatedAt) : Number.NaN;
  if (!Number.isNaN(aUpdated) && !Number.isNaN(bUpdated) && aUpdated !== bUpdated) {
    return aUpdated > bUpdated ? 1 : -1;
  }
  if (typeof a.updatedAt === 'string' && typeof b.updatedAt === 'string' && a.updatedAt !== b.updatedAt) {
    return a.updatedAt > b.updatedAt ? 1 : -1;
  }

  // 2. Lexicographically smaller canonical sourceId / packId wins
  const aSource = String(a.sourceId ?? a.packId ?? '');
  const bSource = String(b.sourceId ?? b.packId ?? '');
  if (aSource !== bSource) {
    return aSource < bSource ? 1 : -1;
  }

  // 3. Lexicographically smaller sha256 wins
  const aSha = String(a.sha256 ?? '');
  const bSha = String(b.sha256 ?? '');
  if (aSha !== bSha) {
    return aSha < bSha ? 1 : -1;
  }

  // 4. Lexicographically smaller relative path wins
  const aPath = String(a.path ?? '');
  const bPath = String(b.path ?? '');
  if (aPath !== bPath) {
    return aPath < bPath ? 1 : -1;
  }

  // 5. Canonical serialized representation tie-breaker
  const aJson = JSON.stringify(a);
  const bJson = JSON.stringify(b);
  return -compareCodeUnits(aJson, bJson);
}

export function resolveEntryCollision(existing, candidate) {
  const existingTrust = extractEffectiveTrust(existing, 'existing');
  const candidateTrust = extractEffectiveTrust(candidate, 'candidate');

  const trustCmp = compareTrust(candidateTrust, existingTrust);
  if (trustCmp > 0) {
    return candidate;
  }
  if (trustCmp < 0) {
    return existing;
  }

  return compareCollisionTieBreaker(candidate, existing) > 0 ? candidate : existing;
}
