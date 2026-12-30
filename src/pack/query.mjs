import fs from 'node:fs';
import path from 'node:path';

import { parseLine1Header } from '../core/header.mjs';
import { parseJsonl } from '../core/jsonl.mjs';
import {
  TrustError,
  canTombstone,
  compareTrust,
  effectiveTrust,
  normalizeTrust,
  resolveEntryCollision,
  validateEntryId,
} from './trust.mjs';

const BOUND_PACK_ID = Symbol('kb.boundPackId');
const BOUND_TRUST = Symbol('kb.boundTrust');

export class PackQueryError extends Error {
  constructor(message, { code = 'KB_PACK_QUERY_ERROR', cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'PackQueryError';
    this.code = code;
  }
}

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function compareCodeUnits(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function extractPackIdFromId(entryId) {
  if (typeof entryId !== 'string') return '';
  const slashIdx = entryId.indexOf('/');
  return slashIdx > 0 ? entryId.slice(0, slashIdx) : '';
}

function clonePlainObject(obj) {
  const copy = {};
  for (const key of Object.keys(obj)) {
    copy[key] = obj[key];
  }
  return copy;
}

function isStrictlyInsideRoot(canonicalRoot, candidateRealPath) {
  const prefix = canonicalRoot.endsWith(path.sep) ? canonicalRoot : `${canonicalRoot}${path.sep}`;
  return candidateRealPath.startsWith(prefix);
}

function resolveContainedPackRoot(packDir) {
  if (typeof packDir !== 'string' || packDir.trim().length === 0 || packDir.includes('\0')) {
    throw new PackQueryError('packDir must be a non-empty valid directory path', {
      code: 'KB_INVALID_PACK_DIR',
    });
  }

  const resolvedPackDir = path.resolve(packDir);
  let rootStat;
  try {
    rootStat = fs.lstatSync(resolvedPackDir);
  } catch (err) {
    throw new PackQueryError(`Pack directory does not exist: ${packDir}`, {
      code: 'KB_PACK_DIR_NOT_FOUND',
      cause: err,
    });
  }

  if (rootStat.isSymbolicLink()) {
    throw new PackQueryError(`Symbolic link pack root is prohibited: ${packDir}`, {
      code: 'KB_SYMLINK_REJECTED',
    });
  }
  if (!rootStat.isDirectory()) {
    throw new PackQueryError(`Pack path is not a directory: ${packDir}`, {
      code: 'KB_INVALID_PACK_DIR',
    });
  }

  return fs.realpathSync(resolvedPackDir);
}

function assertContainedRegularFile(canonicalRoot, absPath, relLabel, { required = false } = {}) {
  let stat;
  try {
    stat = fs.lstatSync(absPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      if (!required) {
        return null;
      }
      throw new PackQueryError(`Missing required '${relLabel}' in pack`, {
        code: 'KB_PACK_MANIFEST_MISSING',
        cause: err,
      });
    }
    throw err;
  }

  if (stat.isSymbolicLink()) {
    throw new PackQueryError(`Symbolic link '${relLabel}' inside pack is prohibited`, {
      code: 'KB_SYMLINK_REJECTED',
    });
  }
  if (!stat.isFile()) {
    throw new PackQueryError(`Expected '${relLabel}' inside pack to be a regular file`, {
      code: 'KB_NOT_REGULAR_FILE',
    });
  }

  const realTarget = fs.realpathSync(absPath);
  if (!isStrictlyInsideRoot(canonicalRoot, realTarget)) {
    throw new PackQueryError(`Path '${relLabel}' escapes pack root containment`, {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
    });
  }

  return realTarget;
}

function normalizeEntryShape(rawEntry, defaults = {}) {
  if (!isPlainObject(rawEntry)) {
    throw new PackQueryError('Entry must be a plain object', {
      code: 'KB_INVALID_QUERY_ENTRY',
    });
  }

  const baseMeta = isPlainObject(rawEntry.meta) ? rawEntry.meta : rawEntry;
  const id = rawEntry.id ?? baseMeta.id;
  if (typeof id !== 'string' || id.length === 0) {
    throw new PackQueryError('Entry is missing required string id', {
      code: 'KB_INVALID_QUERY_ENTRY',
    });
  }

  if (
    rawEntry.packId !== undefined &&
    baseMeta.packId !== undefined &&
    rawEntry.packId !== baseMeta.packId
  ) {
    throw new TrustError(
      `Conflicting entry packId '${String(rawEntry.packId)}' vs meta.packId '${String(baseMeta.packId)}'`,
      { code: 'KB_ENTRY_NAMESPACE_MISMATCH' }
    );
  }

  const declaredEntryPackId = rawEntry.packId ?? baseMeta.packId;
  let packId;
  if (defaults.packId !== undefined) {
    if (declaredEntryPackId !== undefined && declaredEntryPackId !== defaults.packId) {
      throw new TrustError(
        `Entry packId '${String(declaredEntryPackId)}' does not match enclosing pack '${String(defaults.packId)}'`,
        { code: 'KB_ENTRY_NAMESPACE_MISMATCH' }
      );
    }
    validateEntryId(defaults.packId, id);
    packId = defaults.packId;
  } else {
    packId = declaredEntryPackId ?? extractPackIdFromId(id);
    validateEntryId(packId, id);
  }

  const rawDefaultsTrust = defaults.effectiveTrust ?? defaults.trust;
  const defaultsTrust =
    rawDefaultsTrust !== undefined ? normalizeTrust(rawDefaultsTrust) : undefined;

  const candidateEntryTrusts = [
    rawEntry.effectiveTrust,
    rawEntry.trust,
    baseMeta.effectiveTrust,
    baseMeta.trust,
  ].filter((t) => t !== undefined);

  let entryTrust;
  if (candidateEntryTrusts.length > 0) {
    entryTrust = normalizeTrust(candidateEntryTrusts[0]);
    for (let i = 1; i < candidateEntryTrusts.length; i += 1) {
      entryTrust = effectiveTrust(entryTrust, candidateEntryTrusts[i]);
    }
  }

  let effectiveTrustValue;
  if (defaultsTrust !== undefined && entryTrust !== undefined) {
    effectiveTrustValue = effectiveTrust(defaultsTrust, entryTrust);
  } else if (defaultsTrust !== undefined) {
    effectiveTrustValue = defaultsTrust;
  } else if (entryTrust !== undefined) {
    effectiveTrustValue = entryTrust;
  } else {
    effectiveTrustValue = 'local';
  }

  const sourceId =
    rawEntry.sourceId ??
    baseMeta.sourceId ??
    defaults.sourceId ??
    packId;

  const normalized = {
    id,
    packId,
    sourceId,
    trust: effectiveTrustValue,
    effectiveTrust: effectiveTrustValue,
    title: baseMeta.title ?? '',
    category: baseMeta.category ?? '',
    tags: Array.isArray(baseMeta.tags) ? [...baseMeta.tags] : [],
    phrases: Array.isArray(baseMeta.phrases) ? [...baseMeta.phrases] : [],
    updatedAt: baseMeta.updatedAt ?? '',
  };

  if (baseMeta.path !== undefined) normalized.path = baseMeta.path;
  if (baseMeta.sha256 !== undefined) normalized.sha256 = baseMeta.sha256;
  if (baseMeta.summary !== undefined) normalized.summary = baseMeta.summary;
  if (baseMeta.status !== undefined) normalized.status = baseMeta.status;
  if (baseMeta.version !== undefined) normalized.version = baseMeta.version;
  if (Array.isArray(baseMeta.aliases)) normalized.aliases = [...baseMeta.aliases];

  const bodyMd = rawEntry.bodyMd !== undefined ? rawEntry.bodyMd : baseMeta.bodyMd;
  if (typeof bodyMd === 'string') {
    normalized._bodyMd = bodyMd;
  }
  if (typeof defaults.packDir === 'string') {
    normalized._packDir = defaults.packDir;
  }
  if (rawEntry.tombstoned === true) {
    normalized._preTombstoned = true;
  }

  return normalized;
}

export function applyTombstones(entries, tombstones = [], opts = {}) {
  if (!Array.isArray(entries)) {
    throw new PackQueryError('applyTombstones expects an array of entries', {
      code: 'KB_INVALID_QUERY_ENTRIES',
    });
  }
  if (!Array.isArray(tombstones)) {
    throw new PackQueryError('applyTombstones expects an array of tombstones', {
      code: 'KB_INVALID_TOMBSTONES',
    });
  }

  const defaultTargetTrust =
    opts.targetTrust !== undefined
      ? normalizeTrust(opts.targetTrust)
      : opts.defaultTrust !== undefined
        ? normalizeTrust(opts.defaultTrust)
        : 'local';

  // Index candidate tombstones by target entry id
  const tombstonesByTargetId = new Map();

  for (const ts of tombstones) {
    if (!isPlainObject(ts) || typeof ts.id !== 'string') {
      continue;
    }

    const authoritativePackId = ts[BOUND_PACK_ID] ?? opts.emitterPackId ?? opts.packId;
    if (
      authoritativePackId !== undefined &&
      ((ts.emitterPackId !== undefined && ts.emitterPackId !== authoritativePackId) ||
        (ts.packId !== undefined && ts.packId !== authoritativePackId))
    ) {
      // Spoofed emitterPackId/packId conflicting with authoritative emitter namespace
      continue;
    }

    const emitterPackId = authoritativePackId ?? ts.emitterPackId ?? ts.packId;
    if (typeof emitterPackId !== 'string') {
      continue;
    }

    const rawAuthoritativeTrust = ts[BOUND_TRUST] ?? opts.emitterTrust ?? opts.trust;
    const authoritativeTrust =
      rawAuthoritativeTrust !== undefined ? normalizeTrust(rawAuthoritativeTrust) : undefined;

    const candidateTsTrusts = [ts.emitterTrust, ts.trust].filter((t) => t !== undefined);
    let declaredTsTrust;
    if (candidateTsTrusts.length > 0) {
      declaredTsTrust = normalizeTrust(candidateTsTrusts[0]);
      for (let i = 1; i < candidateTsTrusts.length; i += 1) {
        declaredTsTrust = effectiveTrust(declaredTsTrust, candidateTsTrusts[i]);
      }
    }

    let emitterTrust;
    if (authoritativeTrust !== undefined && declaredTsTrust !== undefined) {
      emitterTrust = effectiveTrust(authoritativeTrust, declaredTsTrust);
    } else if (authoritativeTrust !== undefined) {
      emitterTrust = authoritativeTrust;
    } else if (declaredTsTrust !== undefined) {
      emitterTrust = declaredTsTrust;
    } else {
      continue;
    }
    const declaredTargetTrust =
      ts.targetTrust !== undefined ? normalizeTrust(ts.targetTrust) : undefined;

    if (!tombstonesByTargetId.has(ts.id)) {
      tombstonesByTargetId.set(ts.id, []);
    }
    tombstonesByTargetId.get(ts.id).push({
      id: ts.id,
      emitterPackId,
      emitterTrust,
      declaredTargetTrust,
    });
  }

  const includeTombstoned = opts.includeTombstoned === true;
  const output = [];

  for (const entry of entries) {
    const baseMeta = isPlainObject(entry?.meta) ? entry.meta : entry;
    const entryId = entry?.id ?? baseMeta?.id;
    const entryTrust = normalizeTrust(
      entry?.effectiveTrust ??
        entry?.trust ??
        baseMeta?.effectiveTrust ??
        baseMeta?.trust ??
        defaultTargetTrust
    );

    let isTombstoned = entry?._preTombstoned === true || entry?.tombstoned === true;

    const matchingTombstones = tombstonesByTargetId.get(entryId);
    if (!isTombstoned && matchingTombstones) {
      for (const ts of matchingTombstones) {
        const authorizedAgainstEntry = canTombstone(
          ts.emitterPackId,
          ts.emitterTrust,
          entryId,
          entryTrust
        );
        const authorizedAgainstDeclared =
          ts.declaredTargetTrust === undefined ||
          canTombstone(ts.emitterPackId, ts.emitterTrust, entryId, ts.declaredTargetTrust);

        if (authorizedAgainstEntry && authorizedAgainstDeclared) {
          isTombstoned = true;
          break;
        }
      }
    }

    if (isTombstoned) {
      if (includeTombstoned) {
        output.push({ ...entry, tombstoned: true });
      }
    } else if (includeTombstoned) {
      output.push({ ...entry, tombstoned: false });
    } else {
      output.push(entry);
    }
  }

  return output;
}

function loadPackUnitFromDir(packDir) {
  const canonicalRoot = resolveContainedPackRoot(packDir);
  const realPackManifestPath = assertContainedRegularFile(
    canonicalRoot,
    path.join(canonicalRoot, 'pack.jsonl'),
    'pack.jsonl',
    { required: true }
  );
  const packManifestBuf = fs.readFileSync(realPackManifestPath);
  const packRows = parseJsonl(packManifestBuf, { schema: 'pack' });
  if (packRows.length !== 1) {
    throw new PackQueryError(`Invalid pack.jsonl in ${packDir}`, {
      code: 'KB_PACK_MANIFEST_INVALID',
    });
  }
  const pack = packRows[0];

  const indexDirPath = path.join(canonicalRoot, 'index');
  let realIndexDir = null;
  try {
    const idxStat = fs.lstatSync(indexDirPath);
    if (idxStat.isSymbolicLink()) {
      throw new PackQueryError("Symbolic link 'index' inside pack is prohibited", {
        code: 'KB_SYMLINK_REJECTED',
      });
    }
    if (!idxStat.isDirectory()) {
      throw new PackQueryError("Expected 'index' inside pack to be a directory", {
        code: 'KB_INVALID_INDEX_DIR',
      });
    }
    realIndexDir = fs.realpathSync(indexDirPath);
    if (!isStrictlyInsideRoot(canonicalRoot, realIndexDir)) {
      throw new PackQueryError("Pack 'index' directory escapes pack root containment", {
        code: 'KB_PATH_CONTAINMENT_VIOLATION',
      });
    }
  } catch (err) {
    if (err instanceof PackQueryError) {
      throw err;
    }
    if (!err || err.code !== 'ENOENT') {
      throw err;
    }
  }

  let entries = [];
  let realIndexTombstonesPath = null;
  if (realIndexDir !== null) {
    const realEntriesPath = assertContainedRegularFile(
      canonicalRoot,
      path.join(realIndexDir, 'entries.jsonl'),
      'index/entries.jsonl'
    );
    if (realEntriesPath !== null) {
      entries = parseJsonl(fs.readFileSync(realEntriesPath), { schema: 'indexEntry' });
    }
    realIndexTombstonesPath = assertContainedRegularFile(
      canonicalRoot,
      path.join(realIndexDir, 'tombstones.jsonl'),
      'index/tombstones.jsonl'
    );
  }

  const realRootTombstonesPath = assertContainedRegularFile(
    canonicalRoot,
    path.join(canonicalRoot, 'tombstones.jsonl'),
    'tombstones.jsonl'
  );

  let tombstones = [];
  if (realIndexTombstonesPath !== null) {
    tombstones = parseJsonl(fs.readFileSync(realIndexTombstonesPath), { schema: 'tombstone' });
  } else if (realRootTombstonesPath !== null) {
    tombstones = parseJsonl(fs.readFileSync(realRootTombstonesPath), { schema: 'tombstone' });
  }

  return {
    pack,
    packId: pack.packId,
    trust: pack.trust,
    packDir: canonicalRoot,
    entries,
    tombstones,
  };
}

function extractPackUnits(packData) {
  if (typeof packData === 'string') {
    return { units: [loadPackUnitFromDir(packData)], extraTombstones: [] };
  }

  if (Array.isArray(packData)) {
    const units = packData.map((item) =>
      typeof item === 'string' ? loadPackUnitFromDir(item) : item
    );
    return { units, extraTombstones: [] };
  }

  if (!isPlainObject(packData)) {
    throw new PackQueryError('packData must be a pack object, array of packs, or pack directory path', {
      code: 'KB_INVALID_PACK_DATA',
    });
  }

  if (Array.isArray(packData.packs)) {
    const units = packData.packs.map((item) =>
      typeof item === 'string' ? loadPackUnitFromDir(item) : item
    );
    const extraTombstones = Array.isArray(packData.tombstones) ? packData.tombstones : [];
    return { units, extraTombstones };
  }

  if (typeof packData.packDir === 'string' && !Array.isArray(packData.entries)) {
    const loaded = loadPackUnitFromDir(packData.packDir);
    return {
      units: [
        {
          ...loaded,
          ...packData,
          entries: loaded.entries,
          tombstones: packData.tombstones ?? loaded.tombstones,
        },
      ],
      extraTombstones: [],
    };
  }

  return { units: [packData], extraTombstones: [] };
}

function matchesTextQuery(entry, rawText) {
  if (typeof rawText !== 'string') return true;
  const trimmed = rawText.trim().toLowerCase();
  if (trimmed.length === 0) return true;

  const tokens = trimmed.split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return true;

  const fields = [
    entry.id,
    entry.title,
    entry.category,
    entry.summary ?? '',
    ...entry.tags,
    ...entry.phrases,
    ...(entry.aliases ?? []),
  ].map((s) => String(s).toLowerCase());

  return tokens.every((token) => fields.some((field) => field.includes(token)));
}

function hydrateBodyIfNeeded(entry) {
  if (typeof entry._bodyMd === 'string') {
    return entry._bodyMd;
  }
  if (typeof entry._packDir === 'string' && typeof entry.path === 'string') {
    const canonicalRoot = resolveContainedPackRoot(entry._packDir);
    if (
      entry.path.length === 0 ||
      entry.path.includes('\0') ||
      entry.path.includes('\\') ||
      entry.path.startsWith('/')
    ) {
      throw new PackQueryError(`Entry path '${entry.path}' escapes pack root`, {
        code: 'KB_PATH_CONTAINMENT_VIOLATION',
      });
    }
    const parts = entry.path.split('/');
    let currentPath = canonicalRoot;
    for (let i = 0; i < parts.length; i += 1) {
      const seg = parts[i];
      if (!seg || seg === '.' || seg === '..') {
        throw new PackQueryError(`Entry path '${entry.path}' escapes pack root`, {
          code: 'KB_PATH_CONTAINMENT_VIOLATION',
        });
      }
      currentPath = path.join(currentPath, seg);
      if (i < parts.length - 1) {
        const dirStat = fs.lstatSync(currentPath);
        if (dirStat.isSymbolicLink()) {
          throw new PackQueryError(`Symbolic link in '${entry.path}' is prohibited`, {
            code: 'KB_SYMLINK_REJECTED',
          });
        }
      }
    }
    const realTarget = assertContainedRegularFile(canonicalRoot, currentPath, entry.path, {
      required: true,
    });
    const parsed = parseLine1Header(fs.readFileSync(realTarget), { packId: entry.packId });
    return parsed.bodyMd;
  }
  return '';
}

function projectQueryEntry(entry, { includeBody, includeTombstoned }) {
  const projected = {
    id: entry.id,
    packId: entry.packId,
    sourceId: entry.sourceId,
    trust: entry.effectiveTrust,
    effectiveTrust: entry.effectiveTrust,
    title: entry.title,
    category: entry.category,
    tags: [...entry.tags],
    phrases: [...entry.phrases],
    updatedAt: entry.updatedAt,
  };

  if (entry.path !== undefined) projected.path = entry.path;
  if (entry.sha256 !== undefined) projected.sha256 = entry.sha256;
  if (entry.summary !== undefined) projected.summary = entry.summary;
  if (entry.status !== undefined) projected.status = entry.status;
  if (entry.version !== undefined) projected.version = entry.version;
  if (entry.aliases !== undefined) projected.aliases = [...entry.aliases];
  if (includeTombstoned) projected.tombstoned = entry.tombstoned === true;

  if (includeBody) {
    projected.bodyMd = hydrateBodyIfNeeded(entry);
  }

  return projected;
}

export function queryPack(packData, queryOpts = {}) {
  if (!isPlainObject(queryOpts)) {
    throw new PackQueryError('queryOpts must be a plain object', {
      code: 'KB_INVALID_QUERY_OPTIONS',
    });
  }

  const offset = queryOpts.offset ?? 0;
  if (typeof offset !== 'number' || !Number.isInteger(offset) || offset < 0) {
    throw new RangeError(`offset must be a non-negative integer (received ${String(offset)})`);
  }

  const limit = queryOpts.limit;
  if (limit !== undefined && limit !== null) {
    if (typeof limit !== 'number' || !Number.isInteger(limit) || limit < 0) {
      throw new RangeError(`limit must be a non-negative integer (received ${String(limit)})`);
    }
  }

  const { units, extraTombstones } = extractPackUnits(packData);

  const collisionMap = new Map();
  const collectedTombstones = [];

  for (const unit of units) {
    if (!isPlainObject(unit)) {
      throw new PackQueryError('Each pack entry in packData must be an object', {
        code: 'KB_INVALID_PACK_DATA',
      });
    }

    const manifest = isPlainObject(unit.pack) ? unit.pack : null;
    if (
      unit.packId !== undefined &&
      manifest?.packId !== undefined &&
      unit.packId !== manifest.packId
    ) {
      throw new TrustError(
        `Pack unit packId '${String(unit.packId)}' does not match manifest packId '${String(manifest.packId)}'`,
        { code: 'KB_ENTRY_NAMESPACE_MISMATCH' }
      );
    }
    const unitPackId = unit.packId ?? manifest?.packId;
    const unitSourceId = unit.sourceId ?? unitPackId;

    let rawUnitTrust;
    if (unit.effectiveTrust !== undefined && unit.trust !== undefined) {
      rawUnitTrust = effectiveTrust(unit.effectiveTrust, unit.trust);
    } else {
      rawUnitTrust =
        unit.effectiveTrust ??
        unit.trust ??
        manifest?.trust ??
        queryOpts.defaultTrust;
    }
    if (
      rawUnitTrust === undefined &&
      (unitPackId !== undefined ||
        manifest !== null ||
        typeof unit.packDir === 'string' ||
        units.length > 1)
    ) {
      rawUnitTrust = 'local';
    }
    const unitTrust = rawUnitTrust !== undefined ? normalizeTrust(rawUnitTrust) : undefined;
    const unitEntries = Array.isArray(unit.entries) ? unit.entries : [];

    for (const rawEntry of unitEntries) {
      const normalized = normalizeEntryShape(rawEntry, {
        packId: unitPackId,
        sourceId: unitSourceId,
        trust: unitTrust,
        effectiveTrust: unitTrust,
        packDir: unit.packDir,
      });

      const existing = collisionMap.get(normalized.id);
      if (!existing) {
        collisionMap.set(normalized.id, normalized);
      } else {
        const winner = resolveEntryCollision(existing, normalized);
        collisionMap.set(normalized.id, winner);
      }
    }

    if (Array.isArray(unit.tombstones)) {
      const boundTrust = unitTrust ?? normalizeTrust(queryOpts.defaultTrust ?? 'local');
      for (const ts of unit.tombstones) {
        if (!isPlainObject(ts)) continue;
        const wrappedTs = clonePlainObject(ts);
        if (unitPackId !== undefined) {
          wrappedTs[BOUND_PACK_ID] = unitPackId;
        }
        wrappedTs[BOUND_TRUST] = boundTrust;
        collectedTombstones.push(wrappedTs);
      }
    }
  }

  for (const ts of extraTombstones) {
    if (isPlainObject(ts)) {
      collectedTombstones.push(clonePlainObject(ts));
    }
  }
  if (Array.isArray(queryOpts.tombstones)) {
    for (const ts of queryOpts.tombstones) {
      if (isPlainObject(ts)) {
        collectedTombstones.push(clonePlainObject(ts));
      }
    }
  }

  const includeTombstoned = queryOpts.includeTombstoned === true;
  const activeEntries = applyTombstones([...collisionMap.values()], collectedTombstones, {
    defaultTrust: queryOpts.defaultTrust ?? 'local',
    includeTombstoned,
  });

  // Prepare filter predicates
  const categorySet =
    queryOpts.category === undefined
      ? null
      : new Set(Array.isArray(queryOpts.category) ? queryOpts.category : [queryOpts.category]);

  const requiredTags = [];
  if (typeof queryOpts.tag === 'string') {
    requiredTags.push(queryOpts.tag);
  }
  if (Array.isArray(queryOpts.tags)) {
    requiredTags.push(...queryOpts.tags);
  }

  const normalizedPhraseFilter =
    typeof queryOpts.phrase === 'string' ? queryOpts.phrase.trim().toLowerCase() : null;

  const trustFilterSet =
    queryOpts.trust === undefined
      ? null
      : new Set(
          (Array.isArray(queryOpts.trust) ? queryOpts.trust : [queryOpts.trust]).map((t) =>
            normalizeTrust(t)
          )
        );

  const minTrustFilter =
    queryOpts.minTrust !== undefined ? normalizeTrust(queryOpts.minTrust) : null;

  const searchQuery = queryOpts.text ?? queryOpts.query ?? queryOpts.q;

  const matched = activeEntries.filter((entry) => {
    if (queryOpts.packId !== undefined && entry.packId !== queryOpts.packId) {
      return false;
    }
    if (queryOpts.status !== undefined && entry.status !== queryOpts.status) {
      return false;
    }
    if (categorySet !== null && !categorySet.has(entry.category)) {
      return false;
    }
    if (requiredTags.length > 0 && !requiredTags.every((t) => entry.tags.includes(t))) {
      return false;
    }
    if (
      normalizedPhraseFilter !== null &&
      !entry.phrases.some((p) => p.trim().toLowerCase() === normalizedPhraseFilter)
    ) {
      return false;
    }
    if (trustFilterSet !== null && !trustFilterSet.has(entry.effectiveTrust)) {
      return false;
    }
    if (minTrustFilter !== null && compareTrust(entry.effectiveTrust, minTrustFilter) < 0) {
      return false;
    }
    if (searchQuery !== undefined && !matchesTextQuery(entry, searchQuery)) {
      return false;
    }
    return true;
  });

  const sortBy = queryOpts.sortBy ?? 'default';
  const defaultOrder = sortBy === 'trust' ? 'desc' : 'asc';
  const sortOrder = queryOpts.sortOrder ?? defaultOrder;
  if (sortOrder !== 'asc' && sortOrder !== 'desc') {
    throw new PackQueryError(`Invalid sortOrder '${String(sortOrder)}'; expected 'asc' or 'desc'`, {
      code: 'KB_INVALID_SORT_ORDER',
    });
  }
  const dirMultiplier = sortOrder === 'desc' ? -1 : 1;

  matched.sort((a, b) => {
    if (sortBy === 'default') {
      const trustDiff = compareTrust(b.effectiveTrust, a.effectiveTrust);
      if (trustDiff !== 0) return trustDiff;
      return compareCodeUnits(a.id, b.id);
    }
    if (sortBy === 'id') {
      return dirMultiplier * compareCodeUnits(a.id, b.id);
    }
    if (sortBy === 'trust') {
      const trustDiff = dirMultiplier * compareTrust(a.effectiveTrust, b.effectiveTrust);
      if (trustDiff !== 0) return trustDiff;
      return compareCodeUnits(a.id, b.id);
    }
    if (sortBy === 'updatedAt') {
      const aTime = Date.parse(a.updatedAt);
      const bTime = Date.parse(b.updatedAt);
      if (!Number.isNaN(aTime) && !Number.isNaN(bTime) && aTime !== bTime) {
        return dirMultiplier * (aTime < bTime ? -1 : 1);
      }
      const strCmp = compareCodeUnits(a.updatedAt, b.updatedAt);
      if (strCmp !== 0) return dirMultiplier * strCmp;
      return compareCodeUnits(a.id, b.id);
    }
    if (sortBy === 'title') {
      const titleCmp = compareCodeUnits(a.title, b.title);
      if (titleCmp !== 0) return dirMultiplier * titleCmp;
      return compareCodeUnits(a.id, b.id);
    }
    throw new PackQueryError(`Unsupported sortBy field '${String(sortBy)}'`, {
      code: 'KB_INVALID_SORT_BY',
    });
  });

  const total = matched.length;
  const pageSlice =
    limit !== undefined && limit !== null
      ? matched.slice(offset, offset + limit)
      : matched.slice(offset);

  const includeBody = queryOpts.includeBody === true;
  const projectedEntries = pageSlice.map((entry) =>
    projectQueryEntry(entry, { includeBody, includeTombstoned })
  );

  return {
    entries: projectedEntries,
    total,
    offset,
    limit: limit ?? null,
    hasMore: offset + projectedEntries.length < total,
  };
}
