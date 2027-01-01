import fs from 'node:fs';
import path from 'node:path';

import { parseJsonObject } from '../core/json.mjs';
import { parseJsonl } from '../core/jsonl.mjs';
import { readHeaderSlice, readSummarySlice, verifyEntryDigest } from './byte-range.mjs';
import {
  TrustError,
  canTombstone,
  compareTrust,
  effectiveTrust,
  normalizeTrust,
  trustRank,
  resolveEntryCollision,
  validateEntryId,
} from './trust.mjs';

const BOUND_PACK_ID = Symbol('kb.boundPackId');
const BOUND_TRUST = Symbol('kb.boundTrust');

export const KB_SEARCH_DEFAULT_LIMIT = 20;
export const KB_SEARCH_MAX_LIMIT = 50;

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
  if (baseMeta.byteLength !== undefined) normalized.byteLength = baseMeta.byteLength;
  if (baseMeta.status !== undefined) normalized.status = baseMeta.status;
  if (baseMeta.version !== undefined) normalized.version = baseMeta.version;
  if (Array.isArray(baseMeta.aliases)) normalized.aliases = [...baseMeta.aliases];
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

function joinRollups(entryRows, tagRows = [], phraseRows = []) {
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

function loadPackUnitFromDir(packDir) {
  const canonicalRoot = resolveContainedPackRoot(packDir);
  const realPackManifestPath = assertContainedRegularFile(
    canonicalRoot,
    path.join(canonicalRoot, 'pack.json'),
    'pack.json',
    { required: true }
  );
  const packManifestBuf = fs.readFileSync(realPackManifestPath);
  let pack;
  try {
    pack = parseJsonObject(packManifestBuf, { schema: 'pack' });
  } catch (err) {
    if (err?.code === 'KB_VALIDATION_ERROR') throw err;
    throw new PackQueryError(`Invalid pack.json in ${packDir}: ${err.message}`, {
      code: 'KB_PACK_MANIFEST_INVALID',
      cause: err,
    });
  }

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
  let hashes = [];
  let realIndexTombstonesPath = null;
  if (realIndexDir !== null) {
    const realEntriesPath = assertContainedRegularFile(
      canonicalRoot,
      path.join(realIndexDir, 'entries.jsonl'),
      'index/entries.jsonl'
    );
    if (realEntriesPath !== null) {
      const rawEntries = parseJsonl(fs.readFileSync(realEntriesPath), { schema: 'indexEntry' });
      const realTagsPath = assertContainedRegularFile(
        canonicalRoot,
        path.join(realIndexDir, 'tags.jsonl'),
        'index/tags.jsonl'
      );
      const realPhrasesPath = assertContainedRegularFile(
        canonicalRoot,
        path.join(realIndexDir, 'phrases.jsonl'),
        'index/phrases.jsonl'
      );
      const tagRows =
        realTagsPath !== null ? parseJsonl(fs.readFileSync(realTagsPath), { schema: 'indexTag' }) : [];
      const phraseRows =
        realPhrasesPath !== null
          ? parseJsonl(fs.readFileSync(realPhrasesPath), { schema: 'indexPhrase' })
          : [];
      entries = joinRollups(rawEntries, tagRows, phraseRows);
    }
    const realHashesPath = assertContainedRegularFile(
      canonicalRoot,
      path.join(realIndexDir, 'hashes.jsonl'),
      'index/hashes.jsonl'
    );
    if (realHashesPath !== null) {
      hashes = parseJsonl(fs.readFileSync(realHashesPath), { schema: 'hashRow' });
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
    hashes,
    tombstones,
  };
}

export async function readEntryHeaderFromPack(packDir, entryId, opts = {}) {
  const unit = loadPackUnitFromDir(packDir);
  const entry = unit.entries.find((e) => e.id === entryId);
  if (!entry || typeof entry.path !== 'string') return null;
  const hashRow = unit.hashes.find((h) => h.id === entryId);
  if (!hashRow) return null;
  const realEntryPath = assertContainedRegularFile(
    unit.packDir,
    path.join(unit.packDir, ...entry.path.split('/')),
    entry.path,
    { required: true }
  );
  return readHeaderSlice(realEntryPath, hashRow, { packId: unit.packId, ...opts });
}

export async function readEntrySummaryFromPack(packDir, entryId, opts = {}) {
  const unit = loadPackUnitFromDir(packDir);
  const entry = unit.entries.find((e) => e.id === entryId);
  if (!entry || typeof entry.path !== 'string') return null;
  const hashRow = unit.hashes.find((h) => h.id === entryId) ?? {
    id: entry.id,
    sha256: entry.sha256,
    byteLength: entry.byteLength,
    headerBytes: 0,
  };
  const realEntryPath = assertContainedRegularFile(
    unit.packDir,
    path.join(unit.packDir, ...entry.path.split('/')),
    entry.path,
    { required: true }
  );
  const res = await readSummarySlice(realEntryPath, hashRow, opts);
  if (opts.verifyDigest === true && hashRow.sha256 && res.fallback) {
    verifyEntryDigest(fs.readFileSync(realEntryPath), hashRow.sha256, entry.path);
  }
  return res;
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
    ...entry.tags,
    ...entry.phrases,
    ...(entry.aliases ?? []),
  ].map((value) => String(value).toLowerCase());

  return tokens.every((token) => fields.some((field) => field.includes(token)));
}

function relevanceScore(entry, rawText) {
  if (typeof rawText !== 'string' || rawText.trim().length === 0) return 0;
  const tokens = rawText.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const buckets = [
    [String(entry.title ?? '').toLowerCase(), 5],
    [String(entry.id ?? '').toLowerCase(), 3],
    [String(entry.category ?? '').toLowerCase(), 2],
    [
      [...entry.tags, ...entry.phrases].map((v) => String(v).toLowerCase()),
      2,
    ],
    [(entry.aliases ?? []).map((v) => String(v).toLowerCase()), 1],
  ];
  let score = 0;
  for (const token of tokens) {
    for (const [value, weight] of buckets) {
      if (Array.isArray(value)) {
        if (value.some((item) => item.includes(token))) score += weight;
      } else if (value.includes(token)) {
        score += weight;
      }
    }
  }
  return score;
}

export function defaultSortOrder(sortBy) {
  if (sortBy === 'updatedAt' || sortBy === 'trust' || sortBy === 'relevance') return 'desc';
  return 'asc';
}

export function resolveSortBy(queryOpts = {}) {
  if (typeof queryOpts.sortBy === 'string' && queryOpts.sortBy.length > 0) return queryOpts.sortBy;
  const text = queryOpts.text ?? queryOpts.query ?? queryOpts.q;
  return typeof text === 'string' && text.trim().length > 0 ? 'relevance' : 'updatedAt';
}

export function sortKeyForEntry(entry, sortBy, text = '') {
  if (sortBy === 'relevance') return relevanceScore(entry, text);
  if (sortBy === 'updatedAt') {
    const parsed = Date.parse(entry.updatedAt ?? '');
    return Number.isNaN(parsed) ? 0 : parsed;
  }
  if (sortBy === 'title') return String(entry.title ?? '');
  if (sortBy === 'id') return String(entry.id ?? '');
  if (sortBy === 'trust') return trustRank(entry.effectiveTrust ?? entry.trust ?? 'local');
  throw new PackQueryError(`Unsupported sortBy field '${String(sortBy)}'`, {
    code: 'KB_INVALID_SORT_BY',
  });
}

export function compareEntries(a, b, options = {}) {
  const sortBy = options.sortBy ?? 'updatedAt';
  const text = options.text ?? '';
  const sortOrder = options.sortOrder ?? defaultSortOrder(sortBy);
  const dir = sortOrder === 'desc' ? -1 : 1;
  const keyA = sortKeyForEntry(a, sortBy, text);
  const keyB = sortKeyForEntry(b, sortBy, text);
  let cmp = 0;
  if (typeof keyA === 'number' && typeof keyB === 'number') {
    cmp = keyA < keyB ? -1 : keyA > keyB ? 1 : 0;
  } else {
    cmp = compareCodeUnits(String(keyA), String(keyB));
  }
  if (cmp !== 0) return dir * cmp;
  return compareCodeUnits(String(a.id), String(b.id));
}

function isEntryAfterCursor(entry, cursor, sortBy, sortOrder, text) {
  const entryKey = sortKeyForEntry(entry, sortBy, text);
  const cursorKey = cursor.k;
  const dir = sortOrder === 'desc' ? -1 : 1;
  let cmp;
  if (typeof entryKey === 'number' && typeof cursorKey === 'number') {
    cmp = entryKey < cursorKey ? -1 : entryKey > cursorKey ? 1 : 0;
  } else if (typeof entryKey === 'number' || typeof cursorKey === 'number') {
    throw new PackQueryError('Cursor position does not match the sort key type', {
      code: 'KB_INVALID_TOOL_ARGS',
    });
  } else {
    cmp = compareCodeUnits(String(entryKey), String(cursorKey));
  }
  if (cmp !== 0) return dir * cmp > 0;
  return compareCodeUnits(String(entry.id), String(cursor.id)) > 0;
}

export function projectEntryFields(entry, fields) {
  if (!Array.isArray(fields) || fields.length === 0) return { ...entry };
  const projected = {};
  for (const field of fields) {
    if (typeof field === 'string' && entry[field] !== undefined) projected[field] = entry[field];
  }
  return projected;
}

export function applyGlobalPage(entries, options = {}) {
  const sortBy = options.sortBy ?? 'updatedAt';
  const sortOrder = options.sortOrder ?? defaultSortOrder(sortBy);
  const text = options.text ?? '';
  const cursor = options.cursor ?? null;
  const offset = Number.isInteger(options.offset) && options.offset > 0 ? options.offset : 0;
  const requestedLimit = options.limit;
  const limit =
    requestedLimit === undefined || requestedLimit === null
      ? KB_SEARCH_DEFAULT_LIMIT
      : requestedLimit;
  if (!Number.isInteger(limit) || limit < 0) {
    throw new PackQueryError('limit must be a non-negative integer', { code: 'KB_INVALID_TOOL_ARGS' });
  }
  if (limit > KB_SEARCH_MAX_LIMIT) {
    throw new PackQueryError(`limit exceeds maximum of ${KB_SEARCH_MAX_LIMIT}`, {
      code: 'KB_INVALID_TOOL_ARGS',
    });
  }

  const sorted = [...entries].sort((a, b) => compareEntries(a, b, { sortBy, sortOrder, text }));
  let remaining = sorted;
  if (cursor !== null) {
    remaining = remaining.filter((entry) => isEntryAfterCursor(entry, cursor, sortBy, sortOrder, text));
  } else if (offset > 0) {
    remaining = remaining.slice(offset);
  }

  const selected = remaining.slice(0, limit);
  const truncated = remaining.length > selected.length;
  const truncatedBy = truncated ? 'limit' : null;
  const project = typeof options.project === 'function' ? options.project : (entry) => entry;
  const items = selected.map((raw) => ({ raw, row: project(raw) }));
  return {
    items,
    totalMatches: sorted.length,
    truncated,
    truncatedBy,
    sortBy,
    sortOrder,
  };
}

function selectPage(entries, offset, limit) {
  const start = offset > 0 ? Math.min(offset, entries.length) : 0;
  const end = limit === null ? entries.length : Math.min(start + limit, entries.length);
  return entries.slice(start, end);
}

function projectQueryEntry(entry, { fields, includeTombstoned }) {
  const base = {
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
  if (entry.path !== undefined) base.path = entry.path;
  if (entry.sha256 !== undefined) base.sha256 = entry.sha256;
  if (entry.byteLength !== undefined) base.byteLength = entry.byteLength;
  if (entry.status !== undefined) base.status = entry.status;
  if (entry.version !== undefined) base.version = entry.version;
  if (entry.aliases !== undefined) base.aliases = [...entry.aliases];
  if (includeTombstoned) base.tombstoned = entry.tombstoned === true;
  if (Array.isArray(fields) && fields.length > 0) {
    const projected = { id: entry.id };
    for (const field of fields) {
      if (typeof field === 'string' && base[field] !== undefined) projected[field] = base[field];
    }
    return projected;
  }
  return base;
}

export function queryPack(packData, queryOpts = {}) {
  if (!isPlainObject(queryOpts)) {
    throw new PackQueryError('queryOpts must be a plain object', {
      code: 'KB_INVALID_QUERY_OPTIONS',
    });
  }

  if (queryOpts.includeBody !== undefined && queryOpts.includeBody !== false) {
    throw new PackQueryError('Metadata queries do not support includeBody', {
      code: 'KB_INVALID_TOOL_ARGS',
    });
  }

  const offset = queryOpts.offset ?? 0;
  if (typeof offset !== 'number' || !Number.isInteger(offset) || offset < 0) {
    throw new RangeError(`offset must be a non-negative integer (received ${String(offset)})`);
  }

  const rawLimit = queryOpts.limit;
  if (rawLimit !== undefined && rawLimit !== null) {
    if (typeof rawLimit !== 'number' || !Number.isInteger(rawLimit) || rawLimit < 0) {
      throw new RangeError(`limit must be a non-negative integer (received ${String(rawLimit)})`);
    }
    if (rawLimit > KB_SEARCH_MAX_LIMIT) {
      throw new PackQueryError(`limit exceeds maximum of ${KB_SEARCH_MAX_LIMIT}`, {
        code: 'KB_INVALID_TOOL_ARGS',
      });
    }
  }
  const limit = rawLimit === null ? null : rawLimit === undefined ? KB_SEARCH_DEFAULT_LIMIT : rawLimit;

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
      let entrySource = rawEntry;
      const sourceBase = isPlainObject(rawEntry?.meta) ? rawEntry.meta : rawEntry;
      const sourceIdValue = rawEntry?.id ?? sourceBase?.id;
      if (
        typeof sourceIdValue === 'string' &&
        (!Array.isArray(sourceBase?.tags) || !Array.isArray(sourceBase?.phrases)) &&
        (Array.isArray(unit.tags) || Array.isArray(unit.phrases))
      ) {
        const joined = joinRollups(
          [{ ...sourceBase, id: sourceIdValue }],
          Array.isArray(unit.tags) ? unit.tags : [],
          Array.isArray(unit.phrases) ? unit.phrases : []
        )[0];
        entrySource = isPlainObject(rawEntry?.meta)
          ? { ...rawEntry, meta: { ...rawEntry.meta, tags: joined.tags, phrases: joined.phrases } }
          : { ...rawEntry, tags: joined.tags, phrases: joined.phrases };
      }
      const normalized = normalizeEntryShape(entrySource, {
        packId: unitPackId,
        sourceId: unitSourceId,
        trust: unitTrust,
        effectiveTrust: unitTrust,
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

  const categorySet =
    queryOpts.category === undefined
      ? null
      : new Set(Array.isArray(queryOpts.category) ? queryOpts.category : [queryOpts.category]);

  const requiredTags = [];
  if (typeof queryOpts.tag === 'string') requiredTags.push(queryOpts.tag);
  if (Array.isArray(queryOpts.tags)) requiredTags.push(...queryOpts.tags);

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
  const updatedAfterMs =
    typeof queryOpts.updatedAfter === 'string' ? Date.parse(queryOpts.updatedAfter) : NaN;
  const updatedBeforeMs =
    typeof queryOpts.updatedBefore === 'string' ? Date.parse(queryOpts.updatedBefore) : NaN;

  const matched = activeEntries.filter((entry) => {
    if (queryOpts.packId !== undefined && entry.packId !== queryOpts.packId) return false;
    if (queryOpts.status !== undefined && entry.status !== queryOpts.status) return false;
    if (categorySet !== null && !categorySet.has(entry.category)) return false;
    if (requiredTags.length > 0 && !requiredTags.every((t) => entry.tags.includes(t))) return false;
    if (
      normalizedPhraseFilter !== null &&
      !entry.phrases.some((p) => p.trim().toLowerCase() === normalizedPhraseFilter)
    ) {
      return false;
    }
    if (trustFilterSet !== null && !trustFilterSet.has(entry.effectiveTrust)) return false;
    if (minTrustFilter !== null && compareTrust(entry.effectiveTrust, minTrustFilter) < 0) return false;
    if (searchQuery !== undefined && !matchesTextQuery(entry, searchQuery)) return false;
    if (!Number.isNaN(updatedAfterMs)) {
      const ms = Date.parse(entry.updatedAt ?? '');
      if (Number.isNaN(ms) || ms < updatedAfterMs) return false;
    }
    if (!Number.isNaN(updatedBeforeMs)) {
      const ms = Date.parse(entry.updatedAt ?? '');
      if (Number.isNaN(ms) || ms > updatedBeforeMs) return false;
    }
    return true;
  });

  const sortBy = resolveSortBy(queryOpts);
  const sortOrder = queryOpts.sortOrder ?? defaultSortOrder(sortBy);
  if (sortOrder !== 'asc' && sortOrder !== 'desc') {
    throw new PackQueryError(`Invalid sortOrder '${String(sortOrder)}'; expected 'asc' or 'desc'`, {
      code: 'KB_INVALID_SORT_ORDER',
    });
  }
  matched.sort((a, b) => compareEntries(a, b, { sortBy, sortOrder, text: searchQuery ?? '' }));

  const total = matched.length;
  const pageSlice = selectPage(matched, offset, limit);
  const fields = queryOpts.fields;
  const projectedEntries = pageSlice.map((entry) =>
    projectQueryEntry(entry, { fields, includeTombstoned })
  );

  return {
    entries: projectedEntries,
    total,
    offset,
    limit: limit ?? null,
    hasMore: offset + projectedEntries.length < total,
  };
}
