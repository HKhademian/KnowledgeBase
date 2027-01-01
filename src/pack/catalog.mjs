import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import { parseJsonObject, serializeJsonObject } from '../core/json.mjs';
import { assertValidSchema, validateSchema } from '../core/schemas.mjs';
import { assertSafeRelativePosixPath } from '../drivers/normalize.mjs';
import { removeMirrorSafely } from '../security/mirror-guard.mjs';
import { withOuterLock } from '../security/mutation-wall.mjs';
import { canonicalizeRepoUri } from './discovery.mjs';
import { buildPackIndexes, computeEntrySha256, detectCaseCollisions } from './indexer.mjs';
import { compareTrust, effectiveTrust, normalizeTrust, trustRank } from './trust.mjs';

export const CATALOG_FINDING_CODES = Object.freeze([
  'cycle',
  'trust_escalation',
  'broken_ref',
  'stale_head',
]);

const CATALOG_FILE = 'catalog.json';
const CATALOG_LOCK_FILE = '.catalog.lock';
const ACTIVE_HEAD_FILE = 'catalog-head.json';
const SHA_RE = /^[0-9a-f]{40,64}$/i;

export class CatalogError extends Error {
  constructor(message, { code = 'KB_CATALOG_ERROR', cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'CatalogError';
    this.code = code;
  }
}

function compareCodeUnits(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function resolveCatalogDir(catalogDir, fsImpl) {
  if (typeof catalogDir !== 'string' || catalogDir.trim().length === 0 || catalogDir.includes('\0')) {
    throw new CatalogError('catalogDir must be a non-empty valid directory path', {
      code: 'KB_CATALOG_INVALID_DIR',
    });
  }
  const resolved = path.resolve(catalogDir);
  let stat;
  try {
    stat = fsImpl.lstatSync(resolved);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      fsImpl.mkdirSync(resolved, { recursive: true, mode: 0o755 });
      stat = fsImpl.lstatSync(resolved);
    } else {
      throw err;
    }
  }
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new CatalogError('Catalog directory must be a real directory, not a symlink', {
      code: 'KB_SYMLINK_REJECTED',
    });
  }
  return fsImpl.realpathSync(resolved);
}

function writeFileFsyncRename(destPath, content, fsImpl) {
  const dir = path.dirname(destPath);
  const data = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8');
  const tmpName = `.tmp-${path.basename(destPath)}-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  const tmpPath = path.join(dir, tmpName);
  const openFlags =
    (fsImpl.constants?.O_WRONLY ?? fs.constants.O_WRONLY) |
    (fsImpl.constants?.O_CREAT ?? fs.constants.O_CREAT) |
    (fsImpl.constants?.O_EXCL ?? fs.constants.O_EXCL);
  const dirFlags = fsImpl.constants?.O_RDONLY ?? fs.constants.O_RDONLY;

  let fd;
  let dirFd;
  try {
    fd = fsImpl.openSync(tmpPath, openFlags, 0o644);
    fsImpl.writeFileSync(fd, data);
    fsImpl.fsyncSync(fd);
    fsImpl.closeSync(fd);
    fd = undefined;

    dirFd = fsImpl.openSync(dir, dirFlags);
    try {
      fsImpl.fsyncSync(dirFd);
    } catch (err) {
      if (
        process.platform !== 'win32' ||
        !err ||
        !['EPERM', 'EINVAL', 'EBADF'].includes(err.code)
      ) {
        throw err;
      }
    }
    fsImpl.closeSync(dirFd);
    dirFd = undefined;

    fsImpl.renameSync(tmpPath, destPath);
  } finally {
    if (fd !== undefined) {
      try { fsImpl.closeSync(fd); } catch { /* ignore */ }
    }
    if (dirFd !== undefined) {
      try { fsImpl.closeSync(dirFd); } catch { /* ignore */ }
    }
  }
}

export function catalogLockPath(catalogDir, opts = {}) {
  const fsImpl = opts.fs ?? fs;
  const realDir = resolveCatalogDir(catalogDir, fsImpl);
  return path.join(realDir, CATALOG_LOCK_FILE);
}

export function readCatalog(catalogDir, opts = {}) {
  const fsImpl = opts.fs ?? fs;
  const realDir = resolveCatalogDir(catalogDir, fsImpl);
  const filePath = path.join(realDir, CATALOG_FILE);
  const stat = fsImpl.lstatSync(filePath);
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new CatalogError('catalog.json must be a regular non-symlink file', {
      code: 'KB_SYMLINK_REJECTED',
    });
  }
  try {
    return parseJsonObject(fsImpl.readFileSync(filePath), { schema: 'catalog' });
  } catch (err) {
    if (err?.code === 'KB_VALIDATION_ERROR') throw err;
    throw new CatalogError(`catalog.json must contain a valid JSON object: ${err.message}`, {
      code: 'KB_CATALOG_INVALID',
      cause: err,
    });
  }
}

export function writeCatalogAtomic(catalogDir, catalogObj, opts = {}) {
  const fsImpl = opts.fs ?? fs;
  const realDir = resolveCatalogDir(catalogDir, fsImpl);
  assertValidSchema('catalog', catalogObj);
  const filePath = path.join(realDir, CATALOG_FILE);
  try {
    const stat = fsImpl.lstatSync(filePath);
    if (stat.isSymbolicLink()) {
      throw new CatalogError('Refusing to overwrite symlinked catalog.json', {
        code: 'KB_SYMLINK_REJECTED',
      });
    }
  } catch (err) {
    if (err instanceof CatalogError) throw err;
    if (!err || err.code !== 'ENOENT') throw err;
  }
  const serialized = serializeJsonObject(catalogObj, { schema: 'catalog' });
  writeFileFsyncRename(filePath, serialized, fsImpl);
  return { path: filePath, catalog: catalogObj };
}

export async function initCatalog(catalogDir, opts = {}) {
  const fsImpl = opts.fs ?? fs;
  const realDir = resolveCatalogDir(catalogDir, fsImpl);
  const catalogId = opts.catalogId ?? path.basename(realDir).toLowerCase().replace(/[^a-z0-9._-]+/g, '-');
  const title = opts.title ?? catalogId;
  const trust = opts.trust !== undefined ? normalizeTrust(opts.trust) : 'local';
  const catalog = {
    schemaVersion: 1,
    catalogId,
    title,
    updatedAt: opts.updatedAt ?? new Date().toISOString(),
    trust,
    repos: [],
    sources: [],
  };
  assertValidSchema('catalog', catalog);
  const lockPath = path.join(realDir, CATALOG_LOCK_FILE);
  return withOuterLock(
    lockPath,
    async () => {
      const target = path.join(realDir, CATALOG_FILE);
      if (fsImpl.existsSync(target) && opts.force !== true) {
        const existing = readCatalog(realDir, { fs: fsImpl });
        return { created: false, path: target, catalog: existing };
      }
      writeCatalogAtomic(realDir, catalog, { fs: fsImpl });
      return { created: true, path: target, catalog };
    },
    { fs: fsImpl }
  );
}

export async function addCatalogEdge(catalogDir, edge, opts = {}) {
  const fsImpl = opts.fs ?? fs;
  assertValidSchema('repoEdge', edge);
  const canonicalUri = canonicalizeRepoUri(edge.uri);
  const lockPath = catalogLockPath(catalogDir, { fs: fsImpl });
  return withOuterLock(
    lockPath,
    async () => {
      const current = readCatalog(catalogDir, { fs: fsImpl });
      const repos = Array.isArray(current.repos) ? [...current.repos] : [];
      const idx = repos.findIndex((item) => {
        try {
          return canonicalizeRepoUri(item.uri) === canonicalUri;
        } catch {
          return item.uri === edge.uri;
        }
      });
      if (idx === -1) repos.push(edge);
      else repos[idx] = edge;
      repos.sort((a, b) => compareCodeUnits(a.uri, b.uri));
      const next = {
        ...current,
        updatedAt: opts.updatedAt ?? new Date().toISOString(),
        repos,
      };
      writeCatalogAtomic(catalogDir, next, { fs: fsImpl });
      return { ok: true, added: idx === -1, edge, catalog: next };
    },
    { fs: fsImpl }
  );
}

export async function removeCatalogEdge(catalogDir, uri, opts = {}) {
  const fsImpl = opts.fs ?? fs;
  let canonicalUri;
  try {
    canonicalUri = canonicalizeRepoUri(uri);
  } catch {
    canonicalUri = String(uri);
  }
  const lockPath = catalogLockPath(catalogDir, { fs: fsImpl });
  return withOuterLock(
    lockPath,
    async () => {
      const current = readCatalog(catalogDir, { fs: fsImpl });
      const repos = Array.isArray(current.repos) ? current.repos : [];
      const nextRepos = repos.filter((item) => {
        try {
          return canonicalizeRepoUri(item.uri) !== canonicalUri && item.uri !== uri;
        } catch {
          return item.uri !== uri;
        }
      });
      const removed = nextRepos.length !== repos.length;
      const next = {
        ...current,
        updatedAt: opts.updatedAt ?? new Date().toISOString(),
        repos: nextRepos,
      };
      if (removed) {
        writeCatalogAtomic(catalogDir, next, { fs: fsImpl });
      }
      return { ok: true, removed, uri, catalog: next };
    },
    { fs: fsImpl }
  );
}

export function detectCycles(edges) {
  const adj = new Map();
  const nodes = new Set();

  if (edges instanceof Map) {
    for (const [from, list] of edges.entries()) {
      nodes.add(from);
      const targets = Array.isArray(list) ? list : [];
      adj.set(from, [...targets]);
      for (const to of targets) nodes.add(to);
    }
  } else if (Array.isArray(edges)) {
    for (const edge of edges) {
      if (!edge || typeof edge !== 'object') continue;
      const from = String(edge.from ?? edge.source ?? edge.parent ?? '');
      const to = String(edge.to ?? edge.target ?? edge.uri ?? '');
      if (!from || !to) continue;
      nodes.add(from);
      nodes.add(to);
      if (!adj.has(from)) adj.set(from, []);
      adj.get(from).push(to);
    }
  }

  const WHITE = 0;
  const GRAY = 1;
  const BLACK = 2;
  const color = new Map();
  const stack = [];
  const cycles = [];

  function dfs(u) {
    color.set(u, GRAY);
    stack.push(u);
    const nexts = (adj.get(u) ?? []).slice().sort(compareCodeUnits);
    for (const v of nexts) {
      const state = color.get(v) ?? WHITE;
      if (state === GRAY) {
        const startIdx = stack.indexOf(v);
        cycles.push([...stack.slice(startIdx), v]);
      } else if (state === WHITE) {
        dfs(v);
      }
    }
    stack.pop();
    color.set(u, BLACK);
  }

  const sortedNodes = [...nodes].sort(compareCodeUnits);
  for (const node of sortedNodes) {
    if ((color.get(node) ?? WHITE) === WHITE) {
      dfs(node);
    }
  }

  return cycles;
}

export function validateCatalog(catalogOrDir, opts = {}) {
  const fsImpl = opts.fs ?? fs;
  const catalog =
    typeof catalogOrDir === 'string'
      ? readCatalog(catalogOrDir, { fs: fsImpl })
      : catalogOrDir;

  const findings = [];
  const parentTrust = normalizeTrust(catalog?.trust ?? 'local');
  const repos = Array.isArray(catalog?.repos) ? catalog.repos : [];
  const sources = Array.isArray(catalog?.sources) ? catalog.sources : [];

  const graphEdges = [];
  const rootId = catalog?.catalogId ?? 'catalog';
  for (const repo of repos) {
    let targetNode = repo.packId ?? repo.uri;
    try {
      targetNode = repo.packId ?? canonicalizeRepoUri(repo.uri);
    } catch {
      findings.push({
        code: 'broken_ref',
        target: repo.uri,
        message: `Invalid repository URI '${repo.uri}'`,
      });
    }
    graphEdges.push({ from: rootId, to: targetNode });
    if (repo.trust !== undefined) {
      const edgeTrust = normalizeTrust(repo.trust);
      if (trustRank(edgeTrust) > trustRank(parentTrust)) {
        findings.push({
          code: 'trust_escalation',
          target: repo.uri,
          parentTrust,
          childTrust: edgeTrust,
          message: `Edge '${repo.uri}' declares trust '${edgeTrust}' exceeding catalog trust '${parentTrust}'`,
        });
      }
    }
  }

  if (Array.isArray(opts.edges)) {
    for (const edge of opts.edges) {
      if (!edge || typeof edge !== 'object') continue;
      graphEdges.push({
        from: edge.from ?? edge.source ?? edge.parent ?? rootId,
        to: edge.to ?? edge.target ?? edge.uri,
      });
      if (edge.parentTrust !== undefined && edge.trust !== undefined) {
        const pt = normalizeTrust(edge.parentTrust);
        const ct = normalizeTrust(edge.trust);
        if (trustRank(ct) > trustRank(pt)) {
          findings.push({
            code: 'trust_escalation',
            target: edge.to ?? edge.uri ?? '',
            parentTrust: pt,
            childTrust: ct,
            message: `Edge '${edge.to ?? edge.uri}' trust '${ct}' exceeds parent trust '${pt}'`,
          });
        }
      }
    }
  }

  const cycles = detectCycles(graphEdges);
  for (const cycle of cycles) {
    findings.push({
      code: 'cycle',
      path: cycle,
      message: `Catalog edge cycle detected: ${cycle.join(' -> ')}`,
    });
  }

  const knownPacks = new Set(
    repos
      .map((r) => r.packId)
      .filter((id) => typeof id === 'string' && id.length > 0)
  );
  if (opts.knownSources) {
    for (const id of opts.knownSources) knownPacks.add(id);
  }
  const hasKnownSet = Boolean(opts.knownSources) || repos.length > 0;
  for (const src of sources) {
    if (typeof src === 'string') {
      if (hasKnownSet && !knownPacks.has(src)) {
        findings.push({
          code: 'broken_ref',
          target: src,
          message: `Catalog source reference '${src}' does not resolve to any known pack or repo`,
        });
      }
    } else if (isPlainObject(src) && typeof src.id === 'string') {
      if (opts.knownSources && !opts.knownSources.has(src.id)) {
        findings.push({
          code: 'broken_ref',
          target: src.id,
          message: `Catalog source '${src.id}' is not present in known sources`,
        });
      }
    }
  }

  const liveHeads = opts.heads ?? opts.liveHeads ?? null;
  if (liveHeads && typeof liveHeads === 'object') {
    for (const repo of repos) {
      const key = repo.packId ?? repo.uri;
      const head = liveHeads[key] ?? liveHeads[repo.uri];
      if (!head) continue;
      const liveSha = typeof head === 'string' ? head : head.activeSha;
      if (
        typeof repo.pinnedRef === 'string' &&
        SHA_RE.test(repo.pinnedRef) &&
        typeof liveSha === 'string' &&
        liveSha.toLowerCase() !== repo.pinnedRef.toLowerCase()
      ) {
        findings.push({
          code: 'stale_head',
          target: key,
          pinnedRef: repo.pinnedRef,
          liveActiveSha: liveSha,
          message: `Edge '${key}' pinnedRef '${repo.pinnedRef}' lags behind live activeSha '${liveSha}'`,
        });
      }
    }
  }

  if (
    typeof opts.expectedActiveSha === 'string' &&
    typeof opts.liveActiveSha === 'string' &&
    opts.expectedActiveSha.toLowerCase() !== opts.liveActiveSha.toLowerCase()
  ) {
    findings.push({
      code: 'stale_head',
      target: rootId,
      expectedActiveSha: opts.expectedActiveSha,
      liveActiveSha: opts.liveActiveSha,
      message: `Catalog activeSha '${opts.expectedActiveSha}' is stale (live '${opts.liveActiveSha}')`,
    });
  }

  return {
    ok: findings.length === 0,
    catalogId: rootId,
    findings,
    codes: [...new Set(findings.map((f) => f.code))],
  };
}

export function diffCatalog(catalogA, catalogB) {
  const keyOfRepo = (repo) => {
    try {
      return canonicalizeRepoUri(repo.uri);
    } catch {
      return repo.uri;
    }
  };
  const reposA = new Map((catalogA?.repos ?? []).map((r) => [keyOfRepo(r), r]));
  const reposB = new Map((catalogB?.repos ?? []).map((r) => [keyOfRepo(r), r]));

  const addedRepos = [];
  const removedRepos = [];
  const changedRepos = [];

  for (const [k, repo] of reposB.entries()) {
    if (!reposA.has(k)) {
      addedRepos.push(repo);
    } else if (JSON.stringify(reposA.get(k)) !== JSON.stringify(repo)) {
      changedRepos.push({ key: k, before: reposA.get(k), after: repo });
    }
  }
  for (const [k, repo] of reposA.entries()) {
    if (!reposB.has(k)) removedRepos.push(repo);
  }

  const keyOfSource = (s) => (typeof s === 'string' ? s : s?.id ?? JSON.stringify(s));
  const sourcesA = new Set((catalogA?.sources ?? []).map(keyOfSource));
  const sourcesB = new Set((catalogB?.sources ?? []).map(keyOfSource));

  const addedSources = [...sourcesB].filter((k) => !sourcesA.has(k)).sort(compareCodeUnits);
  const removedSources = [...sourcesA].filter((k) => !sourcesB.has(k)).sort(compareCodeUnits);

  return { addedRepos, removedRepos, changedRepos, addedSources, removedSources };
}

export function catalogStats(catalog) {
  const repos = Array.isArray(catalog?.repos) ? catalog.repos : [];
  const sources = Array.isArray(catalog?.sources) ? catalog.sources : [];
  const byTrust = {};
  let enabledRepos = 0;
  let disabledRepos = 0;
  for (const repo of repos) {
    const t = repo.trust ?? 'local';
    byTrust[t] = (byTrust[t] ?? 0) + 1;
    if (repo.enabled === false) disabledRepos += 1;
    else enabledRepos += 1;
  }
  return {
    catalogId: catalog?.catalogId ?? 'catalog',
    trust: catalog?.trust ?? 'local',
    repoCount: repos.length,
    sourceCount: sources.length,
    enabledRepos,
    disabledRepos,
    byTrust,
  };
}

export function catalogTree(catalog, opts = {}) {
  const rootId = catalog?.catalogId ?? 'catalog';
  const rootTrust = normalizeTrust(catalog?.trust ?? 'local');
  const repos = Array.isArray(catalog?.repos) ? catalog.repos : [];
  const lines = [`${rootId} (trust=${rootTrust})`];
  const nodes = [];
  const seen = new Set([rootId]);

  const sorted = [...repos].sort((a, b) => compareCodeUnits(a.uri, b.uri));
  for (const repo of sorted) {
    const nodeId = repo.packId ?? repo.uri;
    const eff = effectiveTrust(rootTrust, normalizeTrust(repo.trust ?? 'local'));
    const cycle = seen.has(nodeId);
    if (!cycle) seen.add(nodeId);
    nodes.push({
      id: nodeId,
      uri: repo.uri,
      declaredTrust: repo.trust ?? 'local',
      effectiveTrust: eff,
      enabled: repo.enabled !== false,
      ...(cycle ? { cycle: true } : {}),
    });
    lines.push(
      `  - ${nodeId}  trust=${eff} (declared=${repo.trust ?? 'local'})${cycle ? ' [cycle]' : ''}`
    );
  }
  return { root: rootId, rootTrust, nodes, lines };
}

function walkPackReadOnly(dir, relPrefix, fsImpl, realRoot, observedPaths) {
  const names = fsImpl.readdirSync(dir).sort(compareCodeUnits);
  for (const name of names) {
    if (name === '.git' || name === 'node_modules') continue;
    const abs = path.join(dir, name);
    const rel = relPrefix ? `${relPrefix}/${name}` : name;
    const stat = fsImpl.lstatSync(abs);
    if (stat.isSymbolicLink()) {
      throw new CatalogError(`Symbolic link '${rel}' rejected during read-only pack validation`, {
        code: 'KB_SYMLINK_REJECTED',
      });
    }
    const real = fsImpl.realpathSync(abs);
    const prefix = realRoot.endsWith(path.sep) ? realRoot : `${realRoot}${path.sep}`;
    if (real !== realRoot && !real.startsWith(prefix)) {
      throw new CatalogError(`Path '${rel}' escapes pack root containment`, {
        code: 'KB_SYMLINK_REJECTED',
      });
    }
    observedPaths.push(rel);
    if (stat.isDirectory()) {
      walkPackReadOnly(abs, rel, fsImpl, realRoot, observedPaths);
    }
  }
}

export function validatePackReadOnly(packDir, opts = {}) {
  const fsImpl = opts.fs ?? fs;
  if (typeof packDir !== 'string' || packDir.trim().length === 0 || packDir.includes('\0')) {
    throw new CatalogError('packDir must be a non-empty valid path', {
      code: 'KB_CATALOG_INVALID_PACK',
    });
  }
  const resolved = path.resolve(packDir);
  const rootStat = fsImpl.lstatSync(resolved);
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new CatalogError(`Pack root '${packDir}' must be a real directory, not a symlink`, {
      code: 'KB_SYMLINK_REJECTED',
    });
  }
  const realRoot = fsImpl.realpathSync(resolved);

  const observedPaths = [];
  walkPackReadOnly(realRoot, '', fsImpl, realRoot, observedPaths);

  const collisions = detectCaseCollisions(observedPaths);
  if (collisions.length > 0) {
    throw new CatalogError(
      `Case collision detected: ${collisions.map((c) => c.paths.join(' <-> ')).join('; ')}`,
      { code: 'KB_CASE_COLLISION' }
    );
  }

  const manifestPath = path.join(realRoot, 'pack.json');
  const mStat = fsImpl.lstatSync(manifestPath);
  if (mStat.isSymbolicLink() || !mStat.isFile()) {
    throw new CatalogError('pack.json must be a regular non-symlink file', {
      code: 'KB_SYMLINK_REJECTED',
    });
  }
  let manifest;
  try {
    manifest = parseJsonObject(fsImpl.readFileSync(manifestPath), { schema: 'pack' });
  } catch (err) {
    if (err?.code === 'KB_VALIDATION_ERROR') throw err;
    throw new CatalogError(`pack.json must contain a valid JSON object: ${err.message}`, {
      code: 'KB_PACK_MANIFEST_INVALID',
      cause: err,
    });
  }
  const trustCheck = validateSchema('pack', manifest);
  if (!trustCheck.ok) {
    throw new CatalogError('pack.json failed schema validation', {
      code: 'KB_VALIDATION_ERROR',
    });
  }
  normalizeTrust(manifest.trust);

  if (opts.expectedParentTrust !== undefined) {
    if (trustRank(manifest.trust) > trustRank(normalizeTrust(opts.expectedParentTrust))) {
      throw new CatalogError(
        `Pack '${manifest.packId}' trust '${manifest.trust}' exceeds allowed '${opts.expectedParentTrust}'`,
        { code: 'KB_TRUST_ESCALATION' }
      );
    }
  }

  const built = buildPackIndexes(realRoot, { write: false, fs: fsImpl });
  const digestHash = crypto.createHash('sha256');
  digestHash.update(JSON.stringify(manifest), 'utf8');
  for (const entry of built.entries) {
    digestHash.update(entry.id, 'utf8');
    digestHash.update(entry.sha256, 'utf8');
  }
  const computedSha = digestHash.digest('hex');

  return {
    ok: true,
    packDir: realRoot,
    packId: manifest.packId,
    trust: manifest.trust,
    entryCount: built.entries.length,
    manifest,
    entries: built.entries,
    activeSha: computedSha,
  };
}

export async function addCatalogPackSafely(catalogDir, packDir, opts = {}) {
  const fsImpl = opts.fs ?? fs;
  const validated = validatePackReadOnly(packDir, {
    fs: fsImpl,
    expectedParentTrust: opts.expectedParentTrust,
  });
  const edge = {
    uri: opts.uri ?? `file://${validated.packDir}`,
    trust: validated.trust,
    packId: validated.packId,
    ...(opts.label ? { label: opts.label } : {}),
    ...(opts.transport ? { transport: opts.transport } : {}),
    enabled: opts.enabled !== false,
  };
  const added = await addCatalogEdge(catalogDir, edge, { fs: fsImpl, updatedAt: opts.updatedAt });
  return {
    ok: true,
    validated,
    edge,
    catalog: added.catalog,
  };
}

export async function removeCatalogPackSafely(catalogDir, target, opts = {}) {
  const fsImpl = opts.fs ?? fs;
  const uri = typeof target === 'string' ? target : target?.uri;
  const mirrorPath = typeof target === 'object' && target !== null ? target.mirrorPath : opts.mirrorPath;
  if (typeof uri !== 'string' || uri.length === 0) {
    throw new CatalogError('removeCatalogPackSafely requires a target uri', {
      code: 'KB_CATALOG_INVALID',
    });
  }

  const detached = await removeCatalogEdge(catalogDir, uri, { fs: fsImpl, updatedAt: opts.updatedAt });
  let mirrorRemoved = false;
  let mirrorId = null;
  let mirrorError = null;
  if (typeof mirrorPath === 'string' && mirrorPath.length > 0) {
    try {
      const result = removeMirrorSafely(mirrorPath, opts);
      mirrorRemoved = result.removed === true;
      mirrorId = result.mirrorId;
    } catch (err) {
      mirrorError = typeof err?.code === 'string' ? err.code : 'KB_MIRROR_GUARD_ERROR';
    }
  }
  return {
    ok: mirrorError === null,
    removed: detached.removed,
    mirrorRemoved,
    mirrorId,
    mirrorError,
    catalog: detached.catalog,
  };
}

export function readActiveHead(catalogDir, opts = {}) {
  const fsImpl = opts.fs ?? fs;
  const realDir = resolveCatalogDir(catalogDir, fsImpl);
  const statePath = opts.stateFile ? path.resolve(opts.stateFile) : path.join(realDir, ACTIVE_HEAD_FILE);
  if (!fsImpl.existsSync(statePath)) return null;
  const stat = fsImpl.lstatSync(statePath);
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new CatalogError('active head state file must be a regular non-symlink file', {
      code: 'KB_SYMLINK_REJECTED',
    });
  }
  return JSON.parse(fsImpl.readFileSync(statePath, 'utf8'));
}

export async function updateCatalogSourceSafely(catalogDir, updateSpec, opts = {}) {
  const fsImpl = opts.fs ?? fs;
  const realDir = resolveCatalogDir(catalogDir, fsImpl);
  if (!isPlainObject(updateSpec) || typeof updateSpec.stagedDir !== 'string') {
    throw new CatalogError('updateCatalogSourceSafely requires { stagedDir }', {
      code: 'KB_CATALOG_INVALID',
    });
  }

  const lockPath = opts.lockPath ? path.resolve(opts.lockPath) : path.join(realDir, CATALOG_LOCK_FILE);
  const statePath = opts.stateFile ? path.resolve(opts.stateFile) : path.join(realDir, ACTIVE_HEAD_FILE);

  return withOuterLock(
    lockPath,
    async () => {
      const validated = validatePackReadOnly(updateSpec.stagedDir, {
        fs: fsImpl,
        expectedParentTrust: updateSpec.expectedParentTrust,
      });

      if (
        typeof updateSpec.expectedActiveSha === 'string' &&
        validated.activeSha.toLowerCase() !== updateSpec.expectedActiveSha.toLowerCase()
      ) {
        throw new CatalogError(
          `Staged activeSha '${validated.activeSha}' does not match expected '${updateSpec.expectedActiveSha}'`,
          { code: 'KB_CATALOG_HASH_MISMATCH' }
        );
      }

      if (isPlainObject(updateSpec.expectedHashes)) {
        const realPackDir = fsImpl.realpathSync(validated.packDir);
        const packPrefix = realPackDir.endsWith(path.sep) ? realPackDir : `${realPackDir}${path.sep}`;
        for (const [relPath, expectedHex] of Object.entries(updateSpec.expectedHashes)) {
          assertSafeRelativePosixPath(relPath, 'expectedHashes path');
          const segments = relPath.split('/');
          let cursor = realPackDir;
          for (const seg of segments) {
            cursor = path.join(cursor, seg);
            const segStat = fsImpl.lstatSync(cursor);
            if (segStat.isSymbolicLink()) {
              throw new CatalogError(`Staged file '${relPath}' must not traverse a symbolic link`, {
                code: 'KB_SYMLINK_REJECTED',
              });
            }
          }
          const target = path.join(realPackDir, ...segments);
          const stat = fsImpl.lstatSync(target);
          if (stat.isSymbolicLink() || !stat.isFile()) {
            throw new CatalogError(`Staged file '${relPath}' must be a regular non-symlink file`, {
              code: 'KB_SYMLINK_REJECTED',
            });
          }
          const realTarget = fsImpl.realpathSync(target);
          if (!realTarget.startsWith(packPrefix)) {
            throw new CatalogError(`Staged file '${relPath}' escapes staged pack directory`, {
              code: 'KB_PATH_CONTAINMENT_VIOLATION',
            });
          }
          const actual = computeEntrySha256(fsImpl.readFileSync(realTarget));
          if (actual !== String(expectedHex).toLowerCase()) {
            throw new CatalogError(`Staged file '${relPath}' sha256 mismatch`, {
              code: 'KB_CATALOG_HASH_MISMATCH',
            });
          }
        }
      }

      const previous = readActiveHead(realDir, { fs: fsImpl, stateFile: statePath });
      const nextActiveSha = updateSpec.nextActiveSha ?? validated.activeSha;
      const nextState = {
        schemaVersion: 1,
        packId: validated.packId,
        activeSha: nextActiveSha,
        previousActiveSha: previous?.activeSha ?? null,
        trust: validated.trust,
        entryCount: validated.entryCount,
        updatedAt: opts.updatedAt ?? new Date().toISOString(),
      };
      writeFileFsyncRename(statePath, `${JSON.stringify(nextState)}\n`, fsImpl);

      return {
        ok: true,
        swapped: true,
        packId: validated.packId,
        previousActiveSha: previous?.activeSha ?? null,
        activeSha: nextActiveSha,
        statePath,
      };
    },
    { fs: fsImpl }
  );
}
