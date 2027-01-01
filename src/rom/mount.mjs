import fs from 'node:fs';
import path from 'node:path';
import { parseLine1Header } from '../core/header.mjs';
import { parseJsonl } from '../core/jsonl.mjs';
import { TRUST_TIERS } from '../core/schemas.mjs';
import { effectiveTrust } from '../pack/trust.mjs';
import { assertNoRomProseKeys, loadRomManifest } from './manifest.mjs';

export const ROM_DATA_DIR_NAME = 'rom-data';
export const ROM_DATA_PREFIX = 'rom-data/';

export class RomMountError extends Error {
  constructor(message, { code = 'KB_ROM_MOUNT_ERROR', cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'RomMountError';
    this.code = code;
  }
}

function isContainedIn(rootReal, candidateReal) {
  if (candidateReal === rootReal) return true;
  const prefix = rootReal.endsWith(path.sep) ? rootReal : `${rootReal}${path.sep}`;
  return candidateReal.startsWith(prefix);
}

function assertNoSymlinkSegments(rootReal, relSegments) {
  let cursor = rootReal;
  for (const segment of relSegments) {
    cursor = path.join(cursor, segment);
    let stat;
    try {
      stat = fs.lstatSync(cursor);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        return { exists: false, cursor, stat: null };
      }
      throw new RomMountError(`Unable to inspect path '${segment}': ${err.message}`, {
        code: 'KB_PATH_CONTAINMENT_VIOLATION',
        cause: err,
      });
    }
    if (stat.isSymbolicLink()) {
      throw new RomMountError(`Symbolic link rejected at '${cursor}'`, {
        code: 'KB_SYMLINK_REJECTED',
      });
    }
  }
  const real = fs.realpathSync(cursor);
  if (!isContainedIn(rootReal, real)) {
    throw new RomMountError(`Path escapes pack root '${rootReal}'`, {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
    });
  }
  return { exists: true, cursor, real, stat: fs.lstatSync(cursor) };
}

export function resolveRomDataPath(packDir, relPath) {
  if (typeof packDir !== 'string' || packDir.trim().length === 0 || packDir.includes('\0')) {
    throw new RomMountError('packDir must be a non-empty path', {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
    });
  }
  if (typeof relPath !== 'string' || relPath.length === 0 || relPath.includes('\0')) {
    throw new RomMountError('rom-data relative path must be a non-empty string', {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
    });
  }
  if (
    relPath.startsWith('/') ||
    relPath.includes('\\') ||
    /^[A-Za-z]:/.test(relPath) ||
    relPath.includes('//')
  ) {
    throw new RomMountError(`Unsafe rom-data path '${relPath}'`, {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
    });
  }
  const segments = relPath.split('/');
  for (const seg of segments) {
    if (seg.length === 0 || seg === '.' || seg === '..') {
      throw new RomMountError(`Path traversal segment in '${relPath}' is prohibited`, {
        code: 'KB_PATH_CONTAINMENT_VIOLATION',
      });
    }
  }
  if (!relPath.startsWith(ROM_DATA_PREFIX)) {
    throw new RomMountError(`ROM private data must stay under '${ROM_DATA_PREFIX}'`, {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
    });
  }

  const resolvedPack = path.resolve(packDir);
  let packStat;
  try {
    packStat = fs.lstatSync(resolvedPack);
  } catch (err) {
    throw new RomMountError(`Unable to inspect pack directory: ${err.message}`, {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
      cause: err,
    });
  }
  if (packStat.isSymbolicLink()) {
    throw new RomMountError('Pack directory must not be a symbolic link', {
      code: 'KB_SYMLINK_REJECTED',
    });
  }
  if (!packStat.isDirectory()) {
    throw new RomMountError('Pack path must be a directory', {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
    });
  }
  const packReal = fs.realpathSync(resolvedPack);
  const romDataRoot = path.join(packReal, ROM_DATA_DIR_NAME);

  // Check every existing segment along the path for symlinks and containment.
  let cursor = packReal;
  for (const segment of segments) {
    cursor = path.join(cursor, segment);
    try {
      const st = fs.lstatSync(cursor);
      if (st.isSymbolicLink()) {
        throw new RomMountError(`Symbolic link rejected under ${ROM_DATA_PREFIX}`, {
          code: 'KB_SYMLINK_REJECTED',
        });
      }
    } catch (err) {
      if (err instanceof RomMountError) throw err;
      if (!err || err.code !== 'ENOENT') {
        throw new RomMountError(`Unable to inspect rom-data path: ${err.message}`, {
          code: 'KB_PATH_CONTAINMENT_VIOLATION',
          cause: err,
        });
      }
      break;
    }
  }

  const candidate = path.resolve(packReal, ...segments);
  if (!isContainedIn(romDataRoot, candidate)) {
    throw new RomMountError(`Path '${relPath}' escapes ${ROM_DATA_PREFIX}`, {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
    });
  }
  return candidate;
}

function walkContainedDirectory(rootReal, currentDir, visitor, { skipDirs = new Set() } = {}) {
  const entries = fs.readdirSync(currentDir).sort();
  for (const name of entries) {
    if (skipDirs.has(name)) continue;
    const abs = path.join(currentDir, name);
    const stat = fs.lstatSync(abs);
    if (stat.isSymbolicLink()) {
      throw new RomMountError(`Symbolic link rejected at '${abs}'`, {
        code: 'KB_SYMLINK_REJECTED',
      });
    }
    const real = fs.realpathSync(abs);
    if (!isContainedIn(rootReal, real)) {
      throw new RomMountError(`Path '${abs}' escapes pack root`, {
        code: 'KB_PATH_CONTAINMENT_VIOLATION',
      });
    }
    if (stat.isDirectory()) {
      walkContainedDirectory(rootReal, real, visitor, { skipDirs });
    } else if (stat.isFile()) {
      visitor(real, path.relative(rootReal, real).split(path.sep).join('/'));
    }
  }
}

function validateRomDataIsolation(packReal) {
  const romDataPath = path.join(packReal, ROM_DATA_DIR_NAME);
  let stat;
  try {
    stat = fs.lstatSync(romDataPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return { exists: false, files: [] };
    throw new RomMountError(`Unable to inspect ${ROM_DATA_PREFIX}: ${err.message}`, {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
      cause: err,
    });
  }
  if (stat.isSymbolicLink()) {
    throw new RomMountError(`${ROM_DATA_PREFIX} must not be a symbolic link`, {
      code: 'KB_SYMLINK_REJECTED',
    });
  }
  if (!stat.isDirectory()) {
    throw new RomMountError(`${ROM_DATA_PREFIX} must be a directory`, {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
    });
  }
  const romDataReal = fs.realpathSync(romDataPath);
  if (!isContainedIn(packReal, romDataReal)) {
    throw new RomMountError(`${ROM_DATA_PREFIX} escapes pack root`, {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
    });
  }

  const files = [];
  walkContainedDirectory(romDataReal, romDataReal, (absFile, relToData) => {
    const relFromPack = `${ROM_DATA_PREFIX}${relToData}`;
    if (relToData.endsWith('.jsonl')) {
      const raw = fs.readFileSync(absFile);
      if (raw.length > 0) {
        const rows = parseJsonl(raw);
        for (const row of rows) {
          assertNoRomProseKeys(row);
        }
      }
    }
    files.push(relFromPack);
  });

  return { exists: true, files };
}

function validatePackEntryHeaders(packReal, packId) {
  let checkedEntries = 0;
  walkContainedDirectory(
    packReal,
    packReal,
    (absFile, relPosix) => {
      if (!relPosix.endsWith('.md')) return;
      const raw = fs.readFileSync(absFile);
      try {
        parseLine1Header(raw, { packId });
      } catch (err) {
        if (err && err.code === 'KB_HEADER_PACK_MISMATCH') {
          throw new RomMountError(err.message, {
            code: 'KB_HEADER_PACK_MISMATCH',
            cause: err,
          });
        }
        throw new RomMountError(`Invalid entry header in '${relPosix}': ${err.message}`, {
          code: err?.code ?? 'KB_HEADER_INVALID',
          cause: err,
        });
      }
      checkedEntries += 1;
    },
    { skipDirs: new Set(['.git', 'node_modules', 'index', ROM_DATA_DIR_NAME]) }
  );
  return checkedEntries;
}

export function mountRom(packDir, opts = {}) {
  if (typeof packDir !== 'string' || packDir.trim().length === 0 || packDir.includes('\0')) {
    throw new RomMountError('packDir must be a non-empty path without null bytes', {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
    });
  }

  const resolvedPack = path.resolve(packDir);
  let packStat;
  try {
    packStat = fs.lstatSync(resolvedPack);
  } catch (err) {
    throw new RomMountError(`Unable to inspect pack directory: ${err.message}`, {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
      cause: err,
    });
  }
  if (packStat.isSymbolicLink()) {
    throw new RomMountError('ROM pack directory must not be a symbolic link', {
      code: 'KB_SYMLINK_REJECTED',
    });
  }
  if (!packStat.isDirectory()) {
    throw new RomMountError('ROM pack path must be a directory', {
      code: 'KB_PATH_CONTAINMENT_VIOLATION',
    });
  }
  const packReal = fs.realpathSync(resolvedPack);

  if (typeof opts.allowedRoot === 'string' && opts.allowedRoot.length > 0) {
    const allowedReal = fs.realpathSync(path.resolve(opts.allowedRoot));
    if (!isContainedIn(allowedReal, packReal)) {
      throw new RomMountError(`ROM pack directory escapes allowed root '${allowedReal}'`, {
        code: 'KB_PATH_CONTAINMENT_VIOLATION',
      });
    }
  }

  const packFileCheck = assertNoSymlinkSegments(packReal, ['pack.jsonl']);
  if (!packFileCheck.exists || !packFileCheck.stat.isFile()) {
    throw new RomMountError('ROM pack requires a sibling pack.jsonl regular file', {
      code: 'KB_ROM_MOUNT_ERROR',
    });
  }
  const packRows = parseJsonl(fs.readFileSync(packFileCheck.real), { schema: 'pack' });
  if (packRows.length !== 1) {
    throw new RomMountError('pack.jsonl must contain exactly 1 manifest row', {
      code: 'KB_ROM_MOUNT_ERROR',
    });
  }
  const pack = packRows[0];

  const { manifest, byteLength } = loadRomManifest(packReal);

  if (manifest.packId !== pack.packId) {
    throw new RomMountError(
      `rom.jsonl packId '${manifest.packId}' does not match pack.jsonl packId '${pack.packId}'`,
      { code: 'KB_HEADER_PACK_MISMATCH' }
    );
  }

  const requestedTrust = opts.trust ?? pack.trust;
  if (!Object.prototype.hasOwnProperty.call(TRUST_TIERS, requestedTrust)) {
    throw new RomMountError(`Invalid requested trust tier '${String(requestedTrust)}'`, {
      code: 'KB_INVALID_TRUST',
    });
  }
  if (opts.strictTrust === true && TRUST_TIERS[requestedTrust] > TRUST_TIERS[manifest.maxTrust]) {
    throw new RomMountError(
      `Requested trust '${requestedTrust}' exceeds ROM maxTrust ceiling '${manifest.maxTrust}'`,
      { code: 'KB_ROM_TRUST_EXCEEDED' }
    );
  }
  const cappedTrust = effectiveTrust(manifest.maxTrust, requestedTrust);

  const secretPlane = manifest.secretPlane === true;
  const publicExportPolicy = manifest.publicExportPolicy ?? 'allow';
  if (secretPlane && publicExportPolicy !== 'exclude') {
    throw new RomMountError(
      'ROM with secretPlane=true must set publicExportPolicy to "exclude"',
      { code: 'KB_ROM_SECRET_PLANE_POLICY' }
    );
  }
  if (opts.publicOnly === true && (secretPlane || publicExportPolicy === 'exclude')) {
    throw new RomMountError(
      `ROM '${manifest.romId}' is excluded under public-only mode`,
      { code: 'KB_ROM_EXCLUDED_PUBLIC_ONLY' }
    );
  }

  const romData = validateRomDataIsolation(packReal);
  const checkedEntries = validatePackEntryHeaders(packReal, pack.packId);

  const descriptor = Object.freeze({
    romId: manifest.romId,
    packId: pack.packId,
    packDir: packReal,
    manifest,
    manifestBytes: byteLength,
    pack: Object.freeze({ ...pack }),
    requestedTrust,
    maxTrust: manifest.maxTrust,
    effectiveTrust: cappedTrust,
    secretPlane,
    publicExportPolicy,
    romDataDir: path.join(packReal, ROM_DATA_DIR_NAME),
    romDataFiles: Object.freeze(romData.files),
    checkedEntries,
    mounted: true,
    mountedAt: new Date().toISOString(),
  });

  if (opts.registry instanceof Map) {
    if (opts.registry.has(manifest.romId) && opts.replace !== true) {
      throw new RomMountError(`ROM '${manifest.romId}' is already mounted`, {
        code: 'KB_DUPLICATE_ID',
      });
    }
    opts.registry.set(manifest.romId, descriptor);
  }

  return descriptor;
}

export function unmountRom(romIdOrMount, opts = {}) {
  const romId =
    typeof romIdOrMount === 'string'
      ? romIdOrMount
      : romIdOrMount && typeof romIdOrMount.romId === 'string'
        ? romIdOrMount.romId
        : null;
  if (!romId) {
    throw new RomMountError('unmountRom requires a romId string or mount descriptor', {
      code: 'KB_ROM_MOUNT_ERROR',
    });
  }
  if (opts.registry instanceof Map) {
    const previous = opts.registry.get(romId) ?? null;
    const existed = opts.registry.delete(romId);
    return Object.freeze({
      unmounted: existed,
      romId,
      mounted: false,
      previous,
    });
  }
  return Object.freeze({
    unmounted: true,
    romId,
    mounted: false,
    previous: typeof romIdOrMount === 'object' ? romIdOrMount : null,
  });
}

export function projectRomPublicExport(record, { publicOnly = false } = {}) {
  if (!record || typeof record !== 'object') return null;
  const secretPlane = record.secretPlane === true || record.manifest?.secretPlane === true;
  const policy = record.publicExportPolicy ?? record.manifest?.publicExportPolicy ?? 'allow';
  if (publicOnly && (secretPlane || policy === 'exclude')) {
    return null;
  }
  const copy = { ...record };
  if (publicOnly) {
    delete copy.allowedHosts;
    delete copy.hostSync;
    delete copy.packDir;
    delete copy.romDataDir;
  }
  return copy;
}
