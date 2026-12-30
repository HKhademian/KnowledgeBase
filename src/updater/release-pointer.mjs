import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  RELEASE_POINTER_FILE,
  RELEASE_POINTER_SCHEMA,
  resolveKbHome,
} from '../core/constants.mjs';
import { assertValidSchema } from '../core/schemas.mjs';

const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });
const SAFE_VERSION_SEGMENT_RE =
  /^(?:v)?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;

export class ReleasePointerError extends Error {
  constructor(message, { code = 'KB_RELEASE_POINTER_ERROR', cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'ReleasePointerError';
    this.code = code;
  }
}

function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function assertNoPrototypeKeys(value, pointer = '$') {
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertNoPrototypeKeys(value[i], `${pointer}[${i}]`);
    }
    return;
  }
  if (typeof value === 'object' && value !== null) {
    if (Object.prototype.hasOwnProperty.call(value, '__proto__')) {
      throw new ReleasePointerError(`Prohibited '__proto__' key at ${pointer}`, {
        code: 'KB_POINTER_PROTOTYPE_KEY',
      });
    }
    for (const key of Object.keys(value)) {
      assertNoPrototypeKeys(value[key], `${pointer}.${key}`);
    }
  }
}

function parseStrictJsonObject(buf, label) {
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
    throw new ReleasePointerError(`${label} must not start with a UTF-8 BOM`, {
      code: 'KB_POINTER_BOM_REJECTED',
    });
  }

  let text;
  try {
    text = UTF8_DECODER.decode(buf);
  } catch (err) {
    throw new ReleasePointerError(`${label} contains invalid UTF-8 bytes`, {
      code: 'KB_POINTER_INVALID_UTF8',
      cause: err,
    });
  }

  if (text.startsWith('\uFEFF')) {
    throw new ReleasePointerError(`${label} must not start with a UTF-8 BOM`, {
      code: 'KB_POINTER_BOM_REJECTED',
    });
  }
  if (text.includes('\0')) {
    throw new ReleasePointerError(`${label} must not contain null bytes`, {
      code: 'KB_POINTER_INVALID_JSON',
    });
  }

  let parsed;
  try {
    parsed = JSON.parse(text, (key, val) => {
      if (key === '__proto__') {
        throw new ReleasePointerError(`Prohibited '__proto__' key in ${label}`, {
          code: 'KB_POINTER_PROTOTYPE_KEY',
        });
      }
      return val;
    });
  } catch (err) {
    if (err instanceof ReleasePointerError) {
      throw err;
    }
    throw new ReleasePointerError(`Invalid JSON in ${label}: ${err.message}`, {
      code: 'KB_POINTER_INVALID_JSON',
      cause: err,
    });
  }

  if (!isPlainObject(parsed)) {
    throw new ReleasePointerError(`${label} must encode a plain JSON object`, {
      code: 'KB_POINTER_INVALID_JSON',
    });
  }

  assertNoPrototypeKeys(parsed);
  return parsed;
}

export function assertSafeVersionSegment(version) {
  if (typeof version !== 'string' || version.length === 0 || version.length > 64) {
    throw new ReleasePointerError('Release version must be a non-empty string (<= 64 chars)', {
      code: 'KB_POINTER_VERSION_INVALID',
    });
  }
  if (
    version.includes('\0') ||
    version.includes('/') ||
    version.includes('\\') ||
    version === '.' ||
    version === '..' ||
    version.includes('..') ||
    !SAFE_VERSION_SEGMENT_RE.test(version)
  ) {
    throw new ReleasePointerError(`Invalid or unsafe release version segment '${version}'`, {
      code: 'KB_POINTER_VERSION_INVALID',
    });
  }
  return version;
}

export function releasesRootPath(opts = {}) {
  const kbHome = path.resolve(resolveKbHome(opts));
  return path.resolve(kbHome, 'releases');
}

export function releasePointerPath(opts = {}) {
  if (opts.pointerPath !== undefined && opts.pointerPath !== null) {
    if (typeof opts.pointerPath !== 'string' || opts.pointerPath.trim().length === 0) {
      throw new ReleasePointerError('pointerPath must be a non-empty string', {
        code: 'KB_POINTER_INVALID_PATH',
      });
    }
    if (opts.pointerPath.includes('\0')) {
      throw new ReleasePointerError('pointerPath must not contain null bytes', {
        code: 'KB_POINTER_INVALID_PATH',
      });
    }
    return path.resolve(opts.pointerPath);
  }
  const kbHome = path.resolve(resolveKbHome(opts));
  return path.resolve(kbHome, RELEASE_POINTER_FILE);
}

function isInsideOrEqual(baseDir, candidateDir) {
  if (candidateDir === baseDir) {
    return true;
  }
  const rel = path.relative(baseDir, candidateDir);
  return (
    rel.length > 0 &&
    rel !== '.' &&
    rel !== '..' &&
    !rel.startsWith(`..${path.sep}`) &&
    !rel.startsWith('../') &&
    !path.isAbsolute(rel)
  );
}

function assertRealDirectory(dirPath, label) {
  const normalized = path.resolve(dirPath);
  let stat;
  try {
    stat = fs.lstatSync(normalized);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      throw new ReleasePointerError(`${label} does not exist: ${normalized}`, {
        code: 'KB_POINTER_DIR_MISSING',
        cause: err,
      });
    }
    throw new ReleasePointerError(`Unable to stat ${label}: ${err.message}`, {
      code: 'KB_POINTER_INVALID_PATH',
      cause: err,
    });
  }

  if (stat.isSymbolicLink()) {
    throw new ReleasePointerError(`${label} must not be a symbolic link`, {
      code: 'KB_POINTER_SYMLINK',
    });
  }
  if (!stat.isDirectory()) {
    throw new ReleasePointerError(`${label} must be a real directory`, {
      code: 'KB_POINTER_NOT_DIRECTORY',
    });
  }
  return normalized;
}

function assertTreeContainsNoSymlinks(rootDir) {
  const normalizedRoot = assertRealDirectory(rootDir, 'release directory');
  const entries = fs.readdirSync(normalizedRoot, { withFileTypes: true });
  for (const entry of entries) {
    const childPath = path.resolve(normalizedRoot, entry.name);
    const childStat = fs.lstatSync(childPath);
    if (childStat.isSymbolicLink()) {
      throw new ReleasePointerError('Symbolic links are prohibited inside release directories', {
        code: 'KB_POINTER_SYMLINK',
      });
    }
    if (childStat.isDirectory()) {
      assertTreeContainsNoSymlinks(childPath);
    } else if (!childStat.isFile()) {
      throw new ReleasePointerError('Only regular files and directories are allowed in releases', {
        code: 'KB_POINTER_SPECIAL_FILE',
      });
    }
  }
}

export function verifyReleaseDirContainment(releaseDir, version, opts = {}) {
  if (typeof releaseDir !== 'string' || releaseDir.trim().length === 0 || releaseDir.includes('\0')) {
    throw new ReleasePointerError('releaseDir must be a non-empty string without null bytes', {
      code: 'KB_POINTER_INVALID_PATH',
    });
  }

  const safeVer = assertSafeVersionSegment(version);
  const kbHome = assertRealDirectory(resolveKbHome(opts), 'KB home directory');
  const realKbHome = fs.realpathSync(kbHome);

  const releasesRoot = assertRealDirectory(path.resolve(kbHome, 'releases'), 'releases root');
  const realReleasesRoot = fs.realpathSync(releasesRoot);
  if (realReleasesRoot !== path.join(realKbHome, 'releases')) {
    throw new ReleasePointerError('Releases root escapes canonical KB home directory', {
      code: 'KB_POINTER_OUTSIDE_RELEASES',
    });
  }

  const candidateReleaseDir = path.resolve(releaseDir);
  const expectedVerDir = path.resolve(releasesRoot, safeVer);
  const realExpectedVerDirCandidate = path.join(realReleasesRoot, safeVer);

  if (
    !isInsideOrEqual(expectedVerDir, candidateReleaseDir) &&
    !isInsideOrEqual(realExpectedVerDirCandidate, candidateReleaseDir)
  ) {
    throw new ReleasePointerError(
      `releaseDir must reside strictly inside <kbHome>/releases/${safeVer}/`,
      { code: 'KB_POINTER_OUTSIDE_RELEASES' }
    );
  }

  assertRealDirectory(expectedVerDir, 'versioned release directory');
  const realExpectedVerDir = fs.realpathSync(expectedVerDir);
  if (realExpectedVerDir !== realExpectedVerDirCandidate) {
    throw new ReleasePointerError('Versioned release directory failed canonical containment check', {
      code: 'KB_POINTER_OUTSIDE_RELEASES',
    });
  }

  // Walk every intermediate segment from expectedVerDir down to candidateReleaseDir
  const baseForWalk = isInsideOrEqual(expectedVerDir, candidateReleaseDir)
    ? expectedVerDir
    : realExpectedVerDir;
  const relSubpath = path.relative(baseForWalk, candidateReleaseDir);
  if (relSubpath.length > 0 && relSubpath !== '.') {
    let cursor = baseForWalk;
    for (const part of relSubpath.split(path.sep)) {
      if (!part || part === '.') continue;
      if (part === '..') {
        throw new ReleasePointerError('releaseDir contains parent traversal segment', {
          code: 'KB_POINTER_OUTSIDE_RELEASES',
        });
      }
      cursor = path.resolve(cursor, part);
      assertRealDirectory(cursor, 'release subdirectory');
    }
  }

  assertRealDirectory(candidateReleaseDir, 'releaseDir');
  const realReleaseDir = fs.realpathSync(candidateReleaseDir);
  if (!isInsideOrEqual(realExpectedVerDir, realReleaseDir)) {
    throw new ReleasePointerError(
      `Canonical releaseDir escapes <kbHome>/releases/${safeVer}/`,
      { code: 'KB_POINTER_OUTSIDE_RELEASES' }
    );
  }

  assertTreeContainsNoSymlinks(realExpectedVerDir);

  return {
    kbHome,
    releasesRoot,
    expectedVerDir,
    resolvedReleaseDir: candidateReleaseDir,
    realReleaseDir,
  };
}

export function readReleasePointer(opts = {}) {
  const kbHome = path.resolve(resolveKbHome(opts));
  if (fs.existsSync(kbHome)) {
    const homeStat = fs.lstatSync(kbHome);
    if (homeStat.isSymbolicLink()) {
      throw new ReleasePointerError('KB home directory must not be a symbolic link', {
        code: 'KB_POINTER_SYMLINK',
      });
    }
  }

  const resolvedPointerPath = path.resolve(releasePointerPath(opts));
  let stat;
  try {
    stat = fs.lstatSync(resolvedPointerPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      if (opts.allowMissing === true) {
        return null;
      }
      throw new ReleasePointerError(`Release pointer not found: ${resolvedPointerPath}`, {
        code: 'KB_POINTER_NOT_FOUND',
        cause: err,
      });
    }
    throw new ReleasePointerError(`Unable to stat release pointer: ${err.message}`, {
      code: 'KB_POINTER_IO_ERROR',
      cause: err,
    });
  }

  if (stat.isSymbolicLink()) {
    throw new ReleasePointerError('Release pointer file must not be a symbolic link', {
      code: 'KB_POINTER_SYMLINK',
    });
  }
  if (!stat.isFile()) {
    throw new ReleasePointerError('Release pointer must be a regular file', {
      code: 'KB_POINTER_NOT_REGULAR_FILE',
    });
  }

  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  let fd;
  let rawBuf;
  try {
    fd = fs.openSync(resolvedPointerPath, openFlags);
    const fdStat = fs.fstatSync(fd);
    if (!fdStat.isFile()) {
      throw new ReleasePointerError('Opened release pointer descriptor is not a regular file', {
        code: 'KB_POINTER_NOT_REGULAR_FILE',
      });
    }
    rawBuf = fs.readFileSync(fd);
  } catch (err) {
    if (err instanceof ReleasePointerError) {
      throw err;
    }
    if (err && (err.code === 'ELOOP' || err.code === 'EMLINK')) {
      throw new ReleasePointerError('Release pointer file must not be a symbolic link', {
        code: 'KB_POINTER_SYMLINK',
        cause: err,
      });
    }
    throw new ReleasePointerError(`Failed to read release pointer: ${err.message}`, {
      code: 'KB_POINTER_IO_ERROR',
      cause: err,
    });
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close errors
      }
    }
  }

  const parsed = parseStrictJsonObject(rawBuf, RELEASE_POINTER_FILE);
  assertValidSchema(RELEASE_POINTER_SCHEMA, parsed);
  assertSafeVersionSegment(parsed.version);

  if (parsed.previousVersion !== undefined) {
    assertSafeVersionSegment(parsed.previousVersion);
  }
  if (parsed.releaseDir.includes('\0')) {
    throw new ReleasePointerError('pointer.releaseDir must not contain null bytes', {
      code: 'KB_POINTER_INVALID_PATH',
    });
  }

  const normalizedTarget = path.resolve(parsed.releaseDir);
  if (opts.verifyReleaseDir === true) {
    verifyReleaseDirContainment(normalizedTarget, parsed.version, opts);
  } else {
    try {
      const targetStat = fs.lstatSync(normalizedTarget);
      if (targetStat.isSymbolicLink()) {
        throw new ReleasePointerError('pointer.releaseDir must not be a symbolic link', {
          code: 'KB_POINTER_SYMLINK',
        });
      }
    } catch (err) {
      if (err instanceof ReleasePointerError) {
        throw err;
      }
      // Allow missing target directory during raw pointer metadata reads unless verifyReleaseDir is true
    }
  }

  return parsed;
}

export function activateReleasePointer(pointer, opts = {}) {
  if (!isPlainObject(pointer)) {
    throw new ReleasePointerError('Release pointer payload must be a plain object', {
      code: 'KB_POINTER_INVALID_PAYLOAD',
    });
  }
  assertNoPrototypeKeys(pointer);
  assertValidSchema(RELEASE_POINTER_SCHEMA, pointer);
  assertSafeVersionSegment(pointer.version);
  if (pointer.previousVersion !== undefined) {
    assertSafeVersionSegment(pointer.previousVersion);
  }

  const { resolvedReleaseDir } = verifyReleaseDirContainment(
    pointer.releaseDir,
    pointer.version,
    opts
  );

  const normalizedPointer = {
    schemaVersion: pointer.schemaVersion,
    version: pointer.version,
    releaseDir: resolvedReleaseDir,
    sha256: pointer.sha256,
    activatedAt: pointer.activatedAt,
    ...(pointer.previousVersion !== undefined ? { previousVersion: pointer.previousVersion } : {}),
    ...(pointer.signature !== undefined ? { signature: pointer.signature } : {}),
  };
  assertValidSchema(RELEASE_POINTER_SCHEMA, normalizedPointer);

  const targetPointerPath = path.resolve(releasePointerPath(opts));
  const pointerParentDir = assertRealDirectory(
    path.dirname(targetPointerPath),
    'release pointer parent directory'
  );

  const assertDestinationNotSymlink = () => {
    let existingStat = null;
    try {
      existingStat = fs.lstatSync(targetPointerPath);
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        throw new ReleasePointerError(`Unable to inspect pointer destination: ${err.message}`, {
          code: 'KB_POINTER_IO_ERROR',
          cause: err,
        });
      }
    }
    if (existingStat !== null) {
      if (existingStat.isSymbolicLink()) {
        throw new ReleasePointerError(
          'Refusing to overwrite symbolic link at release pointer path',
          { code: 'KB_POINTER_SYMLINK' }
        );
      }
      if (!existingStat.isFile()) {
        throw new ReleasePointerError(
          'Refusing to overwrite non-regular file at release pointer path',
          { code: 'KB_POINTER_NOT_REGULAR_FILE' }
        );
      }
    }
  };

  assertDestinationNotSymlink();

  const serialized = `${JSON.stringify(normalizedPointer)}\n`;
  const payloadBuf = Buffer.from(serialized, 'utf8');
  const randSuffix = crypto.randomBytes(8).toString('hex');
  const tmpPath = path.resolve(
    pointerParentDir,
    `.${path.basename(targetPointerPath)}.${process.pid}.${randSuffix}.tmp`
  );

  let fd;
  let renamed = false;
  try {
    const createFlags =
      fs.constants.O_CREAT |
      fs.constants.O_EXCL |
      fs.constants.O_WRONLY |
      (fs.constants.O_NOFOLLOW ?? 0);
    fd = fs.openSync(tmpPath, createFlags, 0o600);
    let offset = 0;
    while (offset < payloadBuf.length) {
      offset += fs.writeSync(fd, payloadBuf, offset, payloadBuf.length - offset);
    }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;

    const tmpStat = fs.lstatSync(tmpPath);
    if (tmpStat.isSymbolicLink() || !tmpStat.isFile()) {
      throw new ReleasePointerError('Temporary pointer file failed regular-file verification', {
        code: 'KB_POINTER_SYMLINK',
      });
    }

    assertDestinationNotSymlink();
    fs.renameSync(tmpPath, targetPointerPath);
    renamed = true;

    const finalStat = fs.lstatSync(targetPointerPath);
    if (finalStat.isSymbolicLink() || !finalStat.isFile()) {
      throw new ReleasePointerError('Activated release pointer failed post-rename regular-file check', {
        code: 'KB_POINTER_SYMLINK',
      });
    }
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close cleanup errors
      }
    }
    if (!renamed) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // Ignore unlink cleanup errors
      }
    }
  }

  return normalizedPointer;
}
