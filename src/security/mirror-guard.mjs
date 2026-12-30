import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { resolveKbHome } from '../core/constants.mjs';

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

export class MirrorGuardError extends Error {
  constructor(message, { code = 'KB_MIRROR_GUARD_ERROR', cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'MirrorGuardError';
    this.code = code;
  }
}

export function mirrorsRootPath(opts = {}) {
  const kbHome = resolveKbHome(opts);
  return path.join(kbHome, 'cache', 'mirrors');
}

export function resolveMirrorPath(key, opts = {}) {
  if (typeof key !== 'string' || key.trim().length === 0 || key.includes('\0')) {
    throw new MirrorGuardError('Mirror key must be a non-empty string without null bytes', {
      code: 'KB_MIRROR_INVALID_KEY',
    });
  }

  let digest;
  if (opts.prehashed === true) {
    if (!SHA256_HEX_RE.test(key)) {
      throw new MirrorGuardError('Prehashed mirror key must be a 64-character lowercase SHA-256 hex digest', {
        code: 'KB_MIRROR_INVALID_NAME',
      });
    }
    digest = key;
  } else {
    digest = crypto.createHash('sha256').update(key, 'utf8').digest('hex');
  }

  return path.join(mirrorsRootPath(opts), digest);
}

export function assertMirrorDeletable(targetPath, opts = {}) {
  if (typeof targetPath !== 'string' || targetPath.trim().length === 0 || targetPath.includes('\0')) {
    throw new MirrorGuardError('Target mirror path must be a non-empty string without null bytes', {
      code: 'KB_MIRROR_INVALID_PATH',
    });
  }

  const mirrorsRoot = path.resolve(mirrorsRootPath(opts));
  let rootStat;
  try {
    rootStat = fs.lstatSync(mirrorsRoot);
  } catch (err) {
    throw new MirrorGuardError('Mirrors root directory does not exist', {
      code: 'KB_MIRROR_ROOT_MISSING',
      cause: err,
    });
  }
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new MirrorGuardError('Mirrors root must be a real directory, not a symlink', {
      code: 'KB_MIRROR_SYMLINK',
    });
  }

  const realMirrorsRoot = fs.realpathSync(mirrorsRoot);

  // Normalize targetPath FIRST (strips trailing slashes so POSIX lstat does not dereference symlinks)
  const candidate = path.resolve(targetPath);
  if (candidate === mirrorsRoot || candidate === realMirrorsRoot) {
    throw new MirrorGuardError('Refusing to delete the mirrors root directory itself', {
      code: 'KB_MIRROR_ROOT_FORBIDDEN',
    });
  }
  const isLexicallyInside = (base, target) => {
    const rel = path.relative(base, target);
    return (
      rel.length > 0 &&
      rel !== '.' &&
      rel !== '..' &&
      !rel.startsWith(`..${path.sep}`) &&
      !rel.startsWith('../') &&
      !path.isAbsolute(rel)
    );
  };
  if (
    !isLexicallyInside(mirrorsRoot, candidate) &&
    !isLexicallyInside(realMirrorsRoot, candidate)
  ) {
    throw new MirrorGuardError('Target path escapes <kbHome>/cache/mirrors containment boundary', {
      code: 'KB_MIRROR_OUTSIDE_ROOT',
    });
  }

  // Check lstat on normalized candidate (without trailing slash) before resolving symlinks
  let targetStat;
  try {
    targetStat = fs.lstatSync(candidate);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      throw new MirrorGuardError('Target mirror path does not exist', {
        code: 'KB_MIRROR_NOT_FOUND',
        cause: err,
      });
    }
    throw new MirrorGuardError(`Unable to inspect target mirror path: ${err.message}`, {
      code: 'KB_MIRROR_INVALID_PATH',
      cause: err,
    });
  }

  if (targetStat.isSymbolicLink()) {
    throw new MirrorGuardError('Refusing to delete symbolic link under mirrors guard', {
      code: 'KB_MIRROR_SYMLINK',
    });
  }

  const realTarget = fs.realpathSync(candidate);

  if (realTarget === realMirrorsRoot) {
    throw new MirrorGuardError('Refusing to delete the mirrors root directory itself', {
      code: 'KB_MIRROR_ROOT_FORBIDDEN',
    });
  }

  const rel = path.relative(realMirrorsRoot, realTarget);
  if (
    rel.length === 0 ||
    rel === '.' ||
    rel === '..' ||
    rel.startsWith(`..${path.sep}`) ||
    rel.startsWith('../') ||
    path.isAbsolute(rel)
  ) {
    throw new MirrorGuardError('Target path escapes <kbHome>/cache/mirrors containment boundary', {
      code: 'KB_MIRROR_OUTSIDE_ROOT',
    });
  }

  if (rel.includes('/') || rel.includes('\\')) {
    throw new MirrorGuardError(
      'Target mirror path must be a direct <sha256> child of <kbHome>/cache/mirrors',
      { code: 'KB_MIRROR_INVALID_NAME' }
    );
  }

  if (!SHA256_HEX_RE.test(rel)) {
    throw new MirrorGuardError(
      `Target mirror entry '${rel}' does not match required 64-hex SHA-256 directory naming`,
      { code: 'KB_MIRROR_INVALID_NAME' }
    );
  }

  // Ensure the basename cannot redirect to another entry inside realMirrorsRoot
  if (path.join(realMirrorsRoot, path.basename(candidate)) !== realTarget) {
    throw new MirrorGuardError(
      'Target mirror basename does not match canonical entry under mirrors root',
      { code: 'KB_MIRROR_SYMLINK' }
    );
  }

  // Also ensure the unresolved parent directory resolves strictly to realMirrorsRoot
  const resolvedParent = path.dirname(candidate);
  const parentStat = fs.lstatSync(resolvedParent);
  if (parentStat.isSymbolicLink() || fs.realpathSync(resolvedParent) !== realMirrorsRoot) {
    throw new MirrorGuardError('Target parent directory is not the canonical mirrors root', {
      code: 'KB_MIRROR_OUTSIDE_ROOT',
    });
  }

  return {
    realMirrorsRoot,
    realTarget,
    mirrorId: rel,
  };
}

export function removeMirrorSafely(targetPath, opts = {}) {
  const verified = assertMirrorDeletable(targetPath, opts);
  fs.rmSync(verified.realTarget, { recursive: true, force: false });
  return {
    removed: true,
    path: verified.realTarget,
    mirrorId: verified.mirrorId,
  };
}
