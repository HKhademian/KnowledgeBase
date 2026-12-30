import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import {
  DaemonSecurityError,
  DaemonUnavailableError,
  resolveCurrentUid,
} from './ipc-transport.mjs';

export const DAEMON_TOKEN_BYTES = 32;
export const DAEMON_TOKEN_HEX_LENGTH = DAEMON_TOKEN_BYTES * 2;

// Refuse to read a token file larger than this while proving ownership (ours is exactly 65 bytes).
const DAEMON_TOKEN_FILE_MAX_BYTES = 128;

const HEX_TOKEN_RE = /^[0-9a-f]{64}$/i;

function assertSafeTokenPath(tokenPath) {
  if (typeof tokenPath !== 'string' || tokenPath.trim().length === 0) {
    throw new DaemonSecurityError('Daemon token file path must be a non-empty string', {
      code: 'KB_DAEMON_INVALID_PATH',
    });
  }
  if (tokenPath.includes('\0') || tokenPath.includes('\r') || tokenPath.includes('\n')) {
    throw new DaemonSecurityError('Daemon token file path must not contain control characters', {
      code: 'KB_DAEMON_INVALID_PATH',
    });
  }
  return path.resolve(tokenPath);
}

function ensureSafeParentDir(parentDir) {
  let stat = null;
  try {
    stat = fs.lstatSync(parentDir);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') {
      throw err;
    }
  }

  if (stat !== null) {
    if (stat.isSymbolicLink()) {
      throw new DaemonSecurityError('Token parent directory must not be a symbolic link', {
        code: 'KB_DAEMON_TOKEN_SYMLINK',
      });
    }
    if (!stat.isDirectory()) {
      throw new DaemonSecurityError('Token parent path is not a directory', {
        code: 'KB_DAEMON_INVALID_PATH',
      });
    }
    return;
  }

  fs.mkdirSync(parentDir, { recursive: true, mode: 0o700 });
  const createdStat = fs.lstatSync(parentDir);
  if (createdStat.isSymbolicLink() || !createdStat.isDirectory()) {
    throw new DaemonSecurityError('Token parent directory failed lstat check after creation', {
      code: 'KB_DAEMON_TOKEN_SYMLINK',
    });
  }
}

export function generateDaemonToken() {
  return crypto.randomBytes(DAEMON_TOKEN_BYTES).toString('hex');
}

export function writeDaemonTokenFile(tokenPath, token, opts = {}) {
  const resolvedPath = assertSafeTokenPath(tokenPath);
  if (typeof token !== 'string' || !HEX_TOKEN_RE.test(token)) {
    throw new DaemonSecurityError(
      'Daemon token must be a 32-byte (64 hex character) cryptographic token',
      { code: 'KB_DAEMON_TOKEN_INVALID' }
    );
  }

  const platform = opts.platform ?? process.platform;
  const checkPosixPerms = platform !== 'win32' || opts.uid !== undefined;
  const currentUid = checkPosixPerms ? resolveCurrentUid(opts) : 0;

  const parentDir = path.dirname(resolvedPath);
  ensureSafeParentDir(parentDir);

  let existingStat = null;
  try {
    existingStat = fs.lstatSync(resolvedPath);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') {
      throw err;
    }
  }

  if (existingStat !== null) {
    if (existingStat.isSymbolicLink()) {
      throw new DaemonSecurityError('Refusing to overwrite symbolic link daemon token file', {
        code: 'KB_DAEMON_TOKEN_SYMLINK',
      });
    }
    if (!existingStat.isFile()) {
      throw new DaemonSecurityError('Existing daemon token path is not a regular file', {
        code: 'KB_DAEMON_TOKEN_NOT_FILE',
      });
    }
    if (checkPosixPerms && existingStat.uid !== currentUid) {
      throw new DaemonSecurityError(
        `Existing daemon token file UID mismatch (expected ${currentUid}, found ${existingStat.uid})`,
        { code: 'KB_DAEMON_TOKEN_UID_MISMATCH' }
      );
    }
  }

  const tmpPath = `${resolvedPath}.tmp.${process.pid}.${crypto.randomBytes(6).toString('hex')}`;
  let fd = null;
  try {
    fd = fs.openSync(tmpPath, 'wx', 0o600);
    if (checkPosixPerms) {
      fs.fchmodSync(fd, 0o600);
    }
    fs.writeFileSync(fd, `${token}\n`, 'utf8');
    fs.closeSync(fd);
    fd = null;

    const tmpStat = fs.lstatSync(tmpPath);
    if (tmpStat.isSymbolicLink() || !tmpStat.isFile()) {
      throw new DaemonSecurityError('Temporary token file failed lstat verification', {
        code: 'KB_DAEMON_TOKEN_SYMLINK',
      });
    }

    try {
      const targetCheck = fs.lstatSync(resolvedPath);
      if (targetCheck.isSymbolicLink()) {
        throw new DaemonSecurityError('Symbolic link race detected on daemon token file', {
          code: 'KB_DAEMON_TOKEN_SYMLINK',
        });
      }
    } catch (err) {
      if (err instanceof DaemonSecurityError) {
        throw err;
      }
      if (!err || err.code !== 'ENOENT') {
        throw err;
      }
    }

    fs.renameSync(tmpPath, resolvedPath);
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close cleanup failure
      }
    }
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // Ignore temp file cleanup failure
    }
    throw err;
  }

  const finalStat = fs.lstatSync(resolvedPath);
  if (finalStat.isSymbolicLink()) {
    throw new DaemonSecurityError('Daemon token file is a symbolic link after write', {
      code: 'KB_DAEMON_TOKEN_SYMLINK',
    });
  }
  if (!finalStat.isFile()) {
    throw new DaemonSecurityError('Daemon token path is not a regular file after write', {
      code: 'KB_DAEMON_TOKEN_NOT_FILE',
    });
  }
  if (checkPosixPerms) {
    if (finalStat.uid !== currentUid) {
      throw new DaemonSecurityError(
        `Daemon token file UID mismatch (expected ${currentUid}, found ${finalStat.uid})`,
        { code: 'KB_DAEMON_TOKEN_UID_MISMATCH' }
      );
    }
    const mode = finalStat.mode & 0o777;
    if (mode !== 0o600) {
      throw new DaemonSecurityError(
        `Daemon token file mode must be 0600 (found 0${mode.toString(8)})`,
        { code: 'KB_DAEMON_TOKEN_MODE_INVALID' }
      );
    }
  }

  return resolvedPath;
}

export function readDaemonTokenFile(tokenPath, opts = {}) {
  const resolvedPath = assertSafeTokenPath(tokenPath);
  const platform = opts.platform ?? process.platform;
  const checkPosixPerms = platform !== 'win32' || opts.uid !== undefined;
  const currentUid = checkPosixPerms ? resolveCurrentUid(opts) : 0;

  let stat;
  try {
    stat = fs.lstatSync(resolvedPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      throw new DaemonUnavailableError(`Daemon token file does not exist: ${resolvedPath}`, {
        code: 'ENOENT',
        cause: err,
      });
    }
    throw err;
  }

  if (stat.isSymbolicLink()) {
    throw new DaemonSecurityError('Daemon token file must not be a symbolic link', {
      code: 'KB_DAEMON_TOKEN_SYMLINK',
    });
  }
  if (!stat.isFile()) {
    throw new DaemonSecurityError('Daemon token path is not a regular file', {
      code: 'KB_DAEMON_TOKEN_NOT_FILE',
    });
  }

  if (checkPosixPerms) {
    if (stat.uid !== currentUid) {
      throw new DaemonSecurityError(
        `Daemon token file UID mismatch (expected ${currentUid}, found ${stat.uid})`,
        { code: 'KB_DAEMON_TOKEN_UID_MISMATCH' }
      );
    }
    const mode = stat.mode & 0o777;
    if (mode !== 0o600) {
      throw new DaemonSecurityError(
        `Daemon token file mode must be 0600 (found 0${mode.toString(8)})`,
        { code: 'KB_DAEMON_TOKEN_MODE_INVALID' }
      );
    }
  }

  const raw = fs.readFileSync(resolvedPath, 'utf8');
  if (raw.startsWith('\uFEFF') || raw.includes('\r')) {
    throw new DaemonSecurityError('Daemon token file contains prohibited BOM or CR characters', {
      code: 'KB_DAEMON_TOKEN_INVALID',
    });
  }

  const normalized = raw.endsWith('\n') ? raw.slice(0, -1) : raw;
  if (!HEX_TOKEN_RE.test(normalized)) {
    throw new DaemonSecurityError(
      'Daemon token file does not contain a valid 32-byte hex token',
      { code: 'KB_DAEMON_TOKEN_INVALID' }
    );
  }

  return normalized;
}

export function verifyDaemonToken(presented, expected) {
  if (typeof presented !== 'string' || typeof expected !== 'string') {
    return false;
  }
  if (
    presented.length === 0 ||
    expected.length === 0 ||
    expected.length !== DAEMON_TOKEN_HEX_LENGTH ||
    presented.length !== expected.length ||
    !HEX_TOKEN_RE.test(expected)
  ) {
    return false;
  }

  const presentedBuf = Buffer.from(presented, 'utf8');
  const expectedBuf = Buffer.from(expected, 'utf8');
  if (
    presentedBuf.length !== DAEMON_TOKEN_HEX_LENGTH ||
    expectedBuf.length !== DAEMON_TOKEN_HEX_LENGTH ||
    presentedBuf.length !== expectedBuf.length
  ) {
    return false;
  }

  return crypto.timingSafeEqual(presentedBuf, expectedBuf);
}

// Ownership proof for cleanup: a daemon may only unlink a token file whose CURRENT contents still
// equal the token it wrote. Another instance may have atomically replaced the file since, and its
// token must survive this instance's shutdown or failed-start rollback.
export function ownsDaemonTokenFile(tokenPath, token, opts = {}) {
  const resolvedPath = assertSafeTokenPath(tokenPath);
  if (typeof token !== 'string' || !HEX_TOKEN_RE.test(token)) {
    return false;
  }

  const platform = opts.platform ?? process.platform;
  const checkPosixPerms = platform !== 'win32' || opts.uid !== undefined;
  const currentUid = checkPosixPerms ? resolveCurrentUid(opts) : 0;

  let stat;
  try {
    stat = fs.lstatSync(resolvedPath);
  } catch {
    return false;
  }
  if (stat.isSymbolicLink() || !stat.isFile() || stat.size > DAEMON_TOKEN_FILE_MAX_BYTES) {
    return false;
  }
  if (checkPosixPerms && stat.uid !== currentUid) {
    return false;
  }

  let raw;
  try {
    raw = fs.readFileSync(resolvedPath, 'utf8');
  } catch {
    return false;
  }
  const normalized = raw.endsWith('\n') ? raw.slice(0, -1) : raw;
  // verifyDaemonToken enforces the 64-hex shape and compares with crypto.timingSafeEqual.
  return verifyDaemonToken(normalized, token);
}
