import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import { parseJsonl, serializeJsonl } from '../core/jsonl.mjs';
import { StorageError } from './contract.mjs';

export const ALLOWED_STORAGE_BUCKETS = Object.freeze(
  new Set([
    'heads',
    'entries',
    'edges',
    'shard_refs',
    'subs',
    'policies',
    'receipts',
    'leases',
    'schedules',
    'quotas',
    'meta',
  ])
);

const SAFE_BUCKET_RE = /^[a-z][a-z0-9_-]{0,31}$/;
const SAFE_EXT_RE = /^\.[a-z0-9]{1,16}$/;
export const WINDOWS_RESERVED_DEVICE_RE =
  /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9]|conin\$|conout\$)$/i;

export function assertSafeKeyString(key, label = 'Storage key') {
  if (typeof key !== 'string' || key.length === 0) {
    throw new StorageError(`${label} must be a non-empty string`, {
      code: 'KB_INVALID_STORAGE_KEY',
      statusCode: 400,
    });
  }
  if (key.includes('\0')) {
    throw new StorageError(`${label} must not contain null bytes`, {
      code: 'KB_INVALID_STORAGE_KEY',
      statusCode: 400,
    });
  }
  return key;
}

export function encodeCompoundKey(...parts) {
  if (parts.length === 0) {
    throw new StorageError('Compound storage key requires at least one part', {
      code: 'KB_INVALID_STORAGE_KEY',
      statusCode: 400,
    });
  }
  for (let i = 0; i < parts.length; i += 1) {
    assertSafeKeyString(parts[i], `Compound key part[${i}]`);
  }
  return JSON.stringify(parts);
}

export function sha256KeyFilename(key, ext = '.jsonl') {
  assertSafeKeyString(key, 'Storage key');

  if (typeof ext !== 'string' || ext.includes('\0') || !SAFE_EXT_RE.test(ext)) {
    throw new StorageError(`Invalid storage file extension: ${String(ext)}`, {
      code: 'KB_INVALID_EXTENSION',
      statusCode: 400,
    });
  }

  const digest = crypto.createHash('sha256').update(key, 'utf8').digest('hex');
  return `${digest}${ext}`;
}

function assertValidBucket(bucket) {
  if (typeof bucket !== 'string' || bucket.length === 0) {
    throw new StorageError('Storage bucket must be a non-empty string', {
      code: 'KB_INVALID_STORAGE_BUCKET',
      statusCode: 400,
    });
  }
  if (
    bucket.includes('\0') ||
    bucket.includes('/') ||
    bucket.includes('\\') ||
    bucket.includes('..') ||
    bucket.includes(':')
  ) {
    throw new StorageError(`Storage bucket contains prohibited path traversal characters: ${bucket}`, {
      code: 'KB_STORAGE_PATH_ESCAPE',
      statusCode: 403,
    });
  }
  if (!SAFE_BUCKET_RE.test(bucket) || WINDOWS_RESERVED_DEVICE_RE.test(bucket)) {
    throw new StorageError(`Storage bucket is not a valid portable identifier: ${bucket}`, {
      code: 'KB_INVALID_STORAGE_BUCKET',
      statusCode: 400,
    });
  }
  if (!ALLOWED_STORAGE_BUCKETS.has(bucket)) {
    throw new StorageError(`Storage bucket is not in allowlist: ${bucket}`, {
      code: 'KB_INVALID_STORAGE_BUCKET',
      statusCode: 400,
    });
  }
}

function isStrictlyInsideRealRoot(realRoot, candidateRealPath) {
  const rel = path.relative(realRoot, candidateRealPath);
  if (rel.length === 0) return false;
  if (rel === '..' || rel.startsWith(`..${path.sep}`) || rel.startsWith('../')) return false;
  if (path.isAbsolute(rel) || /^[A-Za-z]:/.test(rel)) return false;
  return true;
}

export function ensureSafeStorageRoot(rootDir) {
  if (typeof rootDir !== 'string' || rootDir.trim().length === 0) {
    throw new StorageError('Storage rootDir must be a non-empty path string', {
      code: 'KB_INVALID_STORAGE_ROOT',
      statusCode: 400,
    });
  }
  if (rootDir.includes('\0')) {
    throw new StorageError('Storage rootDir must not contain null bytes', {
      code: 'KB_INVALID_STORAGE_ROOT',
      statusCode: 400,
    });
  }

  const absRoot = path.resolve(rootDir);
  const existingStat = fs.lstatSync(absRoot, { throwIfNoEntry: false });

  if (existingStat) {
    if (existingStat.isSymbolicLink()) {
      throw new StorageError('Storage rootDir must not be a symbolic link', {
        code: 'KB_STORAGE_SYMLINK_REJECTED',
        statusCode: 403,
      });
    }
    if (!existingStat.isDirectory()) {
      throw new StorageError('Storage rootDir must be a directory', {
        code: 'KB_INVALID_STORAGE_ROOT',
        statusCode: 400,
      });
    }
  } else {
    const missingSegments = [];
    let cursor = absRoot;
    while (true) {
      const stat = fs.lstatSync(cursor, { throwIfNoEntry: false });
      if (stat) {
        if (stat.isSymbolicLink()) {
          throw new StorageError('Storage rootDir ancestor must not be a symbolic link', {
            code: 'KB_STORAGE_SYMLINK_REJECTED',
            statusCode: 403,
          });
        }
        if (!stat.isDirectory()) {
          throw new StorageError('Storage rootDir ancestor is not a directory', {
            code: 'KB_INVALID_STORAGE_ROOT',
            statusCode: 400,
          });
        }
        break;
      }
      const parent = path.dirname(cursor);
      if (parent === cursor) {
        break;
      }
      missingSegments.unshift(path.basename(cursor));
      cursor = parent;
    }

    let buildPath = cursor;
    for (const seg of missingSegments) {
      buildPath = path.join(buildPath, seg);
      try {
        fs.mkdirSync(buildPath, { mode: 0o700 });
      } catch (err) {
        if (err && err.code !== 'EEXIST') {
          throw err;
        }
      }
      const createdStat = fs.lstatSync(buildPath);
      if (createdStat.isSymbolicLink() || !createdStat.isDirectory()) {
        throw new StorageError('Storage rootDir segment failed non-symlink directory verification', {
          code: 'KB_STORAGE_SYMLINK_REJECTED',
          statusCode: 403,
        });
      }
    }
  }

  return fs.realpathSync(absRoot);
}

export function resolveSafeStoragePath(rootDir, bucket, key, ext = '.jsonl') {
  assertValidBucket(bucket);
  const filename = sha256KeyFilename(key, ext);
  const realRoot = ensureSafeStorageRoot(rootDir);

  const bucketDir = path.join(realRoot, bucket);
  let bucketStat = fs.lstatSync(bucketDir, { throwIfNoEntry: false });
  if (!bucketStat) {
    try {
      fs.mkdirSync(bucketDir, { mode: 0o700 });
    } catch (err) {
      if (err && err.code !== 'EEXIST') {
        throw err;
      }
    }
    bucketStat = fs.lstatSync(bucketDir);
  }

  if (bucketStat.isSymbolicLink()) {
    throw new StorageError(`Storage bucket directory '${bucket}' must not be a symbolic link`, {
      code: 'KB_STORAGE_SYMLINK_REJECTED',
      statusCode: 403,
    });
  }
  if (!bucketStat.isDirectory()) {
    throw new StorageError(`Storage bucket path '${bucket}' is not a directory`, {
      code: 'KB_INVALID_STORAGE_BUCKET',
      statusCode: 500,
    });
  }

  const realBucket = fs.realpathSync(bucketDir);
  if (
    !isStrictlyInsideRealRoot(realRoot, realBucket) ||
    path.relative(realRoot, realBucket) !== bucket
  ) {
    throw new StorageError(`Storage bucket '${bucket}' escaped canonical storage root`, {
      code: 'KB_STORAGE_PATH_ESCAPE',
      statusCode: 403,
    });
  }

  const targetPath = path.join(realBucket, filename);
  if (!isStrictlyInsideRealRoot(realRoot, targetPath)) {
    throw new StorageError('Resolved storage file path escaped canonical storage root', {
      code: 'KB_STORAGE_PATH_ESCAPE',
      statusCode: 403,
    });
  }

  const targetStat = fs.lstatSync(targetPath, { throwIfNoEntry: false });
  if (targetStat) {
    if (targetStat.isSymbolicLink()) {
      throw new StorageError('Storage target file must not be a symbolic link', {
        code: 'KB_STORAGE_SYMLINK_REJECTED',
        statusCode: 403,
      });
    }
    if (!targetStat.isFile()) {
      throw new StorageError('Storage target path must be a regular file', {
        code: 'KB_STORAGE_NOT_REGULAR_FILE',
        statusCode: 403,
      });
    }
    const realTarget = fs.realpathSync(targetPath);
    if (
      !isStrictlyInsideRealRoot(realRoot, realTarget) ||
      path.dirname(realTarget) !== realBucket
    ) {
      throw new StorageError('Canonical realpath of storage file escaped bucket containment', {
        code: 'KB_STORAGE_PATH_ESCAPE',
        statusCode: 403,
      });
    }
  }

  return targetPath;
}

function assertRegularNonSymlinkParentAndFile(filePath) {
  if (typeof filePath !== 'string' || filePath.length === 0 || filePath.includes('\0')) {
    throw new StorageError('Invalid storage filePath', {
      code: 'KB_INVALID_STORAGE_PATH',
      statusCode: 400,
    });
  }

  const dirPath = path.dirname(filePath);
  const dirStat = fs.lstatSync(dirPath, { throwIfNoEntry: false });
  if (!dirStat || dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new StorageError('Storage parent directory missing or symbolic link detected', {
      code: 'KB_STORAGE_SYMLINK_REJECTED',
      statusCode: 403,
    });
  }

  const realDir = fs.realpathSync(dirPath);
  if (realDir !== dirPath && path.basename(realDir) !== path.basename(dirPath)) {
    throw new StorageError('Storage parent directory realpath mismatch', {
      code: 'KB_STORAGE_PATH_ESCAPE',
      statusCode: 403,
    });
  }

  const fileStat = fs.lstatSync(filePath, { throwIfNoEntry: false });
  if (fileStat) {
    if (fileStat.isSymbolicLink()) {
      throw new StorageError('Refusing to access symbolic link inside storage directory', {
        code: 'KB_STORAGE_SYMLINK_REJECTED',
        statusCode: 403,
      });
    }
    if (!fileStat.isFile()) {
      throw new StorageError('Storage path is not a regular file', {
        code: 'KB_STORAGE_NOT_REGULAR_FILE',
        statusCode: 403,
      });
    }
    const realFile = fs.realpathSync(filePath);
    if (path.dirname(realFile) !== realDir) {
      throw new StorageError('Storage file realpath escaped parent directory', {
        code: 'KB_STORAGE_PATH_ESCAPE',
        statusCode: 403,
      });
    }
  }

  return fileStat;
}

export function atomicWriteJsonl(filePath, records) {
  assertRegularNonSymlinkParentAndFile(filePath);
  const serialized = serializeJsonl(records);
  const nonce = crypto.randomBytes(8).toString('hex');
  const tmpPath = `${filePath}.tmp.${process.pid}.${nonce}`;

  try {
    fs.writeFileSync(tmpPath, serialized, {
      encoding: 'utf8',
      mode: 0o600,
      flag: 'wx',
    });
    const tmpStat = fs.lstatSync(tmpPath);
    if (tmpStat.isSymbolicLink() || !tmpStat.isFile()) {
      throw new StorageError('Temporary atomic write file failed regular-file verification', {
        code: 'KB_STORAGE_SYMLINK_REJECTED',
        statusCode: 403,
      });
    }
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      const cleanupStat = fs.lstatSync(tmpPath, { throwIfNoEntry: false });
      if (cleanupStat && !cleanupStat.isSymbolicLink()) {
        fs.unlinkSync(tmpPath);
      }
    } catch {
      // Ignore best-effort temp cleanup error
    }
    throw err;
  }
}

export function readJsonlIfExists(filePath) {
  const fileStat = assertRegularNonSymlinkParentAndFile(filePath);
  if (!fileStat) {
    return null;
  }
  const raw = fs.readFileSync(filePath);
  return parseJsonl(raw);
}

export function safeUnlinkIfExists(filePath) {
  const fileStat = assertRegularNonSymlinkParentAndFile(filePath);
  if (!fileStat) {
    return false;
  }
  fs.unlinkSync(filePath);
  return true;
}
