import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  assertSafeBundleEntryPath,
  compareSemver,
  computeBundleSha256,
  serializeReleaseBundle,
} from './ed25519-updater.mjs';
import { assertSafeVersionSegment } from './release-pointer.mjs';

export {
  assertSafeBundleEntryPath,
  computeBundleSha256,
  serializeReleaseBundle,
};

const ISO_DATETIME_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(Z|([+-])(\d{2}):(\d{2}))$/;
const S_IFMT = 0o170000;
const S_IFLNK = 0o120000;
const S_IFREG = 0o100000;

export class ReleaseBundleError extends Error {
  constructor(message, { code = 'KB_RELEASE_BUNDLE_INVALID', cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'ReleaseBundleError';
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

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function assertValidIsoTimestamp(value, fieldName) {
  if (typeof value !== 'string' || !ISO_DATETIME_RE.test(value)) {
    throw new ReleaseBundleError(`Field '${fieldName}' must be a valid ISO-8601 timestamp`, {
      code: 'KB_RELEASE_BUNDLE_INVALID',
    });
  }
  const ms = Date.parse(value);
  if (Number.isNaN(ms)) {
    throw new ReleaseBundleError(`Field '${fieldName}' is not a parseable ISO-8601 timestamp`, {
      code: 'KB_RELEASE_BUNDLE_INVALID',
    });
  }
  return value;
}

function normalizeContentBuffer(content, entryPath) {
  if (typeof content === 'string') {
    return Buffer.from(content, 'utf8');
  }
  if (Buffer.isBuffer(content)) {
    return Buffer.from(content);
  }
  if (content instanceof Uint8Array) {
    return Buffer.from(content.buffer, content.byteOffset, content.byteLength);
  }
  throw new ReleaseBundleError(
    `Bundle entry '${entryPath}' content must be a string, Buffer, or Uint8Array`,
    { code: 'KB_RELEASE_BUNDLE_INVALID' }
  );
}

function assertNotSymlinkDescriptor(entry, entryPath) {
  if (!entry || typeof entry !== 'object') return;
  if (
    entry.symlink !== undefined ||
    entry.linkname !== undefined ||
    entry.target !== undefined ||
    entry.isSymbolicLink === true ||
    entry.type === 'symlink' ||
    entry.type === 'link'
  ) {
    throw new ReleaseBundleError(`Symlink entry '${entryPath}' is prohibited in release bundles`, {
      code: 'KB_UPDATER_SYMLINK_FORBIDDEN',
    });
  }
  if (entry.type !== undefined && entry.type !== 'file') {
    throw new ReleaseBundleError(
      `Unsupported entry type '${String(entry.type)}' for '${entryPath}'`,
      { code: 'KB_RELEASE_BUNDLE_INVALID' }
    );
  }
  if (entry.mode !== undefined) {
    if (!Number.isInteger(entry.mode) || entry.mode < 0) {
      throw new ReleaseBundleError(`Invalid file mode on '${entryPath}'`, {
        code: 'KB_RELEASE_BUNDLE_INVALID',
      });
    }
    const kind = entry.mode & S_IFMT;
    if (kind === S_IFLNK) {
      throw new ReleaseBundleError(`POSIX symlink mode prohibited on '${entryPath}'`, {
        code: 'KB_UPDATER_SYMLINK_FORBIDDEN',
      });
    }
    if (kind !== 0 && kind !== S_IFREG) {
      throw new ReleaseBundleError(`Non-regular file mode prohibited on '${entryPath}'`, {
        code: 'KB_RELEASE_BUNDLE_INVALID',
      });
    }
  }
}

export function collectDirectoryEntries(sourceDir) {
  if (typeof sourceDir !== 'string' || sourceDir.trim().length === 0 || sourceDir.includes('\0')) {
    throw new ReleaseBundleError('sourceDir must be a non-empty path without null bytes', {
      code: 'KB_RELEASE_BUNDLE_INVALID',
    });
  }
  const root = path.resolve(sourceDir);
  let rootStat;
  try {
    rootStat = fs.lstatSync(root);
  } catch (err) {
    throw new ReleaseBundleError(`Unable to stat sourceDir '${root}': ${err.message}`, {
      code: 'KB_RELEASE_BUNDLE_INVALID',
      cause: err,
    });
  }
  if (rootStat.isSymbolicLink()) {
    throw new ReleaseBundleError('sourceDir must not be a symbolic link', {
      code: 'KB_UPDATER_SYMLINK_FORBIDDEN',
    });
  }
  if (!rootStat.isDirectory()) {
    throw new ReleaseBundleError('sourceDir must be a directory', {
      code: 'KB_RELEASE_BUNDLE_INVALID',
    });
  }

  const collected = [];

  function walk(currentDir, relPrefix) {
    const dirEntries = fs
      .readdirSync(currentDir, { withFileTypes: true })
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

    for (const dirent of dirEntries) {
      const absChild = path.join(currentDir, dirent.name);
      const relPath = relPrefix ? `${relPrefix}/${dirent.name}` : dirent.name;
      const st = fs.lstatSync(absChild);

      if (st.isSymbolicLink()) {
        throw new ReleaseBundleError(`Symlink '${relPath}' is prohibited in release bundles`, {
          code: 'KB_UPDATER_SYMLINK_FORBIDDEN',
        });
      }
      if (st.isDirectory()) {
        walk(absChild, relPath);
      } else if (st.isFile()) {
        const content = fs.readFileSync(absChild);
        const executable = (st.mode & 0o100) !== 0;
        collected.push({
          path: relPath,
          content,
          ...(executable ? { executable: true } : {}),
        });
      } else {
        throw new ReleaseBundleError(`Special file '${relPath}' is prohibited in release bundles`, {
          code: 'KB_RELEASE_BUNDLE_INVALID',
        });
      }
    }
  }

  walk(root, '');
  return collected;
}

function normalizeRawFilesInput(files) {
  const entries = [];
  if (Array.isArray(files)) {
    for (let i = 0; i < files.length; i += 1) {
      const item = files[i];
      if (!isPlainObject(item)) {
        throw new ReleaseBundleError(`files[${i}] must be a plain object`, {
          code: 'KB_RELEASE_BUNDLE_INVALID',
        });
      }
      if (Object.prototype.hasOwnProperty.call(item, '__proto__')) {
        throw new ReleaseBundleError(`Prohibited '__proto__' key in files[${i}]`, {
          code: 'KB_RELEASE_BUNDLE_INVALID',
        });
      }
      entries.push(item);
    }
    return entries;
  }

  if (isPlainObject(files)) {
    if (Object.prototype.hasOwnProperty.call(files, '__proto__')) {
      throw new ReleaseBundleError("Prohibited '__proto__' key in files map", {
        code: 'KB_RELEASE_BUNDLE_INVALID',
      });
    }
    for (const [entryPath, value] of Object.entries(files)) {
      if (typeof value === 'string' || Buffer.isBuffer(value) || value instanceof Uint8Array) {
        entries.push({ path: entryPath, content: value });
      } else if (isPlainObject(value)) {
        entries.push({ ...value, path: value.path ?? entryPath });
      } else {
        throw new ReleaseBundleError(`Invalid value for bundle entry '${entryPath}'`, {
          code: 'KB_RELEASE_BUNDLE_INVALID',
        });
      }
    }
    return entries;
  }

  throw new ReleaseBundleError('Either files or sourceDir must be provided to buildReleaseBundle', {
    code: 'KB_RELEASE_BUNDLE_INVALID',
  });
}

export function buildReleaseBundle(options = {}) {
  if (!isPlainObject(options)) {
    throw new ReleaseBundleError('buildReleaseBundle options must be a plain object', {
      code: 'KB_RELEASE_BUNDLE_INVALID',
    });
  }

  const schemaVersion = options.schemaVersion ?? 1;
  if (!Number.isInteger(schemaVersion) || schemaVersion < 1) {
    throw new ReleaseBundleError('schemaVersion must be an integer >= 1', {
      code: 'KB_RELEASE_BUNDLE_INVALID',
    });
  }

  if (typeof options.version !== 'string' || options.version.trim().length === 0) {
    throw new ReleaseBundleError('version is required and must be a SemVer string', {
      code: 'KB_RELEASE_BUNDLE_INVALID',
    });
  }
  try {
    assertSafeVersionSegment(options.version);
    compareSemver(options.version, options.version);
  } catch (err) {
    throw new ReleaseBundleError(`Invalid release version '${options.version}': ${err.message}`, {
      code: 'KB_RELEASE_BUNDLE_INVALID',
      cause: err,
    });
  }

  const expiresAt = assertValidIsoTimestamp(options.expiresAt, 'expiresAt');
  const publishedAt =
    options.publishedAt !== undefined
      ? assertValidIsoTimestamp(options.publishedAt, 'publishedAt')
      : undefined;

  if (
    options.channel !== undefined &&
    (typeof options.channel !== 'string' || options.channel.trim().length === 0)
  ) {
    throw new ReleaseBundleError('channel must be a non-empty string when provided', {
      code: 'KB_RELEASE_BUNDLE_INVALID',
    });
  }
  if (options.notes !== undefined && typeof options.notes !== 'string') {
    throw new ReleaseBundleError('notes must be a string when provided', {
      code: 'KB_RELEASE_BUNDLE_INVALID',
    });
  }
  if (options.forwardRevert !== undefined && typeof options.forwardRevert !== 'boolean') {
    throw new ReleaseBundleError('forwardRevert must be a boolean when provided', {
      code: 'KB_RELEASE_BUNDLE_INVALID',
    });
  }
  if (options.revertsTo !== undefined) {
    try {
      compareSemver(options.revertsTo, options.revertsTo);
    } catch (err) {
      throw new ReleaseBundleError(`Invalid revertsTo version '${options.revertsTo}'`, {
        code: 'KB_RELEASE_BUNDLE_INVALID',
        cause: err,
      });
    }
  }

  if (options.sourceDir !== undefined && options.files !== undefined) {
    throw new ReleaseBundleError('Specify either sourceDir or files, not both', {
      code: 'KB_RELEASE_BUNDLE_INVALID',
    });
  }

  const rawEntries =
    options.sourceDir !== undefined
      ? collectDirectoryEntries(options.sourceDir)
      : normalizeRawFilesInput(options.files);

  if (rawEntries.length === 0) {
    throw new ReleaseBundleError('Release bundle must contain at least one regular file', {
      code: 'KB_RELEASE_BUNDLE_INVALID',
    });
  }

  const seenLowerPaths = new Set();
  const seenLowerDirs = new Set();
  const normalizedEntries = [];

  for (let i = 0; i < rawEntries.length; i += 1) {
    const raw = rawEntries[i];
    const entryPath = typeof raw.path === 'string' ? raw.path : '';
    assertNotSymlinkDescriptor(raw, entryPath || `files[${i}]`);
    const safePath = assertSafeBundleEntryPath(entryPath);
    const lowerPath = safePath.toLowerCase();

    if (seenLowerPaths.has(lowerPath) || seenLowerDirs.has(lowerPath)) {
      throw new ReleaseBundleError(
        `Duplicate or case-colliding bundle entry path '${safePath}'`,
        { code: 'KB_UPDATER_PATH_COLLISION' }
      );
    }

    const segments = lowerPath.split('/');
    let dirPrefix = '';
    for (let s = 0; s < segments.length - 1; s += 1) {
      dirPrefix = dirPrefix ? `${dirPrefix}/${segments[s]}` : segments[s];
      if (seenLowerPaths.has(dirPrefix)) {
        throw new ReleaseBundleError(
          `Bundle entry path '${safePath}' collides with file prefix '${dirPrefix}'`,
          { code: 'KB_UPDATER_PATH_COLLISION' }
        );
      }
      seenLowerDirs.add(dirPrefix);
    }
    seenLowerPaths.add(lowerPath);

    const content = normalizeContentBuffer(raw.content, safePath);
    const record = {
      path: safePath,
      content,
    };
    if (raw.executable === true) {
      record.executable = true;
    }
    if (raw.mode !== undefined) {
      record.mode = raw.mode;
    }
    normalizedEntries.push(record);
  }

  normalizedEntries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

  const bundle = serializeReleaseBundle(normalizedEntries);
  const sha256 = computeBundleSha256(bundle);

  const fileDigests = normalizedEntries.map((entry) => ({
    path: entry.path,
    sha256: sha256Hex(entry.content),
    size: entry.content.length,
  }));

  const manifest = {
    schemaVersion,
    version: options.version,
    sha256,
    expiresAt,
    ...(publishedAt !== undefined ? { publishedAt } : {}),
    ...(options.channel !== undefined ? { channel: options.channel } : {}),
    ...(options.notes !== undefined ? { notes: options.notes } : {}),
    ...(options.forwardRevert !== undefined ? { forwardRevert: options.forwardRevert } : {}),
    ...(options.revertsTo !== undefined ? { revertsTo: options.revertsTo } : {}),
    files: fileDigests,
  };

  return {
    manifest,
    bundle,
    sha256,
    files: fileDigests,
    bundleBytes: bundle.length,
  };
}
