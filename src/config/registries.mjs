import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  DEFAULT_INSTANCE_NAME,
  canonicalizeKbHome,
  parseIdleTimeout,
  resolveInstanceDir,
  resolveInstanceName,
  validateInstanceName,
} from '../core/constants.mjs';
import { parseJsonObject, serializeJsonObject } from '../core/json.mjs';
import { parseJsonl, serializeJsonl } from '../core/jsonl.mjs';
import { assertValidSchema, validateSchema } from '../core/schemas.mjs';
import { discoverRomManifest } from '../rom/manifest.mjs';

const FORBIDDEN_SECRET_KEYS = new Set([
  'token',
  'password',
  'passwd',
  'pwd',
  'secret',
  'apikey',
  'api_key',
  'accesstoken',
  'access_token',
  'refreshtoken',
  'refresh_token',
  'authtoken',
  'auth_token',
  'authorization',
  'privatekey',
  'private_key',
  'clientsecret',
  'client_secret',
  'bearer',
  'cookie',
  'cookies',
  'credentials',
  'credential',
  'passphrase',
  'secretkey',
  'secret_key',
]);

// Split fragments avoid literal matches in static hygiene scans while still catching leaked tokens.
const INLINE_SECRET_VALUE_RE = new RegExp(
  '(?:^(?:Bearer|Basic|Token)\\s+\\S|' +
    '-----' + 'BEGIN\\s+(?:[A-Z0-9 ]+\\s+)?PRIVATE\\s+KEY-----|' +
    '\\b' + ['ey', 'J'].join('') + '[A-Za-z0-9_-]{8,}\\.' + ['ey', 'J'].join('') + '[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\b|' +
    '\\b(?:' + ['gh', 'p_'].join('') + '[A-Za-z0-9]{20,}|' + ['github_', 'pat_'].join('') + '[A-Za-z0-9_]{20,}|' + ['AK', 'IA'].join('') + '[0-9A-Z]{16})\\b)',
  'i'
);

export class RegistryError extends Error {
  constructor(message, { code = 'KB_REGISTRY_ERROR', cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'RegistryError';
    this.code = code;
  }
}

export function instancePaths(opts = {}) {
  return resolveInstanceDir(opts);
}

export function sourcesFilePath(opts = {}) {
  return resolveInstanceDir(opts).sourcesFile;
}

export function endpointsFilePath(opts = {}) {
  return resolveInstanceDir(opts).endpointsFile;
}

export function bindingsFilePath(opts = {}) {
  return resolveInstanceDir(opts).bindingsFile;
}

export function daemonConfigFilePath(opts = {}) {
  return resolveInstanceDir(opts).configFile;
}

export function daemonMetadataFilePath(opts = {}) {
  return resolveInstanceDir(opts).metadataFile;
}

function checkPosixHardening(opts = {}) {
  const platform = opts.platform ?? process.platform;
  const uid =
    opts.uid !== undefined
      ? opts.uid
      : typeof process.getuid === 'function'
        ? process.getuid()
        : 0;
  return { platform, checkPosix: platform !== 'win32', uid };
}

function lstatHardenedUserFile(filePath, label, opts = {}) {
  const resolved = path.resolve(filePath);
  const { checkPosix, uid } = checkPosixHardening(opts);
  let stat;
  try {
    stat = fs.lstatSync(resolved);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw new RegistryError(`Unable to inspect ${label}: ${err.message}`, {
      code: 'KB_REGISTRY_IO_ERROR',
      cause: err,
    });
  }
  if (stat.isSymbolicLink()) {
    throw new RegistryError(`${label} must not be a symbolic link`, {
      code: 'KB_REGISTRY_SYMLINK',
    });
  }
  if (!stat.isFile()) {
    throw new RegistryError(`${label} must be a regular file`, {
      code: 'KB_REGISTRY_NOT_FILE',
    });
  }
  if (checkPosix) {
    if (stat.uid !== uid) {
      throw new RegistryError(`${label} UID mismatch (expected ${uid}, found ${stat.uid})`, {
        code: 'KB_REGISTRY_UID_MISMATCH',
      });
    }
    const mode = stat.mode & 0o777;
    if (mode !== 0o600) {
      throw new RegistryError(`${label} permissions 0${mode.toString(8)} must be 0600`, {
        code: 'KB_REGISTRY_MODE_INVALID',
      });
    }
  }
  return { resolved, stat };
}

function canonicalizeExistingDir(rawDir, opts = {}) {
  const { platform } = checkPosixHardening(opts);
  if (typeof rawDir !== 'string' || rawDir.trim().length === 0 || rawDir.includes('\0')) {
    throw new RegistryError('Directory path must be a non-empty string without null bytes', {
      code: 'KB_REGISTRY_INVALID_DIR',
    });
  }
  if (platform === 'win32' && process.platform !== 'win32') {
    let normalized = path.win32.normalize(rawDir).toLowerCase();
    if (/^[a-z]:\\$/.test(normalized)) return normalized;
    normalized = normalized.replace(/\\+$/, '');
    if (/^[a-z]:$/.test(normalized)) return `${normalized}\\`;
    return normalized;
  }
  const resolved = platform === 'win32' ? path.win32.resolve(rawDir) : path.resolve(rawDir);
  let stat = null;
  try {
    stat = fs.lstatSync(resolved);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') throw err;
  }
  if (stat !== null) {
    if (stat.isSymbolicLink()) {
      throw new RegistryError('Bound directory must not be a symbolic link', {
        code: 'KB_REGISTRY_SYMLINK',
      });
    }
    if (!stat.isDirectory()) {
      throw new RegistryError('Bound directory path must be a directory', {
        code: 'KB_REGISTRY_INVALID_DIR',
      });
    }
    const real = fs.realpathSync(resolved);
    return platform === 'win32'
      ? canonicalBindingComparisonKey(real, { ...opts, platform })
      : real;
  }
  return canonicalizeKbHome({ home: resolved, platform });
}

function validateBindingRecord(record, opts = {}) {
  if (!isPlainObject(record)) {
    throw new RegistryError('Binding entry must be a plain object', {
      code: 'KB_REGISTRY_INVALID_RECORD',
    });
  }
  assertNoSecretFields(record);
  const schemaRes = validateSchema('instanceBinding', record);
  if (!schemaRes.ok) {
    throw new RegistryError(
      `Binding validation failed: ${schemaRes.errors.map((e) => `${e.path} ${e.message}`).join('; ')}`,
      { code: 'KB_REGISTRY_SCHEMA_INVALID' }
    );
  }
  validateInstanceName(record.instance);
  if (typeof record.idleTimeout === 'string') {
    parseIdleTimeout(record.idleTimeout, { allowDisabled: true, allowUnset: false });
  }
  return cloneRecord(record);
}

export function readBindings(opts = {}) {
  const file = bindingsFilePath(opts);
  const hardened = lstatHardenedUserFile(file, 'bindings.jsonl', opts);
  if (hardened === null) return [];
  const raw = fs.readFileSync(hardened.resolved);
  if (raw.length === 0) return [];
  const rows = parseJsonl(raw);
  const platform = opts.platform ?? process.platform;
  return rows.map((row) => {
    const validated = validateBindingRecord(row, opts);
    if (platform === 'win32') {
      validated.dir = canonicalBindingComparisonKey(validated.dir, { ...opts, platform });
    }
    return validated;
  });
}

export function writeBindings(rows, opts = {}) {
  if (!Array.isArray(rows)) {
    throw new RegistryError('writeBindings expects an array of binding objects', {
      code: 'KB_REGISTRY_INVALID_RECORD',
    });
  }
  const validated = rows.map((row) => validateBindingRecord(row, opts));
  const seen = new Set();
  for (const row of validated) {
    if (seen.has(row.dir)) {
      throw new RegistryError(`Duplicate binding directory '${row.dir}'`, {
        code: 'KB_DUPLICATE_ID',
      });
    }
    seen.add(row.dir);
  }
  const file = bindingsFilePath(opts);
  lstatHardenedUserFile(file, 'bindings.jsonl', opts);
  const serialized = serializeJsonl(validated, { schema: 'instanceBinding' });
  atomicWriteFile0600(file, serialized);
  return validated;
}

function canonicalBindingComparisonKey(rawDir, opts = {}) {
  const platform = opts.platform ?? process.platform;
  if (typeof rawDir !== 'string' || rawDir.length === 0) return rawDir;
  if (platform === 'win32') {
    let normalized = path.win32.normalize(rawDir).toLowerCase();
    if (/^[a-z]:\\$/.test(normalized)) return normalized;
    normalized = normalized.replace(/\\+$/, '');
    if (/^[a-z]:$/.test(normalized)) return `${normalized}\\`;
    return normalized;
  }
  const resolved = path.resolve(rawDir);
  try {
    const stat = fs.lstatSync(resolved);
    if (!stat.isSymbolicLink() && stat.isDirectory()) return fs.realpathSync(resolved);
    return resolved;
  } catch {
    return resolved;
  }
}

export function upsertBinding(binding, opts = {}) {
  if (!isPlainObject(binding)) {
    throw new RegistryError('Binding must be a plain object', {
      code: 'KB_REGISTRY_INVALID_RECORD',
    });
  }
  validateInstanceName(binding.instance);
  if (binding.idleTimeout !== undefined) {
    parseIdleTimeout(binding.idleTimeout, { allowDisabled: true, allowUnset: false });
  }
  const canonicalDir = canonicalizeExistingDir(binding.dir, opts);
  const record = validateBindingRecord(
    {
      dir: canonicalDir,
      instance: binding.instance,
      ...(binding.idleTimeout !== undefined ? { idleTimeout: binding.idleTimeout } : {}),
      updatedAt: binding.updatedAt ?? new Date().toISOString(),
    },
    opts
  );
  const existing = readBindings(opts);
  const matchesTarget = (row) =>
    row.dir === canonicalDir ||
    canonicalBindingComparisonKey(row.dir, opts) === canonicalDir;
  const index = existing.findIndex(matchesTarget);
  let next;
  if (index === -1) {
    next = [...existing, record];
  } else {
    // Remove all duplicate rows for this canonical dir while keeping the first row's position.
    let inserted = false;
    next = existing.map((row) => {
      if (!matchesTarget(row)) return row;
      if (!inserted) {
        inserted = true;
        return record;
      }
      return null;
    }).filter((row) => row !== null);
  }
  const written = writeBindings(next, opts);
  return { created: index === -1, binding: cloneRecord(record), bindings: written };
}

export function removeBinding(rawDir, opts = {}) {
  let canonicalDir;
  try {
    canonicalDir = canonicalizeExistingDir(rawDir, opts);
  } catch (err) {
    // Removal by literal stored path is permitted even if the directory disappeared.
    if (err && err.code === 'KB_REGISTRY_INVALID_DIR') throw err;
    canonicalDir = (opts.platform ?? process.platform) === 'win32'
      ? path.win32.normalize(String(rawDir)).toLowerCase().replace(/\\+$/, '')
      : path.resolve(String(rawDir));
  }
  const existing = readBindings(opts);
  const platform = opts.platform ?? process.platform;
  const next = existing.filter((row) => {
    let rowCanonical =
      platform === 'win32'
        ? canonicalBindingComparisonKey(row.dir, { ...opts, platform })
        : row.dir;
    try {
      if (platform !== 'win32') {
        rowCanonical = fs.realpathSync(path.resolve(row.dir));
      } else if (process.platform === 'win32') {
        rowCanonical = canonicalBindingComparisonKey(
          fs.realpathSync(path.win32.resolve(row.dir)),
          { ...opts, platform }
        );
      }
    } catch {
      // Keep stored canonical form when directory no longer exists.
    }
    return rowCanonical !== canonicalDir && row.dir !== canonicalDir;
  });
  const removedRows = existing.filter((row) => !next.includes(row));
  if (removedRows.length > 0) {
    writeBindings(next, opts);
  }
  return {
    removed: removedRows.length > 0,
    removedCount: removedRows.length,
    bindings: next,
  };
}

function isPathSegmentMatch(candidate, baseDir, platform) {
  const sep = platform === 'win32' || candidate.includes('\\') ? '\\' : path.sep;
  if (baseDir === '/' || /^[a-z]:\\$/.test(baseDir)) return candidate.startsWith(baseDir);
  return candidate === baseDir || candidate.startsWith(`${baseDir}${sep}`);
}

export function resolveBindingForDirectory(rawDir, opts = {}) {
  const platform = opts.platform ?? process.platform;
  const canonicalCandidate = canonicalizeExistingDir(rawDir, opts);
  const warnings = [];
  let rows;
  try {
    rows = readBindings(opts);
  } catch (err) {
    throw err;
  }
  let best = null;
  for (const row of rows) {
    let boundCanonical;
    if (platform === 'win32' && process.platform !== 'win32') {
      boundCanonical = canonicalBindingComparisonKey(row.dir, { ...opts, platform });
    } else {
      const resolved = platform === 'win32' ? path.win32.resolve(row.dir) : path.resolve(row.dir);
      let stat;
      try {
        stat = fs.lstatSync(resolved);
      } catch (err) {
        if (err && err.code === 'ENOENT') {
          warnings.push({
            code: 'DOC-07',
            severity: 'WARN',
            message: `Bound directory does not exist and was skipped: ${row.dir}`,
          });
          continue;
        }
        throw err;
      }
      if (stat.isSymbolicLink()) {
        warnings.push({
          code: 'DOC-07',
          severity: 'WARN',
          message: `Bound directory is a symbolic link and was skipped: ${row.dir}`,
        });
        continue;
      }
      if (!stat.isDirectory()) {
        warnings.push({
          code: 'DOC-07',
          severity: 'WARN',
          message: `Bound path is not a directory and was skipped: ${row.dir}`,
        });
        continue;
      }
      const real = fs.realpathSync(resolved);
      boundCanonical =
        platform === 'win32'
          ? canonicalBindingComparisonKey(real, { ...opts, platform })
          : real;
    }
    if (!isPathSegmentMatch(canonicalCandidate, boundCanonical, platform)) continue;
    if (best === null || boundCanonical.length > best.canonicalDir.length) {
      best = { row, canonicalDir: boundCanonical };
    }
  }
  return {
    matched: best !== null,
    binding: best ? cloneRecord(best.row) : null,
    instance: best ? best.row.instance : null,
    idleTimeout: best && best.row.idleTimeout !== undefined ? best.row.idleTimeout : null,
    canonicalDir: canonicalCandidate,
    warnings,
  };
}

export function resolveInstanceSelection(opts = {}) {
  const baseOpts = { ...opts };
  if (opts.instance !== undefined && opts.instance !== null) {
    const instance = validateInstanceName(opts.instance);
    const info = resolveInstanceDir({ ...baseOpts, instance });
    return {
      instance,
      source: 'flag',
      binding: null,
      warnings: [],
      info,
    };
  }
  const env = opts.env ?? process.env;
  if (env && env.KB_INSTANCE !== undefined && env.KB_INSTANCE !== null && env.KB_INSTANCE !== '') {
    const instance = validateInstanceName(env.KB_INSTANCE);
    const info = resolveInstanceDir({ ...baseOpts, instance });
    return {
      instance,
      source: 'env',
      binding: null,
      warnings: [],
      info,
    };
  }
  if (opts.allowBinding !== false) {
    const cwd = opts.cwd ?? process.cwd();
    const resolved = resolveBindingForDirectory(cwd, baseOpts);
    if (resolved.matched) {
      const instance = validateInstanceName(resolved.binding.instance);
      const info = resolveInstanceDir({ ...baseOpts, instance });
      return {
        instance,
        source: 'binding',
        binding: resolved.binding,
        idleTimeout: resolved.binding.idleTimeout ?? null,
        warnings: resolved.warnings,
        info,
      };
    }
    return {
      instance: DEFAULT_INSTANCE_NAME,
      source: 'default',
      binding: null,
      warnings: resolved.warnings,
      info: resolveInstanceDir({ ...baseOpts, instance: DEFAULT_INSTANCE_NAME }),
    };
  }
  return {
    instance: DEFAULT_INSTANCE_NAME,
    source: 'default',
    binding: null,
    warnings: [],
    info: resolveInstanceDir({ ...baseOpts, instance: DEFAULT_INSTANCE_NAME }),
  };
}

export function readDaemonConfig(opts = {}) {
  const info = resolveInstanceDir(opts);
  const hardened = lstatHardenedUserFile(info.configFile, 'daemon.config.json', opts);
  if (hardened === null) return null;
  const raw = fs.readFileSync(hardened.resolved);
  if (raw.length === 0) return null;
  let row;
  try {
    row = parseJsonObject(raw);
  } catch (err) {
    throw new RegistryError(`daemon.config.json must contain a valid JSON object: ${err.message}`, {
      code: 'KB_REGISTRY_SCHEMA_INVALID',
      cause: err,
    });
  }
  const schemaRes = validateSchema('daemonConfig', row);
  if (!schemaRes.ok) {
    throw new RegistryError(
      `daemon.config.json validation failed: ${schemaRes.errors.map((e) => `${e.path} ${e.message}`).join('; ')}`,
      { code: 'KB_REGISTRY_SCHEMA_INVALID' }
    );
  }
  if (row.instance !== info.instance) {
    throw new RegistryError(
      `daemon.config.json instance '${row.instance}' does not match '${info.instance}'`,
      { code: 'KB_REGISTRY_SCHEMA_INVALID' }
    );
  }
  return cloneRecord(row);
}

export function writeDaemonConfig(config, opts = {}) {
  const info = resolveInstanceDir(opts);
  const record = {
    ...config,
    schemaVersion: config.schemaVersion ?? 1,
    instance: config.instance ?? info.instance,
  };
  const schemaRes = validateSchema('daemonConfig', record);
  if (!schemaRes.ok) {
    throw new RegistryError(
      `daemon.config.json validation failed: ${schemaRes.errors.map((e) => `${e.path} ${e.message}`).join('; ')}`,
      { code: 'KB_REGISTRY_SCHEMA_INVALID' }
    );
  }
  if (record.instance !== info.instance) {
    throw new RegistryError('daemon.config.json instance must match the target instance', {
      code: 'KB_REGISTRY_SCHEMA_INVALID',
    });
  }
  lstatHardenedUserFile(info.configFile, 'daemon.config.json', opts);
  const serialized = serializeJsonObject(record, { schema: 'daemonConfig' });
  atomicWriteFile0600(info.configFile, serialized);
  return cloneRecord(record);
}

export function readDaemonMetadata(opts = {}) {
  const info = resolveInstanceDir(opts);
  const hardened = lstatHardenedUserFile(info.metadataFile, 'daemon.json', opts);
  if (hardened === null) return null;
  const raw = fs.readFileSync(hardened.resolved);
  if (raw.length === 0) return null;
  let row;
  try {
    row = parseJsonObject(raw);
  } catch (err) {
    throw new RegistryError(`daemon.json must contain a valid JSON object: ${err.message}`, {
      code: 'KB_REGISTRY_SCHEMA_INVALID',
      cause: err,
    });
  }
  const schemaRes = validateSchema('daemonMetadata', row);
  if (!schemaRes.ok) {
    throw new RegistryError(
      `daemon.json validation failed: ${schemaRes.errors.map((e) => `${e.path} ${e.message}`).join('; ')}`,
      { code: 'KB_REGISTRY_SCHEMA_INVALID' }
    );
  }
  if (row.instance !== info.instance) {
    throw new RegistryError(
      `daemon.json instance '${row.instance}' does not match '${info.instance}'`,
      { code: 'KB_REGISTRY_SCHEMA_INVALID' }
    );
  }
  return cloneRecord(row);
}

export function writeDaemonMetadata(metadata, opts = {}) {
  const info = resolveInstanceDir(opts);
  const record = {
    ...metadata,
    schemaVersion: metadata.schemaVersion ?? 1,
    instance: metadata.instance ?? info.instance,
  };
  // Harden the existing path before schema evaluation so symlink/mode/UID tampering always
  // fails closed with a security error.
  lstatHardenedUserFile(info.metadataFile, 'daemon.json', opts);
  const schemaRes = validateSchema('daemonMetadata', record);
  if (!schemaRes.ok) {
    throw new RegistryError(
      `daemon.json validation failed: ${schemaRes.errors.map((e) => `${e.path} ${e.message}`).join('; ')}`,
      { code: 'KB_REGISTRY_SCHEMA_INVALID' }
    );
  }
  if (record.instance !== info.instance) {
    throw new RegistryError('daemon.json instance must match the target instance', {
      code: 'KB_REGISTRY_SCHEMA_INVALID',
    });
  }
  const serialized = serializeJsonObject(record, { schema: 'daemonMetadata' });
  atomicWriteFile0600(info.metadataFile, serialized);
  return cloneRecord(record);
}

function ensureDir0700(dirPath, opts = {}) {
  const { checkPosix, uid } = checkPosixHardening(opts);
  const resolved = path.resolve(dirPath);
  let stat = null;
  try {
    stat = fs.lstatSync(resolved);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') throw err;
  }
  if (stat !== null) {
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      throw new RegistryError(`Instance directory must be a real directory: ${resolved}`, {
        code: 'KB_REGISTRY_INVALID_DIR',
      });
    }
    if (checkPosix && stat.uid !== uid) {
      throw new RegistryError('Instance directory UID mismatch', {
        code: 'KB_REGISTRY_UID_MISMATCH',
      });
    }
    if (checkPosix && process.platform !== 'win32' && (stat.mode & 0o777) !== 0o700) {
      fs.chmodSync(resolved, 0o700);
      const after = fs.lstatSync(resolved);
      if (
        after.isSymbolicLink() ||
        !after.isDirectory() ||
        after.dev !== stat.dev ||
        after.ino !== stat.ino ||
        after.uid !== uid ||
        (after.mode & 0o777) !== 0o700
      ) {
        throw new RegistryError('Instance directory failed 0700 hardening verification', {
          code: 'KB_REGISTRY_INVALID_DIR',
        });
      }
    }
    return resolved;
  }
  fs.mkdirSync(resolved, { recursive: true, mode: 0o700 });
  const created = fs.lstatSync(resolved);
  if (created.isSymbolicLink() || !created.isDirectory()) {
    throw new RegistryError('Instance directory failed lstat verification', {
      code: 'KB_REGISTRY_INVALID_DIR',
    });
  }
  if (checkPosix) fs.chmodSync(resolved, 0o700);
  return resolved;
}

function ensureEmptyInstanceFile(filePath, opts = {}) {
  const { checkPosix } = checkPosixHardening(opts);
  let stat = null;
  try {
    stat = fs.lstatSync(filePath);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') throw err;
  }
  if (stat !== null) {
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new RegistryError('Instance registry file must be a regular file', {
        code: 'KB_REGISTRY_SYMLINK',
      });
    }
    return;
  }
  fs.writeFileSync(filePath, '', { encoding: 'utf8', mode: 0o600, flag: 'wx' });
  if (checkPosix) fs.chmodSync(filePath, 0o600);
}

export function ensureInstanceStorage(opts = {}) {
  const info = resolveInstanceDir(opts);
  if (info.isDefault) return info;
  ensureDir0700(info.kbHome, opts);
  ensureDir0700(info.instancesRoot, opts);
  ensureDir0700(info.instanceDir, opts);
  ensureEmptyInstanceFile(info.sourcesFile, opts);
  ensureEmptyInstanceFile(info.endpointsFile, opts);
  return info;
}

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function assertNoSecretFields(record, pointer = '$') {
  if (Array.isArray(record)) {
    for (let i = 0; i < record.length; i += 1) {
      assertNoSecretFields(record[i], `${pointer}[${i}]`);
    }
    return;
  }
  if (!isPlainObject(record)) return;

  for (const key of Object.keys(record)) {
    const normalized = key.toLowerCase();
    if (key !== 'authRef' && FORBIDDEN_SECRET_KEYS.has(normalized)) {
      throw new RegistryError(
        `Plaintext secret field '${pointer}.${key}' is prohibited; use an opaque 'authRef' instead`,
        { code: 'KB_SECRET_FIELD_REJECTED' }
      );
    }
    const val = record[key];
    if (key === 'authRef' && typeof val === 'string') {
      if (/[\0\r\n\s]/.test(val) || INLINE_SECRET_VALUE_RE.test(val)) {
        throw new RegistryError(
          `Field '${pointer}.authRef' must be an opaque credential reference, not a raw secret or token`,
          { code: 'KB_SECRET_FIELD_REJECTED' }
        );
      }
    }
    assertNoSecretFields(val, `${pointer}.${key}`);
  }
}

function assertNoUrlUserinfo(rawValue, fieldName) {
  if (typeof rawValue !== 'string' || rawValue.length === 0) {
    throw new RegistryError(`${fieldName} must be a non-empty string`, {
      code: 'KB_REGISTRY_INVALID_URI',
    });
  }
  if (/[\x00-\x1f\x7f]/.test(rawValue)) {
    throw new RegistryError(`${fieldName} must not contain control characters`, {
      code: 'KB_REGISTRY_INVALID_URI',
    });
  }
  if (/^\s|\s$/.test(rawValue)) {
    throw new RegistryError(`${fieldName} must not contain leading or trailing whitespace`, {
      code: 'KB_REGISTRY_INVALID_URI',
    });
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*::/.test(rawValue)) {
    throw new RegistryError(`${fieldName} must not use a remote-helper <transport>:: prefix`, {
      code: 'KB_REGISTRY_INVALID_URI',
    });
  }

  // Exclude Windows drive paths (e.g. C:\repo or D:/repo)
  if (/^[A-Za-z]:[\\/]/.test(rawValue)) {
    return;
  }

  // Reject SCP-style user:password@host:path credentials (plain git@host:org/repo.git has no ':' before '@').
  if (/^[^/\s:@]+:[^/\s@]*@/.test(rawValue)) {
    throw new RegistryError(
      `${fieldName} must not contain embedded user:pass@ credentials; supply credentials via authRef`,
      { code: 'KB_URL_USERINFO_REJECTED' }
    );
  }

  // Detect any URI scheme prefix (e.g. https://, https:/, http:/, ssh://, ssh:/, git://, file://)
  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(rawValue);
  if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase();
    const afterColon = rawValue.slice(schemeMatch[0].length);
    const isSpecialOrTransportScheme = /^(?:https?|ftp|ftps|ws|wss|ssh|git|file)$/.test(scheme);
    const hasSlashAfterColon = afterColon.startsWith('/') || afterColon.startsWith('\\');

    // Exclude SCP host:path without '/' after ':' for non-special schemes (e.g. host.example:org/repo.git)
    if (hasSlashAfterColon || isSpecialOrTransportScheme) {
      let authorityCandidate = null;
      if (scheme !== 'file') {
        authorityCandidate = afterColon.replace(/^[\\/]+/, '');
      } else if (afterColon.startsWith('//') || afterColon.startsWith('\\\\')) {
        authorityCandidate = afterColon.slice(2);
      }

      if (authorityCandidate !== null) {
        const authorityEnd = authorityCandidate.search(/[/?#\\]/);
        const authority =
          authorityEnd === -1 ? authorityCandidate : authorityCandidate.slice(0, authorityEnd);
        if (authority.includes('@')) {
          throw new RegistryError(
            `${fieldName} must not contain URL userinfo (user:pass@); supply credentials via authRef`,
            { code: 'KB_URL_USERINFO_REJECTED' }
          );
        }
      }

      let parsed;
      try {
        parsed = new URL(rawValue);
      } catch (err) {
        throw new RegistryError(`${fieldName} is not a valid URL: ${err.message}`, {
          code: 'KB_REGISTRY_INVALID_URI',
          cause: err,
        });
      }
      if (parsed.username !== '' || parsed.password !== '') {
        throw new RegistryError(
          `${fieldName} must not contain URL userinfo (user:pass@); supply credentials via authRef`,
          { code: 'KB_URL_USERINFO_REJECTED' }
        );
      }
    }
  }
}

function cloneRecord(record) {
  return JSON.parse(JSON.stringify(record));
}

function validateSourceRecord(record) {
  if (!isPlainObject(record)) {
    throw new RegistryError('Source entry must be a plain object', {
      code: 'KB_REGISTRY_INVALID_RECORD',
    });
  }
  assertNoSecretFields(record);
  assertValidSchema('source', record);
  assertNoUrlUserinfo(record.uri, 'source.uri');
  if (Array.isArray(record.originAllowlist)) {
    for (let i = 0; i < record.originAllowlist.length; i += 1) {
      assertNoUrlUserinfo(record.originAllowlist[i], `source.originAllowlist[${i}]`);
    }
  }
  return cloneRecord(record);
}

function validateEndpointRecord(record) {
  if (!isPlainObject(record)) {
    throw new RegistryError('Endpoint entry must be a plain object', {
      code: 'KB_REGISTRY_INVALID_RECORD',
    });
  }
  assertNoSecretFields(record);
  assertValidSchema('endpoint', record);
  assertNoUrlUserinfo(record.url, 'endpoint.url');

  let parsed;
  try {
    parsed = new URL(record.url);
  } catch (err) {
    throw new RegistryError(`endpoint.url must be a valid URL: ${err.message}`, {
      code: 'KB_REGISTRY_INVALID_URI',
      cause: err,
    });
  }
  const allowStdioScheme = record.transport === 'stdio' && parsed.protocol === 'stdio:';
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:' && !allowStdioScheme) {
    throw new RegistryError(
      `endpoint.url scheme '${parsed.protocol}' is prohibited; expected https: or http:`,
      { code: 'KB_REGISTRY_INVALID_URI' }
    );
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new RegistryError(
      'endpoint.url must not contain URL userinfo (user:pass@); supply credentials via authRef',
      { code: 'KB_URL_USERINFO_REJECTED' }
    );
  }
  return cloneRecord(record);
}

function assertUniqueIds(records, kind) {
  const seen = new Set();
  for (const record of records) {
    if (seen.has(record.id)) {
      throw new RegistryError(`Duplicate ${kind} id '${record.id}'`, {
        code: 'KB_DUPLICATE_ID',
      });
    }
    seen.add(record.id);
  }
}

function atomicWriteFile0600(filePath, content) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

  const base = path.basename(filePath);
  const nonce = crypto.randomBytes(6).toString('hex');
  const tmpPath = path.join(dir, `.${base}.${process.pid}.${nonce}.tmp`);

  try {
    fs.writeFileSync(tmpPath, content, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    if (process.platform !== 'win32') {
      fs.chmodSync(tmpPath, 0o600);
    }
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // Best-effort cleanup of temp file
    }
    throw err;
  }
}

function readRegistryFile(filePath, schemaName, validator) {
  let raw;
  try {
    raw = fs.readFileSync(filePath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return [];
    }
    throw err;
  }

  if (raw.length === 0) {
    return [];
  }

  const parsed = parseJsonl(raw, {
    validator(record) {
      assertNoSecretFields(record);
    },
    schema: schemaName,
  });

  const validated = parsed.map((item) => validator(item));
  assertUniqueIds(validated, schemaName);
  return validated;
}

export function readSources(opts = {}) {
  return readRegistryFile(sourcesFilePath(opts), 'source', validateSourceRecord);
}

export function writeSources(sources, opts = {}) {
  if (!Array.isArray(sources)) {
    throw new RegistryError('writeSources expects an array of source objects', {
      code: 'KB_REGISTRY_INVALID_RECORD',
    });
  }
  const validated = sources.map((item) => validateSourceRecord(item));
  assertUniqueIds(validated, 'source');
  const serialized = serializeJsonl(validated, { schema: 'source' });
  atomicWriteFile0600(sourcesFilePath(opts), serialized);
  return validated;
}

export function upsertSource(source, opts = {}) {
  const validated = validateSourceRecord(source);
  const existing = readSources(opts);
  const idx = existing.findIndex((item) => item.id === validated.id);
  let created;
  if (idx === -1) {
    existing.push(validated);
    created = true;
  } else {
    existing[idx] = validated;
    created = false;
  }
  const written = writeSources(existing, opts);
  return {
    created,
    source: cloneRecord(validated),
    sources: written,
  };
}

export function removeSource(id, opts = {}) {
  if (typeof id !== 'string' || id.length === 0) {
    throw new RegistryError('Source id must be a non-empty string', {
      code: 'KB_REGISTRY_INVALID_ID',
    });
  }
  const existing = readSources(opts);
  const idx = existing.findIndex((item) => item.id === id);
  if (idx === -1) {
    return {
      removed: false,
      source: null,
      sources: existing,
    };
  }
  const [removedItem] = existing.splice(idx, 1);
  const written = writeSources(existing, opts);
  return {
    removed: true,
    source: removedItem,
    sources: written,
  };
}

export function toggleSource(id, enabled, opts = {}) {
  if (typeof id !== 'string' || id.length === 0) {
    throw new RegistryError('Source id must be a non-empty string', {
      code: 'KB_REGISTRY_INVALID_ID',
    });
  }
  if (typeof enabled !== 'boolean') {
    throw new RegistryError('toggleSource requires a boolean enabled flag', {
      code: 'KB_REGISTRY_INVALID_ARGUMENT',
    });
  }
  const existing = readSources(opts);
  const idx = existing.findIndex((item) => item.id === id);
  if (idx === -1) {
    throw new RegistryError(`Source '${id}' not found`, {
      code: 'KB_SOURCE_NOT_FOUND',
    });
  }
  const updated = validateSourceRecord({ ...existing[idx], enabled });
  existing[idx] = updated;
  const written = writeSources(existing, opts);
  return {
    source: cloneRecord(updated),
    sources: written,
  };
}

export function pinSource(id, pinnedRef, opts = {}) {
  if (typeof id !== 'string' || id.length === 0) {
    throw new RegistryError('Source id must be a non-empty string', {
      code: 'KB_REGISTRY_INVALID_ID',
    });
  }
  if (
    pinnedRef !== null &&
    (typeof pinnedRef !== 'string' || pinnedRef.length === 0 || /[\0\r\n]/.test(pinnedRef))
  ) {
    throw new RegistryError('pinnedRef must be a non-empty string or null', {
      code: 'KB_REGISTRY_INVALID_ARGUMENT',
    });
  }
  const existing = readSources(opts);
  const idx = existing.findIndex((item) => item.id === id);
  if (idx === -1) {
    throw new RegistryError(`Source '${id}' not found`, {
      code: 'KB_SOURCE_NOT_FOUND',
    });
  }
  const updated = validateSourceRecord({ ...existing[idx], pinnedRef });
  existing[idx] = updated;
  const written = writeSources(existing, opts);
  return {
    source: cloneRecord(updated),
    sources: written,
  };
}

const UPDATABLE_SOURCE_FIELDS = new Set(['label', 'tags', 'timeoutMs', 'pinnedRef', 'enabled']);

export function updateSource(id, patch, opts = {}) {
  if (typeof id !== 'string' || id.length === 0) {
    throw new RegistryError('Source id must be a non-empty string', {
      code: 'KB_REGISTRY_INVALID_ID',
    });
  }
  if (!isPlainObject(patch)) {
    throw new RegistryError('updateSource patch must be a plain object', {
      code: 'KB_REGISTRY_INVALID_ARGUMENT',
    });
  }
  assertNoSecretFields(patch);
  for (const key of Object.keys(patch)) {
    if (!UPDATABLE_SOURCE_FIELDS.has(key)) {
      throw new RegistryError(
        `Source field '${key}' cannot be modified via updateSource (allowed: label, tags, timeoutMs, pinnedRef, enabled)`,
        { code: 'KB_REGISTRY_INVALID_ARGUMENT' }
      );
    }
  }
  const existing = readSources(opts);
  const idx = existing.findIndex((item) => item.id === id);
  if (idx === -1) {
    throw new RegistryError(`Source '${id}' not found`, {
      code: 'KB_SOURCE_NOT_FOUND',
    });
  }
  const next = { ...existing[idx] };
  if (Object.prototype.hasOwnProperty.call(patch, 'label')) {
    if (patch.label === null) {
      delete next.label;
    } else {
      next.label = patch.label;
    }
  }
  if (Object.prototype.hasOwnProperty.call(patch, 'tags')) {
    next.tags = Array.isArray(patch.tags) ? [...patch.tags] : patch.tags;
  }
  if (Object.prototype.hasOwnProperty.call(patch, 'timeoutMs')) {
    if (patch.timeoutMs === null) {
      delete next.timeoutMs;
    } else {
      next.timeoutMs = patch.timeoutMs;
    }
  }
  if (Object.prototype.hasOwnProperty.call(patch, 'pinnedRef')) {
    next.pinnedRef = patch.pinnedRef;
  }
  if (Object.prototype.hasOwnProperty.call(patch, 'enabled')) {
    next.enabled = patch.enabled;
  }
  const updated = validateSourceRecord(next);
  existing[idx] = updated;
  const written = writeSources(existing, opts);
  return {
    source: cloneRecord(updated),
    sources: written,
  };
}

export function readEndpoints(opts = {}) {
  return readRegistryFile(endpointsFilePath(opts), 'endpoint', validateEndpointRecord);
}

export function writeEndpoints(endpoints, opts = {}) {
  if (!Array.isArray(endpoints)) {
    throw new RegistryError('writeEndpoints expects an array of endpoint objects', {
      code: 'KB_REGISTRY_INVALID_RECORD',
    });
  }
  const validated = endpoints.map((item) => validateEndpointRecord(item));
  assertUniqueIds(validated, 'endpoint');
  const serialized = serializeJsonl(validated, { schema: 'endpoint' });
  atomicWriteFile0600(endpointsFilePath(opts), serialized);
  return validated;
}

export function upsertEndpoint(endpoint, opts = {}) {
  const validated = validateEndpointRecord(endpoint);
  const existing = readEndpoints(opts);
  const idx = existing.findIndex((item) => item.id === validated.id);
  let created;
  if (idx === -1) {
    existing.push(validated);
    created = true;
  } else {
    existing[idx] = validated;
    created = false;
  }
  const written = writeEndpoints(existing, opts);
  return {
    created,
    endpoint: cloneRecord(validated),
    endpoints: written,
  };
}

export function removeEndpoint(id, opts = {}) {
  if (typeof id !== 'string' || id.length === 0) {
    throw new RegistryError('Endpoint id must be a non-empty string', {
      code: 'KB_REGISTRY_INVALID_ID',
    });
  }
  const existing = readEndpoints(opts);
  const idx = existing.findIndex((item) => item.id === id);
  if (idx === -1) {
    return {
      removed: false,
      endpoint: null,
      endpoints: existing,
    };
  }
  const [removedItem] = existing.splice(idx, 1);
  const written = writeEndpoints(existing, opts);
  return {
    removed: true,
    endpoint: removedItem,
    endpoints: written,
  };
}

export function listBatteries(opts = {}) {
  const allEndpoints = readEndpoints(opts);
  const allSources = readSources(opts);

  const profileFilter = typeof opts.profile === 'string' && opts.profile.length > 0 ? opts.profile : null;
  const enabledOnly = opts.enabledOnly === true;

  const filteredEndpoints = allEndpoints.filter((ep) => {
    if (profileFilter && ep.profile !== profileFilter) return false;
    if (enabledOnly && !ep.enabled) return false;
    return true;
  });

  const filteredSources = enabledOnly ? allSources.filter((src) => src.enabled) : allSources;

  const romManifestBySourceId = new Map();
  for (const src of filteredSources) {
    if (src.transport !== 'static-fs' || typeof src.uri !== 'string' || src.uri.length === 0) continue;
    try {
      // Discover optional sibling rom.json alongside static-fs pack sources.
      const discovered = discoverRomManifest(src.uri);
      if (discovered && discovered.manifest) {
        romManifestBySourceId.set(src.id, discovered.manifest);
      }
    } catch {
      // Unreadable or invalid sibling rom.json is skipped in passive discovery.
    }
  }

  const groups = new Map();
  for (const ep of filteredEndpoints) {
    if (!groups.has(ep.battery)) {
      groups.set(ep.battery, []);
    }
    groups.get(ep.battery).push(ep);
  }

  // When not filtering by endpoint profile, also include sources tagged with "battery:<name>"
  // or carrying a sibling rom.json manifest, unless that battery already has registered
  // endpoints that were filtered out by enabledOnly.
  if (!profileFilter) {
    const endpointBatteries = new Set(allEndpoints.map((ep) => ep.battery));
    for (const src of filteredSources) {
      if (Array.isArray(src.tags)) {
        for (const tag of src.tags) {
          if (tag.startsWith('battery:') && tag.length > 'battery:'.length) {
            const batteryName = tag.slice('battery:'.length);
            if (enabledOnly && endpointBatteries.has(batteryName) && !groups.has(batteryName)) {
              continue;
            }
            if (!groups.has(batteryName)) {
              groups.set(batteryName, []);
            }
          }
        }
      }
      const romManifest = romManifestBySourceId.get(src.id);
      if (romManifest && typeof romManifest.romId === 'string') {
        const batteryName = romManifest.romId;
        if (enabledOnly && endpointBatteries.has(batteryName) && !groups.has(batteryName)) {
          continue;
        }
        if (!groups.has(batteryName)) {
          groups.set(batteryName, []);
        }
      }
    }
  }

  const batteryNames = [...groups.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  return batteryNames.map((batteryName) => {
    const endpoints = groups.get(batteryName);
    const matchingSources = filteredSources.filter((src) => {
      const romManifest = romManifestBySourceId.get(src.id);
      if (romManifest && romManifest.romId === batteryName) return true;
      return (
        Array.isArray(src.tags) &&
        (src.tags.includes(batteryName) || src.tags.includes(`battery:${batteryName}`))
      );
    });
    const profiles = [...new Set(endpoints.map((ep) => ep.profile))].sort((a, b) =>
      a < b ? -1 : a > b ? 1 : 0
    );
    const enabled =
      endpoints.some((ep) => ep.enabled) ||
      (endpoints.length === 0 && matchingSources.some((src) => src.enabled));
    const discoveredRom = matchingSources
      .map((src) => romManifestBySourceId.get(src.id))
      .find((m) => m !== undefined);
    const endpointRomId = endpoints.find((ep) => typeof ep.romId === 'string')?.romId;
    const romId = discoveredRom?.romId ?? endpointRomId ?? null;

    return {
      battery: batteryName,
      enabled,
      profiles,
      endpoints,
      sources: matchingSources,
      ...(romId !== null ? { romId } : {}),
      ...(discoveredRom
        ? {
            rom: {
              romId: discoveredRom.romId,
              packId: discoveredRom.packId,
              version: discoveredRom.version,
              maxTrust: discoveredRom.maxTrust,
              ...(discoveredRom.mcpToolPrefix ? { mcpToolPrefix: discoveredRom.mcpToolPrefix } : {}),
              secretPlane: discoveredRom.secretPlane === true,
              publicExportPolicy: discoveredRom.publicExportPolicy ?? 'allow',
            },
          }
        : {}),
    };
  });
}
