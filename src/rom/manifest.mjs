import fs from 'node:fs';
import path from 'node:path';
import { parseJsonObject, serializeJsonObject } from '../core/json.mjs';
import { ROM_MANIFEST_SCHEMA, validateSchema } from '../core/schemas.mjs';

export { ROM_MANIFEST_SCHEMA };

export const ROM_MANIFEST_FILE = 'rom.json';
export const ROM_MANIFEST_MAX_BYTES = 4_096;

export const ROM_PROSE_KEYS = Object.freeze([
  'body',
  'bodyMd',
  'content',
  'description',
  'summary',
  'notes',
  'abstract',
  'excerpt',
  'snippet',
  'text',
  'reason',
]);

const ROM_PROSE_KEY_SET = new Set(ROM_PROSE_KEYS);
const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export class RomManifestError extends Error {
  constructor(message, { code = 'KB_ROM_MANIFEST_INVALID', errors = undefined, cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'RomManifestError';
    this.code = code;
    if (errors !== undefined) this.errors = errors;
  }
}

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function assertNoProtoKeys(value, pointer = '$') {
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertNoProtoKeys(value[i], `${pointer}[${i}]`);
    }
    return;
  }
  if (!isPlainObject(value)) return;
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) {
      throw new RomManifestError(`Prohibited key '${key}' at ${pointer}`, {
        code: 'KB_ROM_MANIFEST_INVALID',
      });
    }
    assertNoProtoKeys(value[key], `${pointer}.${key}`);
  }
}

export function assertNoRomProseKeys(value, pointer = '$') {
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertNoRomProseKeys(value[i], `${pointer}[${i}]`);
    }
    return;
  }
  if (!isPlainObject(value)) return;
  for (const key of Object.keys(value)) {
    const childPath = `${pointer}.${key}`;
    if (ROM_PROSE_KEY_SET.has(key)) {
      throw new RomManifestError(
        `Prose key '${key}' at ${childPath} is prohibited in ROM JSON metadata`,
        { code: 'KB_ROM_MANIFEST_INVALID' }
      );
    }
    assertNoRomProseKeys(value[key], childPath);
  }
}

function deepFreezeClone(value) {
  if (Array.isArray(value)) {
    return Object.freeze(value.map((item) => deepFreezeClone(item)));
  }
  if (isPlainObject(value)) {
    const out = {};
    for (const key of Object.keys(value)) {
      out[key] = deepFreezeClone(value[key]);
    }
    return Object.freeze(out);
  }
  return value;
}

export function parseRomManifest(input) {
  let parsed;
  try {
    parsed = parseJsonObject(input, { maxBytes: ROM_MANIFEST_MAX_BYTES });
  } catch (err) {
    throw new RomManifestError(`rom.json validation failed: ${err.message}`, {
      code: 'KB_ROM_MANIFEST_INVALID',
      cause: err,
    });
  }

  const byteLength = Buffer.isBuffer(input) || input instanceof Uint8Array
    ? input.byteLength
    : Buffer.byteLength(input, 'utf8');

  assertNoProtoKeys(parsed);
  assertNoRomProseKeys(parsed);

  const result = validateSchema('rom', parsed);
  if (!result.ok) {
    const detail = result.errors.map((e) => `${e.path} ${e.message}`).join('; ');
    throw new RomManifestError(`rom.json schema validation failed: ${detail}`, {
      code: 'KB_ROM_MANIFEST_INVALID',
      errors: result.errors,
    });
  }

  return {
    manifest: deepFreezeClone(parsed),
    byteLength,
  };
}

export function serializeRomManifest(manifest) {
  if (!isPlainObject(manifest)) {
    throw new RomManifestError('ROM manifest must be a plain object', {
      code: 'KB_ROM_MANIFEST_INVALID',
    });
  }
  assertNoProtoKeys(manifest);
  assertNoRomProseKeys(manifest);
  const result = validateSchema('rom', manifest);
  if (!result.ok) {
    const detail = result.errors.map((e) => `${e.path} ${e.message}`).join('; ');
    throw new RomManifestError(`ROM manifest schema validation failed: ${detail}`, {
      code: 'KB_ROM_MANIFEST_INVALID',
      errors: result.errors,
    });
  }
  try {
    return serializeJsonObject(manifest, { maxBytes: ROM_MANIFEST_MAX_BYTES });
  } catch (err) {
    throw new RomManifestError(
      `Serialized rom.json failed validation: ${err.message}`,
      { code: 'KB_ROM_MANIFEST_INVALID', cause: err }
    );
  }
}

export function loadRomManifest(packDir, opts = {}) {
  const allowMissing = opts.allowMissing === true;
  if (typeof packDir !== 'string' || packDir.trim().length === 0 || packDir.includes('\0')) {
    throw new RomManifestError('packDir must be a non-empty path without null bytes', {
      code: 'KB_ROM_MANIFEST_INVALID',
    });
  }
  const resolvedDir = path.resolve(packDir);
  let dirStat;
  try {
    dirStat = fs.lstatSync(resolvedDir);
  } catch (err) {
    if (allowMissing && err && err.code === 'ENOENT') return null;
    throw new RomManifestError(`Unable to inspect pack directory: ${err.message}`, {
      code: 'KB_ROM_MANIFEST_INVALID',
      cause: err,
    });
  }
  if (dirStat.isSymbolicLink()) {
    throw new RomManifestError('Pack directory must not be a symbolic link', {
      code: 'KB_SYMLINK_REJECTED',
    });
  }
  if (!dirStat.isDirectory()) {
    throw new RomManifestError('Pack path must be a directory', {
      code: 'KB_ROM_MANIFEST_INVALID',
    });
  }

  const manifestPath = path.join(resolvedDir, ROM_MANIFEST_FILE);
  let fileStat;
  try {
    fileStat = fs.lstatSync(manifestPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      if (allowMissing) return null;
      throw new RomManifestError(`Missing sibling ${ROM_MANIFEST_FILE} in ${resolvedDir}`, {
        code: 'KB_ROM_MANIFEST_NOT_FOUND',
        cause: err,
      });
    }
    throw new RomManifestError(`Unable to inspect ${ROM_MANIFEST_FILE}: ${err.message}`, {
      code: 'KB_ROM_MANIFEST_INVALID',
      cause: err,
    });
  }

  if (fileStat.isSymbolicLink()) {
    throw new RomManifestError(`${ROM_MANIFEST_FILE} must not be a symbolic link`, {
      code: 'KB_SYMLINK_REJECTED',
    });
  }
  if (!fileStat.isFile()) {
    throw new RomManifestError(`${ROM_MANIFEST_FILE} must be a regular file`, {
      code: 'KB_ROM_MANIFEST_INVALID',
    });
  }
  if (fileStat.size > ROM_MANIFEST_MAX_BYTES) {
    throw new RomManifestError(
      `${ROM_MANIFEST_FILE} exceeds maximum size of ${ROM_MANIFEST_MAX_BYTES} bytes (got ${fileStat.size} bytes)`,
      { code: 'KB_ROM_MANIFEST_INVALID' }
    );
  }

  const raw = fs.readFileSync(manifestPath);
  const { manifest, byteLength } = parseRomManifest(raw);
  return Object.freeze({
    path: manifestPath,
    manifest,
    byteLength,
  });
}

export function discoverRomManifest(packDir) {
  return loadRomManifest(packDir, { allowMissing: true });
}
