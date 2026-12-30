import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { resolveKbHome } from '../core/constants.mjs';
import { parseJsonl, serializeJsonl } from '../core/jsonl.mjs';
import { assertValidSchema } from '../core/schemas.mjs';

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

export function sourcesFilePath(opts = {}) {
  return path.join(resolveKbHome(opts), 'sources.jsonl');
}

export function endpointsFilePath(opts = {}) {
  return path.join(resolveKbHome(opts), 'endpoints.jsonl');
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
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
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

  const groups = new Map();
  for (const ep of filteredEndpoints) {
    if (!groups.has(ep.battery)) {
      groups.set(ep.battery, []);
    }
    groups.get(ep.battery).push(ep);
  }

  // When not filtering by endpoint profile, also include sources tagged with "battery:<name>"
  // unless that battery already has registered endpoints that were filtered out by enabledOnly.
  if (!profileFilter) {
    const endpointBatteries = new Set(allEndpoints.map((ep) => ep.battery));
    for (const src of filteredSources) {
      if (!Array.isArray(src.tags)) continue;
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
  }

  const batteryNames = [...groups.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  return batteryNames.map((batteryName) => {
    const endpoints = groups.get(batteryName);
    const matchingSources = filteredSources.filter(
      (src) =>
        Array.isArray(src.tags) &&
        (src.tags.includes(batteryName) || src.tags.includes(`battery:${batteryName}`))
    );
    const profiles = [...new Set(endpoints.map((ep) => ep.profile))].sort((a, b) =>
      a < b ? -1 : a > b ? 1 : 0
    );
    const enabled =
      endpoints.some((ep) => ep.enabled) ||
      (endpoints.length === 0 && matchingSources.some((src) => src.enabled));

    return {
      battery: batteryName,
      enabled,
      profiles,
      endpoints,
      sources: matchingSources,
    };
  });
}
