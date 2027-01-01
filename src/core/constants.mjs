import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';

export const DAEMON_MAX_OLD_SPACE_MB = 128;
export const DAEMON_IDLE_TIMEOUT_MS = 3_600_000;
export const VAULT_AUTO_LOCK_MS = 3_600_000;
export const DAEMON_IDLE_TIMEOUT_MIN_MS = 10_000;
export const DAEMON_IDLE_TIMEOUT_MAX_MS = 86_400_000;
export const DAEMON_METADATA_THROTTLE_MS = 60_000;
export const KB_DAEMON_IDLE_TIMEOUT_ENV = 'KB_DAEMON_IDLE_TIMEOUT';
export const DAEMON_FALLBACK_TIMEOUT_MS = 150;
export const DEFAULT_INSTANCE_NAME = 'default';
export const LEGACY_SOCKET_FILENAME = 'd.sock';
export const E_INVALID_INSTANCE = 'E_INVALID_INSTANCE';
export const E_INVALID_IDLE_TIMEOUT = 'E_INVALID_IDLE_TIMEOUT';
export const E_ALREADY_RUNNING = 'E_ALREADY_RUNNING';
export const KB_WSLENV_TRANSLATION_REJECTED = 'KB_WSLENV_TRANSLATION_REJECTED';
export const POLLER_OFFLINE_TIMEOUT_MS = 2500;
export const LINE1_HEADER_MAX_BYTES = 4096;
export const DISCOVERY_MAX_DEPTH = 3;
export const DISCOVERY_MAX_REPOS = 32;
export const ACL_CACHE_TTL_MS = 300_000;
export const POSIX_SUN_PATH_MAX_BYTES = 104;

export const RELEASE_POINTER_FILE = 'current-release.json';

const INSTANCE_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const INSTANCE_DENYLIST = Object.freeze(
  new Set([
    '__proto__',
    'constructor',
    'prototype',
    'con',
    'prn',
    'aux',
    'nul',
    'com1',
    'com2',
    'com3',
    'com4',
    'com5',
    'com6',
    'com7',
    'com8',
    'com9',
    'lpt1',
    'lpt2',
    'lpt3',
    'lpt4',
    'lpt5',
    'lpt6',
    'lpt7',
    'lpt8',
    'lpt9',
  ])
);

export class InstanceValidationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'InstanceValidationError';
    this.code = E_INVALID_INSTANCE;
  }
}

export class IdleTimeoutError extends Error {
  constructor(message) {
    super(message);
    this.name = 'IdleTimeoutError';
    this.code = E_INVALID_IDLE_TIMEOUT;
  }
}

export class WslEnvTranslationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'WslEnvTranslationError';
    this.code = KB_WSLENV_TRANSLATION_REJECTED;
  }
}

export function validateInstanceName(rawName) {
  if (typeof rawName !== 'string') {
    throw new InstanceValidationError('Instance name must be a string');
  }
  if (!INSTANCE_SLUG_RE.test(rawName)) {
    throw new InstanceValidationError(`Invalid instance name '${rawName}'`);
  }
  if (INSTANCE_DENYLIST.has(rawName.toLowerCase())) {
    throw new InstanceValidationError(`Reserved instance name '${rawName}' is prohibited`);
  }
  return rawName;
}

export function resolveInstanceName(opts = {}) {
  const env = opts.env ?? process.env;
  if (opts.instance !== undefined && opts.instance !== null) {
    return validateInstanceName(opts.instance);
  }
  if (env && env.KB_INSTANCE !== undefined && env.KB_INSTANCE !== null && env.KB_INSTANCE !== '') {
    return validateInstanceName(env.KB_INSTANCE);
  }
  return DEFAULT_INSTANCE_NAME;
}

function normalizeWin32Lower(p) {
  let normalized = path.win32.normalize(p).toLowerCase();
  if (/^[a-z]:\\$/.test(normalized)) return normalized;
  normalized = normalized.replace(/\\+$/, '');
  if (/^[a-z]:$/.test(normalized)) return `${normalized}\\`;
  return normalized;
}

export function canonicalizeKbHome(opts = {}) {
  const platform = opts.platform ?? process.platform;
  const raw = resolveKbHome(opts);

  if (platform === 'win32' || isWindowsAbsolutePath(raw)) {
    if (process.platform === 'win32') {
      let current = path.win32.resolve(raw);
      const tail = [];
      for (;;) {
        try {
          const real = fs.realpathSync(current);
          const joined = tail.length === 0 ? real : path.win32.join(real, ...tail.reverse());
          return normalizeWin32Lower(joined);
        } catch (err) {
          if (!err || (err.code !== 'ENOENT' && err.code !== 'ENOTDIR')) {
            throw err;
          }
          const parent = path.win32.dirname(current);
          if (parent === current) return normalizeWin32Lower(raw);
          tail.push(path.win32.basename(current));
          current = parent;
        }
      }
    }
    return normalizeWin32Lower(raw);
  }

  let current = path.resolve(raw);
  const tail = [];
  for (;;) {
    try {
      const real = fs.realpathSync(current);
      return tail.length === 0 ? real : path.join(real, ...tail.reverse());
    } catch (err) {
      if (!err || (err.code !== 'ENOENT' && err.code !== 'ENOTDIR')) {
        throw err;
      }
      const parent = path.dirname(current);
      if (parent === current) return path.resolve(raw);
      tail.push(path.basename(current));
      current = parent;
    }
  }
}

function joinInstancePath(platform, base, ...segments) {
  if (platform === 'win32' || isWindowsAbsolutePath(base)) {
    return path.win32.join(base, ...segments);
  }
  return path.join(base, ...segments);
}

export function resolveInstanceDir(opts = {}) {
  const platform = opts.platform ?? process.platform;
  const kbHome = resolveKbHome(opts);
  const canonicalKbHome = canonicalizeKbHome(opts);
  const instance = resolveInstanceName(opts);
  const isDefault = instance === DEFAULT_INSTANCE_NAME;
  const instancesRoot = joinInstancePath(platform, kbHome, 'instances');
  const canonicalInstancesRoot = joinInstancePath(platform, canonicalKbHome, 'instances');
  const instanceDir = isDefault
    ? kbHome
    : joinInstancePath(platform, kbHome, 'instances', instance);
  const canonicalInstanceDir = isDefault
    ? canonicalKbHome
    : joinInstancePath(platform, canonicalKbHome, 'instances', instance);

  return Object.freeze({
    platform,
    instance,
    isDefault,
    kbHome,
    canonicalKbHome,
    instancesRoot,
    canonicalInstancesRoot,
    instanceDir,
    canonicalInstanceDir,
    sourcesFile: joinInstancePath(platform, instanceDir, 'sources.jsonl'),
    endpointsFile: joinInstancePath(platform, instanceDir, 'endpoints.jsonl'),
    configFile: joinInstancePath(platform, instanceDir, 'daemon.config.jsonl'),
    metadataFile: joinInstancePath(platform, instanceDir, 'daemon.json'),
    tokenFile: joinInstancePath(platform, instanceDir, 'daemon.token'),
    pidFile: joinInstancePath(platform, instanceDir, 'daemon.pid'),
    mirrorsRoot: joinInstancePath(platform, instanceDir, 'cache', 'mirrors'),
    bindingsFile: joinInstancePath(platform, kbHome, 'bindings.jsonl'),
  });
}

export function computeInstanceHash12(canonicalKbHome, instance, opts = {}) {
  const platform = opts.platform ?? process.platform;
  const safeInstance = validateInstanceName(instance);
  let input = `${canonicalKbHome}\0${safeInstance}`;
  if (platform === 'win32') {
    input += `\0${safeCurrentUsername(opts)}`;
  }
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex').slice(0, 12);
}

export function parseIdleTimeout(input, opts = {}) {
  const allowUnset = opts.allowUnset !== false;
  const allowDisabled = opts.allowDisabled !== false;

  if (typeof input !== 'string') {
    throw new IdleTimeoutError('Idle timeout must be a string');
  }
  if (input === '') {
    if (!allowUnset) {
      throw new IdleTimeoutError('Empty idle timeout is not allowed in this source');
    }
    return Object.freeze({
      unset: true,
      disabled: false,
      idleTimeoutMs: null,
      normalized: null,
    });
  }

  const normalized = input.trim().toLowerCase();
  if (normalized.length === 0) {
    throw new IdleTimeoutError('Blank idle timeout is prohibited');
  }
  if (normalized === '0' || normalized === 'never') {
    if (!allowDisabled) {
      throw new IdleTimeoutError('Disabling the idle timeout is not allowed here');
    }
    return Object.freeze({
      unset: false,
      disabled: true,
      idleTimeoutMs: null,
      normalized,
    });
  }

  const match = /^(\d+)(ms|s|m|h)$/.exec(normalized);
  if (!match) {
    throw new IdleTimeoutError(`Invalid idle timeout '${input}'`);
  }
  if (match[1].length > 12) {
    throw new IdleTimeoutError(`Idle timeout '${input}' is out of range`);
  }
  const amount = Number.parseInt(match[1], 10);
  const unit = match[2];
  const factor =
    unit === 'ms' ? 1 : unit === 's' ? 1_000 : unit === 'm' ? 60_000 : 3_600_000;
  const totalMs = amount * factor;
  if (
    !Number.isSafeInteger(totalMs) ||
    totalMs < DAEMON_IDLE_TIMEOUT_MIN_MS ||
    totalMs > DAEMON_IDLE_TIMEOUT_MAX_MS
  ) {
    throw new IdleTimeoutError(
      `Idle timeout '${input}' must resolve within ${DAEMON_IDLE_TIMEOUT_MIN_MS}..${DAEMON_IDLE_TIMEOUT_MAX_MS} ms`
    );
  }
  return Object.freeze({
    unset: false,
    disabled: false,
    idleTimeoutMs: totalMs,
    normalized,
  });
}

export function resolveIdleTimeoutPrecedence(sources = {}) {
  const ordered = [
    { source: 'cli', value: sources.cli },
    { source: 'env', value: sources.env },
    // Environment source key name is fixed by the locked configuration contract.
    { source: 'config', value: sources.config },
    { source: 'binding', value: sources.binding },
  ];
  for (const entry of ordered) {
    if (entry.value === undefined || entry.value === null) continue;
    if (entry.source === 'env' && entry.value === '') continue;
    const parsed = parseIdleTimeout(entry.value, {
      allowUnset: false,
      allowDisabled: true,
    });
    return Object.freeze({
      source: entry.source,
      idleTimeoutMs: parsed.idleTimeoutMs,
      disabled: parsed.disabled,
      normalized: parsed.normalized,
    });
  }
  const fallback = parseIdleTimeout('60m');
  return Object.freeze({
    source: 'default',
    idleTimeoutMs: fallback.idleTimeoutMs,
    disabled: false,
    normalized: fallback.normalized,
  });
}

export const RELEASE_POINTER_SCHEMA = Object.freeze({
  $id: 'kb://schemas/release-pointer',
  type: 'object',
  additionalProperties: false,
  required: ['schemaVersion', 'version', 'releaseDir', 'sha256', 'activatedAt'],
  properties: Object.freeze({
    schemaVersion: Object.freeze({ type: 'integer', minimum: 1 }),
    version: Object.freeze({ type: 'string', minLength: 1, maxLength: 64 }),
    releaseDir: Object.freeze({ type: 'string', minLength: 1, maxLength: 1024 }),
    sha256: Object.freeze({ type: 'string', pattern: '^[0-9a-f]{64}$' }),
    activatedAt: Object.freeze({ type: 'string', format: 'date-time' }),
    previousVersion: Object.freeze({ type: 'string', minLength: 1, maxLength: 64 }),
    signature: Object.freeze({ type: 'string', minLength: 1, maxLength: 512 }),
  }),
});

export const DAEMON_IPC_METHODS = Object.freeze([
  'health',
  'ping',
  'index.query',
  'index.get',
  'index.reload',
  'ref.check',
  'secret.unlock',
  'secret.get',
  'secret.lock',
  'shutdown',
]);

function assertSafePathString(value, label) {
  if (typeof value !== 'string') {
    throw new TypeError(`${label} must be a string`);
  }
  if (value.includes('\0')) {
    throw new Error(`${label} must not contain null bytes`);
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    throw new Error(`${label} must be a non-empty path`);
  }
  return trimmed;
}

function isWindowsAbsolutePath(p) {
  return /^[A-Za-z]:[\\/]/.test(p) || p.startsWith('\\\\');
}

function findWslEnvTranslatedVar(env) {
  if (!env || typeof env.WSLENV !== 'string' || env.WSLENV.trim().length === 0) {
    return null;
  }
  for (const rawEntry of env.WSLENV.split(':')) {
    const entry = rawEntry.trim();
    if (entry.length === 0) continue;
    const parts = entry.split('/');
    const varName = parts[0].trim();
    const flags = parts.slice(1).join('').toLowerCase();
    if (varName === 'KB_HOME') {
      return 'KB_HOME';
    }
    if (varName === 'HOME' && flags.includes('p')) {
      return 'HOME';
    }
  }
  return null;
}

export function resolveKbHome(opts = {}) {
  const platform = opts.platform ?? process.platform;
  const env = opts.env ?? process.env;

  const wslVar = findWslEnvTranslatedVar(env);
  if (wslVar !== null && env.KB_WSL_PATH_TRANSLATION !== '1') {
    throw new WslEnvTranslationError(
      `WSLENV translation for ${wslVar} is rejected; set KB_WSL_PATH_TRANSLATION=1 to opt in`
    );
  }

  let raw;
  if (opts.home !== undefined && opts.home !== null) {
    raw = assertSafePathString(opts.home, 'KB home (--home)');
  } else if (env && env.KB_HOME !== undefined && env.KB_HOME !== null && env.KB_HOME !== '') {
    raw = assertSafePathString(env.KB_HOME, 'KB_HOME');
  } else {
    const baseHome = opts.homedir !== undefined ? assertSafePathString(opts.homedir, 'homedir') : os.homedir();
    raw = platform === 'win32' || isWindowsAbsolutePath(baseHome)
      ? path.win32.join(baseHome, '.kb')
      : path.join(baseHome, '.kb');
  }

  if (wslVar !== null) {
    const candidate =
      platform === 'win32' || isWindowsAbsolutePath(raw)
        ? path.win32.resolve(raw)
        : path.resolve(raw);
    try {
      return fs.realpathSync.native(candidate);
    } catch {
      throw new WslEnvTranslationError(
        `WSLENV translated path for ${wslVar} must already exist`
      );
    }
  }

  if (platform === 'win32' || isWindowsAbsolutePath(raw)) {
    return path.win32.resolve(raw);
  }
  return path.resolve(raw);
}

function safeCurrentUsername(opts) {
  if (opts.username !== undefined && opts.username !== null) {
    return String(opts.username);
  }
  const env = opts.env ?? process.env;
  if (env?.USERNAME) return String(env.USERNAME);
  if (env?.USER) return String(env.USER);
  try {
    return os.userInfo().username || 'user';
  } catch {
    return 'user';
  }
}

export function resolveDaemonSocketDir(uid, tmpRoot) {
  if (!Number.isInteger(uid) || uid < 0) {
    throw new RangeError(`Invalid POSIX uid for daemon socket: ${String(uid)}`);
  }
  const rawTmpRoot = tmpRoot !== undefined ? assertSafePathString(tmpRoot, 'tmpRoot') : '/tmp';
  const normalizedTmpRoot = path.posix.normalize(rawTmpRoot).replace(/\/+$/, '') || '/';
  return normalizedTmpRoot === '/' ? `/kb-${uid}` : `${normalizedTmpRoot}/kb-${uid}`;
}

export function detectLegacySocketPath(opts = {}) {
  const platform = opts.platform ?? process.platform;
  if (platform === 'win32') {
    // Match the exact v1.0 win32 Named Pipe derivation: non-lowercased v1.0 home
    // (preserving a trailing separator when explicitly supplied) + raw username.
    let kbHome = resolveKbHome(opts);
    const rawCandidate =
      opts.home !== undefined && opts.home !== null
        ? String(opts.home).trim()
        : opts.env?.KB_HOME
          ? String(opts.env.KB_HOME).trim()
          : '';
    if (/[\\/]$/.test(rawCandidate) && !kbHome.endsWith('\\')) {
      kbHome = `${kbHome}\\`;
    }
    const rawUser = safeCurrentUsername(opts);
    const sanitizedUser = rawUser.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 32) || 'user';
    const hash12 = crypto
      .createHash('sha256')
      .update(`${kbHome}:${rawUser}`, 'utf8')
      .digest('hex')
      .slice(0, 12);
    return `\\\\.\\pipe\\kb-daemon-${sanitizedUser}-${hash12}`;
  }
  const uid =
    opts.uid !== undefined
      ? opts.uid
      : typeof process.getuid === 'function'
        ? process.getuid()
        : 0;
  const dir = resolveDaemonSocketDir(uid, opts.tmpRoot);
  return `${dir}/${LEGACY_SOCKET_FILENAME}`;
}

export function daemonPaths(opts = {}) {
  const platform = opts.platform ?? process.platform;
  const instanceInfo = resolveInstanceDir(opts);
  const kbHome = instanceInfo.kbHome;
  const instance = instanceInfo.instance;
  const hash12 = computeInstanceHash12(instanceInfo.canonicalKbHome, instance, {
    platform,
    username: opts.username,
    env: opts.env,
  });

  if (platform === 'win32') {
    const rawUser = safeCurrentUsername(opts);
    const sanitizedUser = rawUser.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 32) || 'user';
    const pipePath = `\\\\.\\pipe\\kb-daemon-${sanitizedUser}-${hash12}`;
    return Object.freeze({
      platform: 'win32',
      transport: 'named-pipe',
      dir: instanceInfo.instanceDir,
      socketPath: pipePath,
      pipePath,
      hash12,
      instance,
      isDefault: instanceInfo.isDefault,
      kbHome,
      canonicalKbHome: instanceInfo.canonicalKbHome,
      instanceDir: instanceInfo.instanceDir,
      canonicalInstanceDir: instanceInfo.canonicalInstanceDir,
      configFile: instanceInfo.configFile,
      metadataFile: instanceInfo.metadataFile,
      bindingsFile: instanceInfo.bindingsFile,
      tokenFile: instanceInfo.tokenFile,
      pidFile: instanceInfo.pidFile,
    });
  }

  const uid =
    opts.uid !== undefined
      ? opts.uid
      : typeof process.getuid === 'function'
        ? process.getuid()
        : 0;

  const dir = resolveDaemonSocketDir(uid, opts.tmpRoot);
  const socketPath = `${dir}/${hash12}.sock`;
  const byteLength = Buffer.byteLength(socketPath, 'utf8');
  if (byteLength > POSIX_SUN_PATH_MAX_BYTES) {
    throw new RangeError(
      `POSIX Unix socket path exceeds ${POSIX_SUN_PATH_MAX_BYTES} bytes (${byteLength} bytes)`
    );
  }

  return Object.freeze({
    platform,
    transport: 'unix-socket',
    dir,
    socketPath,
    hash12,
    instance,
    isDefault: instanceInfo.isDefault,
    kbHome,
    canonicalKbHome: instanceInfo.canonicalKbHome,
    instanceDir: instanceInfo.instanceDir,
    canonicalInstanceDir: instanceInfo.canonicalInstanceDir,
    configFile: instanceInfo.configFile,
    metadataFile: instanceInfo.metadataFile,
    bindingsFile: instanceInfo.bindingsFile,
    tokenFile: instanceInfo.tokenFile,
    pidFile: instanceInfo.pidFile,
  });
}

export async function resolveAuth(authRef, ctx = undefined) {
  if (typeof authRef !== 'string' || authRef.trim().length === 0 || /[\0\r\n]/.test(authRef)) {
    return { ok: false, token: null, reason: 'invalid_auth_ref' };
  }

  if (ctx && typeof ctx.resolveAuth === 'function') {
    const resolved = await ctx.resolveAuth(authRef);
    if (typeof resolved === 'string' && resolved.length > 0) {
      return { ok: true, token: resolved, reason: 'resolved' };
    }
    if (resolved && typeof resolved === 'object') {
      if (resolved.ok === true && typeof resolved.token === 'string' && resolved.token.length > 0) {
        return { ok: true, token: resolved.token, reason: resolved.reason ?? 'resolved' };
      }
      return {
        ok: false,
        token: null,
        reason: typeof resolved.reason === 'string' ? resolved.reason : 'not_found',
      };
    }
    return { ok: false, token: null, reason: 'not_found' };
  }

  return { ok: false, token: null, reason: 'no_auth_resolver' };
}

export function tlsOptions(opts = {}) {
  if (opts.rejectUnauthorized !== undefined && opts.rejectUnauthorized !== true) {
    throw new Error('Disabling TLS certificate verification (rejectUnauthorized !== true) is prohibited');
  }

  const env = opts.env ?? process.env;
  const caFile = opts.caFile ?? env?.NODE_EXTRA_CA_CERTS;

  if (!caFile) {
    return { rejectUnauthorized: true };
  }

  const safeCaFile = assertSafePathString(caFile, 'CA bundle path');
  const customCa = fs.readFileSync(safeCaFile);
  if (customCa.length === 0) {
    throw new Error(`CA bundle file is empty: ${safeCaFile}`);
  }
  if (!/-----BEGIN CERTIFICATE-----/.test(customCa.toString('utf8'))) {
    throw new Error(`CA bundle file does not contain a valid PEM certificate: ${safeCaFile}`);
  }

  const ca =
    opts.includeSystemRoots === false
      ? customCa
      : Buffer.concat([
          Buffer.from(`${tls.rootCertificates.join('\n')}\n`, 'utf8'),
          customCa,
        ]);

  return {
    ca,
    caFile: safeCaFile,
    rejectUnauthorized: true,
  };
}
