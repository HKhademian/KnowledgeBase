import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';

export const DAEMON_MAX_OLD_SPACE_MB = 128;
export const DAEMON_IDLE_TIMEOUT_MS = 15 * 60 * 1000;
export const DAEMON_FALLBACK_TIMEOUT_MS = 150;
export const POLLER_OFFLINE_TIMEOUT_MS = 2500;
export const LINE1_HEADER_MAX_BYTES = 4096;
export const DISCOVERY_MAX_DEPTH = 3;
export const DISCOVERY_MAX_REPOS = 32;
export const ACL_CACHE_TTL_MS = 300_000;
export const POSIX_SUN_PATH_MAX_BYTES = 104;

export const RELEASE_POINTER_FILE = 'current-release.json';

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

export function resolveKbHome(opts = {}) {
  const platform = opts.platform ?? process.platform;
  const env = opts.env ?? process.env;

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

  if (platform === 'win32' || isWindowsAbsolutePath(raw)) {
    return path.win32.normalize(raw);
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

export function daemonPaths(opts = {}) {
  const platform = opts.platform ?? process.platform;
  const kbHome = resolveKbHome(opts);

  if (platform === 'win32') {
    const rawUser = safeCurrentUsername(opts);
    const sanitizedUser = rawUser.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 32) || 'user';
    const hash12 = crypto
      .createHash('sha256')
      .update(`${kbHome}:${rawUser}`)
      .digest('hex')
      .slice(0, 12);
    const pipePath = `\\\\.\\pipe\\kb-daemon-${sanitizedUser}-${hash12}`;
    return Object.freeze({
      platform: 'win32',
      transport: 'named-pipe',
      dir: kbHome,
      socketPath: pipePath,
      pipePath,
      tokenFile: path.win32.join(kbHome, 'daemon.token'),
      pidFile: path.win32.join(kbHome, 'daemon.pid'),
    });
  }

  const uid =
    opts.uid !== undefined
      ? opts.uid
      : typeof process.getuid === 'function'
        ? process.getuid()
        : 0;

  if (!Number.isInteger(uid) || uid < 0) {
    throw new RangeError(`Invalid POSIX uid for daemon socket: ${String(uid)}`);
  }

  const rawTmpRoot =
    opts.tmpRoot !== undefined ? assertSafePathString(opts.tmpRoot, 'tmpRoot') : '/tmp';
  const normalizedTmpRoot = path.posix.normalize(rawTmpRoot).replace(/\/+$/, '') || '/';
  const dir = normalizedTmpRoot === '/' ? `/kb-${uid}` : `${normalizedTmpRoot}/kb-${uid}`;
  const socketPath = `${dir}/d.sock`;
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
    tokenFile: path.join(kbHome, 'daemon.token'),
    pidFile: path.join(kbHome, 'daemon.pid'),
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
