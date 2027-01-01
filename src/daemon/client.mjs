import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import { performance } from 'node:perf_hooks';

import {
  DAEMON_FALLBACK_TIMEOUT_MS,
  DAEMON_IPC_METHODS,
} from '../core/constants.mjs';
import {
  DEFAULT_MAX_FRAME_BYTES,
  DaemonRequestError,
  DaemonSecurityError,
  DaemonUnavailableError,
  assertZeroTcpOptions,
  isDaemonSecurityError,
  isDaemonUnavailableError,
  resolveCurrentUid,
  resolveDaemonEndpoint,
  sendIpcRequest,
  validateUnixSocketPath,
  validateWindowsPipePath,
  verifySafeSocketDir,
  verifySafeSocketFile,
  verifyWindowsPipeAcl,
} from './ipc-transport.mjs';
import { readDaemonTokenFile } from './token-auth.mjs';

export { DAEMON_FALLBACK_TIMEOUT_MS };

export const DEFAULT_DAEMON_CLIENT_TIMEOUT_MS = 150;
export const DEFAULT_WIN32_PIPE_ACL_TIMEOUT_MS = 15_000;
const WIN32_PIPE_ACL_CACHE_TTL_MS = 60_000;
const WIN32_PIPE_ACL_CACHE_MAX_ENTRIES = 64;
const VERIFIED_WIN32_PIPE_ACL_CACHE = new Map();

if (DAEMON_FALLBACK_TIMEOUT_MS !== DEFAULT_DAEMON_CLIENT_TIMEOUT_MS) {
  throw new Error('DAEMON_FALLBACK_TIMEOUT_MS constant mismatch');
}

const ALLOWED_METHODS_SET = new Set(DAEMON_IPC_METHODS);

const SECURITY_ERROR_CODES = new Set([
  'KB_DAEMON_AUTH_REJECTED',
  'KB_DAEMON_UNAUTHORIZED',
  'KB_DAEMON_FORBIDDEN_HEADER',
  'KB_DAEMON_FRAME_TOO_LARGE',
  'KB_DAEMON_PROTOCOL_VIOLATION',
  'KB_DAEMON_METHOD_NOT_ALLOWED',
  'KB_DAEMON_TCP_PROHIBITED',
  'KB_DAEMON_TOKEN_INVALID',
  'KB_DAEMON_TOKEN_MISSING',
  'KB_DAEMON_TOKEN_SYMLINK',
  'KB_DAEMON_TOKEN_UID_MISMATCH',
  'KB_DAEMON_TOKEN_MODE_INVALID',
  'KB_DAEMON_SOCKET_DIR_SYMLINK',
  'KB_DAEMON_SOCKET_DIR_NOT_DIR',
  'KB_DAEMON_SOCKET_DIR_UID_MISMATCH',
  'KB_DAEMON_SOCKET_DIR_MODE_INVALID',
  'KB_DAEMON_SOCKET_PATH_TOO_LONG',
  'KB_DAEMON_SOCKET_SYMLINK',
  'KB_DAEMON_SOCKET_NOT_SOCKET',
  'KB_DAEMON_SOCKET_UID_MISMATCH',
  'KB_DAEMON_SOCKET_MODE_INVALID',
  'KB_DAEMON_PIPE_INVALID_PREFIX',
  'KB_DAEMON_PIPE_ACL_INVALID',
  'KB_DAEMON_PIPE_ACL_UNVERIFIABLE',
  'KB_DAEMON_UNSAFE_REF',
  'KB_DAEMON_REPO_SYMLINK',
  'KB_DAEMON_PACK_SYMLINK',
]);

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function assertNoForbiddenClientRequestFields(reqOpts = {}) {
  assertZeroTcpOptions(reqOpts);
  if (!isPlainObject(reqOpts)) return;

  for (const key of Object.keys(reqOpts)) {
    if (/^(?:host|origin|headers)$/i.test(key) && reqOpts[key] !== undefined) {
      throw new DaemonSecurityError(
        `Prohibited '${key}' option supplied to local kb-daemon IPC client`,
        { code: 'KB_DAEMON_FORBIDDEN_HEADER' }
      );
    }
  }
}

function probeLiveListener(endpointPath, timeoutMs) {
  const budgetMs = Math.max(5, Math.min(timeoutMs, 75));
  return new Promise((resolve) => {
    let settled = false;
    let sock = null;
    const finish = (alive) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (sock && !sock.destroyed) {
        sock.destroy();
      }
      resolve(alive);
    };

    const timer = setTimeout(() => finish(false), budgetMs);
    timer.unref?.();

    try {
      sock = net.createConnection({ path: endpointPath });
    } catch {
      finish(false);
      return;
    }

    sock.once('connect', () => finish(true));
    sock.once('error', () => finish(false));
  });
}

function probePipeExists(endpointPath, timeoutMs) {
  const budgetMs = Math.max(5, Math.min(timeoutMs, 50));
  return new Promise((resolve) => {
    let settled = false;
    let sock = null;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (sock && !sock.destroyed) {
        sock.destroy();
      }
      resolve(result);
    };

    // Timeout implies the pipe may exist and be busy; fail safe by running ACL verification.
    const timer = setTimeout(() => finish({ exists: true, code: 'ETIMEDOUT' }), budgetMs);
    timer.unref?.();

    try {
      sock = net.createConnection({ path: endpointPath });
    } catch (err) {
      finish({
        exists: err?.code !== 'ENOENT',
        code: err?.code ?? 'EUNKNOWN',
      });
      return;
    }

    sock.once('connect', () => finish({ exists: true, code: null }));
    sock.once('error', (err) => {
      finish({
        exists: err?.code !== 'ENOENT',
        code: err?.code ?? 'EUNKNOWN',
      });
    });
  });
}

function readSmallRegularFile(filePath, maxBytes = 4096) {
  try {
    const stat = fs.lstatSync(filePath);
    if (stat.isSymbolicLink() || !stat.isFile() || stat.size > maxBytes) {
      return null;
    }
    return fs.readFileSync(filePath);
  } catch {
    return null;
  }
}

function computeWin32AclCacheKey(paths, opts) {
  const pidBuf = readSmallRegularFile(paths.pidFile, 64);
  if (pidBuf === null) return null;
  const pidStr = pidBuf.toString('utf8').trim();
  if (!/^\d+$/.test(pidStr)) return null;

  const tokenBuf = readSmallRegularFile(paths.tokenFile, 4096);
  if (tokenBuf === null || tokenBuf.length === 0) return null;
  const tokenSha256 = crypto.createHash('sha256').update(tokenBuf).digest('hex');

  const allowSystem = opts.allowSystemSid !== false;
  const allowAdmins = opts.allowAdministratorsSid !== false;
  const currentSid = typeof opts.currentSid === 'string' ? opts.currentSid : '';
  return `${paths.pipePath.toLowerCase()}\0${pidStr}\0${tokenSha256}\0${allowSystem ? '1' : '0'}\0${allowAdmins ? '1' : '0'}\0${currentSid}`;
}

function hasValidWin32AclCacheEntry(cacheKey) {
  if (cacheKey === null) return false;
  const entry = VERIFIED_WIN32_PIPE_ACL_CACHE.get(cacheKey);
  if (entry === undefined) return false;
  if (performance.now() >= entry.expiresAtMs) {
    VERIFIED_WIN32_PIPE_ACL_CACHE.delete(cacheKey);
    return false;
  }
  return true;
}

function setValidWin32AclCacheEntry(cacheKey) {
  if (cacheKey === null) return;
  if (VERIFIED_WIN32_PIPE_ACL_CACHE.size >= WIN32_PIPE_ACL_CACHE_MAX_ENTRIES) {
    const oldestKey = VERIFIED_WIN32_PIPE_ACL_CACHE.keys().next().value;
    if (oldestKey !== undefined) {
      VERIFIED_WIN32_PIPE_ACL_CACHE.delete(oldestKey);
    }
  }
  VERIFIED_WIN32_PIPE_ACL_CACHE.set(cacheKey, {
    expiresAtMs: performance.now() + WIN32_PIPE_ACL_CACHE_TTL_MS,
  });
}

function invalidateWin32AclCacheEntry(cacheKey) {
  if (cacheKey !== null) {
    VERIFIED_WIN32_PIPE_ACL_CACHE.delete(cacheKey);
  }
}

export function createDaemonClient(opts = {}) {
  assertNoForbiddenClientRequestFields(opts);

  const paths = resolveDaemonEndpoint(opts);
  const checkPosix = paths.platform !== 'win32' || opts.uid !== undefined;
  const currentUid = checkPosix ? resolveCurrentUid(opts) : 0;

  const defaultTimeoutMs = opts.timeoutMs ?? DAEMON_FALLBACK_TIMEOUT_MS;
  if (
    typeof defaultTimeoutMs !== 'number' ||
    !Number.isFinite(defaultTimeoutMs) ||
    defaultTimeoutMs <= 0
  ) {
    throw new RangeError('timeoutMs must be a positive finite number');
  }

  const defaultAclTimeoutMs =
    opts.aclTimeoutMs ?? Math.max(defaultTimeoutMs, DEFAULT_WIN32_PIPE_ACL_TIMEOUT_MS);
  if (
    typeof defaultAclTimeoutMs !== 'number' ||
    !Number.isFinite(defaultAclTimeoutMs) ||
    defaultAclTimeoutMs <= 0
  ) {
    throw new RangeError('aclTimeoutMs must be a positive finite number');
  }

  const isNativeWin32AclCheck =
    paths.transport === 'named-pipe' &&
    paths.platform === 'win32' &&
    process.platform === 'win32' &&
    typeof opts.aclChecker !== 'function';

  const maxFrameBytes = opts.maxFrameBytes ?? DEFAULT_MAX_FRAME_BYTES;

  async function verifyEndpointBeforeConnect(deadlineMs, probeBudgetMs, cacheKey) {
    if (paths.transport === 'unix-socket') {
      validateUnixSocketPath(paths.socketPath);
      verifySafeSocketDir(paths.dir, { uid: currentUid });
      verifySafeSocketFile(paths.socketPath, { uid: currentUid, skipParentCheck: true });
    } else {
      validateWindowsPipePath(paths.pipePath);
      if (isNativeWin32AclCheck) {
        if (hasValidWin32AclCacheEntry(cacheKey)) {
          return;
        }
        // Fast-fail stopped/absent named pipes without paying PowerShell cold-start cost.
        const presence = await probePipeExists(paths.pipePath, probeBudgetMs);
        if (!presence.exists) {
          throw new DaemonUnavailableError('kb-daemon is not running (named pipe absent)', {
            code: 'ENOENT',
          });
        }
        await verifyWindowsPipeAcl(paths.pipePath, {
          currentSid: opts.currentSid,
          allowSystemSid: opts.allowSystemSid,
          allowAdministratorsSid: opts.allowAdministratorsSid,
          platform: paths.platform,
          timeoutMs: defaultAclTimeoutMs,
          env: opts.env,
        });
        setValidWin32AclCacheEntry(cacheKey);
        return;
      }
      if (typeof opts.aclChecker === 'function' || paths.platform === 'win32') {
        // The endpoint decides whether a pipe ACL check is required (not the host platform), but a
        // simulated win32 pipe on a non-win32 host can never be verified without an injected checker.
        if (
          paths.platform === 'win32' &&
          process.platform !== 'win32' &&
          typeof opts.aclChecker !== 'function'
        ) {
          throw new DaemonSecurityError(
            'Windows Named Pipe ACL cannot be verified on a non-win32 host without an explicit aclChecker',
            { code: 'KB_DAEMON_PIPE_ACL_UNVERIFIABLE' }
          );
        }
        await verifyWindowsPipeAcl(paths.pipePath, {
          aclChecker: opts.aclChecker,
          currentSid: opts.currentSid,
          allowSystemSid: opts.allowSystemSid,
          allowAdministratorsSid: opts.allowAdministratorsSid,
          platform: paths.platform,
        });
      }
    }

    if (performance.now() >= deadlineMs) {
      throw new DaemonUnavailableError('Daemon pre-connect check exceeded timeout budget', {
        code: 'KB_DAEMON_TIMEOUT',
      });
    }
  }

  async function resolveTokenForConnect(reqOpts, deadlineMs) {
    if (reqOpts && Object.prototype.hasOwnProperty.call(reqOpts, 'token')) {
      return reqOpts.token;
    }
    if (Object.prototype.hasOwnProperty.call(opts, 'token') && opts.token !== undefined) {
      return opts.token;
    }

    try {
      return readDaemonTokenFile(paths.tokenFile, {
        uid: checkPosix ? currentUid : undefined,
        platform: paths.platform,
      });
    } catch (err) {
      if (isDaemonSecurityError(err)) {
        throw err;
      }
      if (isDaemonUnavailableError(err) && err.code === 'ENOENT') {
        const remainingMs = Math.max(1, deadlineMs - performance.now());
        const alive = await probeLiveListener(paths.socketPath, remainingMs);
        if (alive) {
          throw new DaemonSecurityError(
            'Active kb-daemon listener detected while daemon.token file is missing',
            { code: 'KB_DAEMON_TOKEN_MISSING', cause: err }
          );
        }
        throw new DaemonUnavailableError('kb-daemon is not running (token file absent)', {
          code: 'ENOENT',
          cause: err,
        });
      }
      throw err;
    }
  }

  async function request(method, params = {}, reqOpts = {}) {
    assertNoForbiddenClientRequestFields(reqOpts);

    if (typeof method !== 'string' || !ALLOWED_METHODS_SET.has(method)) {
      throw new DaemonSecurityError(
        `IPC method '${String(method)}' is not in DAEMON_IPC_METHODS allowlist`,
        { code: 'KB_DAEMON_METHOD_NOT_ALLOWED' }
      );
    }
    if (params !== undefined && !isPlainObject(params)) {
      throw new TypeError('IPC request params must be a plain object');
    }

    const effectiveTimeoutMs = reqOpts?.timeoutMs ?? defaultTimeoutMs;
    if (
      typeof effectiveTimeoutMs !== 'number' ||
      !Number.isFinite(effectiveTimeoutMs) ||
      effectiveTimeoutMs <= 0
    ) {
      throw new RangeError('timeoutMs must be a positive finite number');
    }

    const win32AclCacheKey = isNativeWin32AclCheck
      ? computeWin32AclCacheKey(paths, opts)
      : null;

    let deadlineMs = performance.now() + effectiveTimeoutMs;
    let response;
    try {
      await verifyEndpointBeforeConnect(deadlineMs, effectiveTimeoutMs, win32AclCacheKey);
      if (isNativeWin32AclCheck) {
        // Start the fast IPC wire timeout only after the bounded PowerShell pipe ACL check finishes.
        deadlineMs = performance.now() + effectiveTimeoutMs;
      }
      const token = await resolveTokenForConnect(reqOpts, deadlineMs);

      const remainingMs = deadlineMs - performance.now();
      if (remainingMs <= 0) {
        throw new DaemonUnavailableError(
          `Daemon request timed out after ${effectiveTimeoutMs} ms`,
          { code: 'KB_DAEMON_TIMEOUT' }
        );
      }

      const reqId = crypto.randomUUID();
      const requestFrame = {
        id: reqId,
        v: 1,
        token,
        method,
        params: params ?? {},
      };

      response = await sendIpcRequest({
        endpointPath: paths.socketPath,
        requestFrame,
        timeoutMs: remainingMs,
        maxFrameBytes,
      });

      if (!isPlainObject(response)) {
        throw new DaemonSecurityError('Malformed response envelope received from daemon IPC', {
          code: 'KB_DAEMON_PROTOCOL_VIOLATION',
        });
      }

      if (response.id !== undefined && response.id !== null && response.id !== reqId) {
        throw new DaemonSecurityError('Mismatched response correlation id on daemon IPC', {
          code: 'KB_DAEMON_PROTOCOL_VIOLATION',
        });
      }
    } catch (err) {
      invalidateWin32AclCacheEntry(win32AclCacheKey);
      throw err;
    }

    if (response.ok === true) {
      return response.result;
    }

    const errCode = response.error?.code ?? 'KB_DAEMON_REQUEST_ERROR';
    const errMsg = response.error?.message ?? 'Daemon request failed';

    if (SECURITY_ERROR_CODES.has(errCode)) {
      throw new DaemonSecurityError(errMsg, { code: errCode });
    }

    if (errCode === 'KB_DAEMON_SHUTTING_DOWN') {
      throw new DaemonUnavailableError(errMsg, { code: errCode });
    }

    throw new DaemonRequestError(errMsg, { code: errCode });
  }

  function computeFallbackIpcTimeout(explicitTimeoutMs) {
    const base = explicitTimeoutMs ?? defaultTimeoutMs;
    if (base >= 50) {
      return Math.max(25, base - 20);
    }
    return Math.max(5, Math.floor(base * 0.85));
  }

  async function runWithFallback(daemonCall, fallbackFn) {
    try {
      return await daemonCall();
    } catch (err) {
      // Fail closed on ANY auth, permission, symlink, framing, or protocol violation!
      if (isDaemonSecurityError(err)) {
        throw err;
      }
      if (typeof fallbackFn === 'function' && isDaemonUnavailableError(err)) {
        return await fallbackFn(err);
      }
      throw err;
    }
  }

  return {
    paths,
    endpoint: paths,
    timeoutMs: defaultTimeoutMs,

    request,
    call: request,

    withFallback(method, params = {}, fallbackFn = undefined, reqOpts = {}) {
      const hasFallback = typeof fallbackFn === 'function';
      const effectiveReqOpts =
        hasFallback && reqOpts?.timeoutMs === undefined
          ? { ...reqOpts, timeoutMs: computeFallbackIpcTimeout(undefined) }
          : reqOpts;
      return runWithFallback(() => request(method, params, effectiveReqOpts), fallbackFn);
    },

    async isAvailable(reqOpts = {}) {
      try {
        await request('ping', {}, reqOpts);
        return true;
      } catch (err) {
        if (isDaemonUnavailableError(err)) return false;
        throw err;
      }
    },

    ping(reqOpts = {}) {
      return request('ping', {}, reqOpts);
    },

    health(reqOpts = {}) {
      return request('health', {}, reqOpts);
    },

    queryIndex(key, queryOptsOrFallback = {}, maybeFallbackFn = undefined) {
      let queryOpts = queryOptsOrFallback;
      let fallbackFn = maybeFallbackFn;
      if (typeof queryOptsOrFallback === 'function') {
        queryOpts = {};
        fallbackFn = queryOptsOrFallback;
      }
      if (!isPlainObject(queryOpts)) {
        throw new TypeError('queryOpts must be a plain object');
      }
      const hasFallback = typeof fallbackFn === 'function';
      const reqOpts = hasFallback
        ? { timeoutMs: computeFallbackIpcTimeout(undefined) }
        : {};
      return runWithFallback(
        () =>
          request(
            'index.query',
            {
              key,
              query: queryOpts,
              ...(typeof queryOpts.packDir === 'string' ? { packDir: queryOpts.packDir } : {}),
              ...(typeof queryOpts.indexPath === 'string' ? { indexPath: queryOpts.indexPath } : {}),
            },
            reqOpts
          ),
        fallbackFn
      );
    },

    getIndex(key, fallbackFn = undefined, reqOpts = {}) {
      const hasFallback = typeof fallbackFn === 'function';
      const effectiveReqOpts =
        hasFallback && reqOpts?.timeoutMs === undefined
          ? { ...reqOpts, timeoutMs: computeFallbackIpcTimeout(undefined) }
          : reqOpts;
      return runWithFallback(() => request('index.get', { key }, effectiveReqOpts), fallbackFn);
    },

    reloadIndex(key, reloadOpts = {}, reqOpts = {}) {
      if (!isPlainObject(reloadOpts)) {
        throw new TypeError('reloadOpts must be a plain object');
      }
      return request('index.reload', { key, ...reloadOpts }, reqOpts);
    },

    checkRef(repoPath, fallbackOrRef = undefined, maybeFallbackOrOpts = undefined) {
      let refParams = {};
      let fallbackFn;
      let reqOpts = {};

      if (typeof fallbackOrRef === 'function') {
        fallbackFn = fallbackOrRef;
        if (isPlainObject(maybeFallbackOrOpts)) {
          reqOpts = maybeFallbackOrOpts;
        }
      } else if (typeof fallbackOrRef === 'string') {
        refParams = { ref: fallbackOrRef };
        if (typeof maybeFallbackOrOpts === 'function') {
          fallbackFn = maybeFallbackOrOpts;
        } else if (isPlainObject(maybeFallbackOrOpts)) {
          reqOpts = maybeFallbackOrOpts;
        }
      } else if (isPlainObject(fallbackOrRef)) {
        refParams = fallbackOrRef;
        if (typeof maybeFallbackOrOpts === 'function') {
          fallbackFn = maybeFallbackOrOpts;
        }
      }

      const hasFallback = typeof fallbackFn === 'function';
      const effectiveReqOpts =
        hasFallback && reqOpts?.timeoutMs === undefined
          ? { ...reqOpts, timeoutMs: computeFallbackIpcTimeout(undefined) }
          : reqOpts;

      return runWithFallback(
        () => request('ref.check', { repoPath, ...refParams }, effectiveReqOpts),
        fallbackFn
      );
    },

    unlockSecret(ref, value, secretOpts = {}) {
      const safeOpts = isPlainObject(secretOpts) ? secretOpts : {};
      const params = {
        ref,
        value,
        ...(safeOpts.ttlMs !== undefined ? { ttlMs: safeOpts.ttlMs } : {}),
      };
      return request('secret.unlock', params, safeOpts);
    },

    getSecret(ref, reqOpts = {}) {
      return request('secret.get', { ref }, reqOpts);
    },

    lockSecret(ref = undefined, reqOpts = {}) {
      const params = ref !== undefined && ref !== null ? { ref } : {};
      return request('secret.lock', params, reqOpts);
    },

    shutdown(reqOpts = {}) {
      return request('shutdown', {}, reqOpts);
    },
  };
}
