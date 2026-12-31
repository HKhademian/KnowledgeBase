import fs from 'node:fs';
import path from 'node:path';
import { daemonPaths, resolveKbHome } from '../core/constants.mjs';
import { createDaemonClient } from '../daemon/client.mjs';
import { isDaemonSecurityError, isDaemonUnavailableError } from '../daemon/ipc-transport.mjs';
import { createDynamicDriver } from '../drivers/dynamic-driver.mjs';
import { createGitDriver } from '../drivers/git-driver.mjs';
import { BACKEND_TRANSPORT_MAP } from '../core/schemas.mjs';
import { validateSourceConfig } from '../drivers/normalize.mjs';
import { createStaticDriver } from '../drivers/static-driver.mjs';

export const REMOTE_TRANSPORTS = Object.freeze(['static-http', 'rest-api', 'git-remote']);
export const LOCAL_TRANSPORTS = Object.freeze(['static-fs', 'git-local']);
export const DAEMON_FALLBACK_BUDGET_MS = 150;

export class RuntimeError extends Error {
  constructor(message, { code = 'KB_RUNTIME_ERROR' } = {}) {
    super(message);
    this.name = 'RuntimeError';
    this.code = code;
  }
}

export function isRemoteSource(source) {
  return REMOTE_TRANSPORTS.includes(source?.transport);
}

export function isLocalFsSource(source) {
  return source?.transport === 'static-fs' || source?.transport === 'git-local';
}

/**
 * Resolves a local directory path fail-closed: `path.resolve` before `lstatSync`, symlinks and
 * non-directories are rejected, and the canonical real path is returned.
 */
export function validateLocalDirectory(rawPath, { label = 'directory', allowMissing = false } = {}) {
  if (typeof rawPath !== 'string' || rawPath.trim().length === 0 || rawPath.includes('\0')) {
    throw new RuntimeError(`${label} must be a non-empty path without null bytes`, {
      code: 'KB_INVALID_PATH',
    });
  }
  const resolved = path.resolve(rawPath);
  let stat;
  try {
    stat = fs.lstatSync(resolved);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      if (allowMissing) return { resolved: resolved, exists: false, realPath: null };
      throw new RuntimeError(`${label} does not exist: ${resolved}`, { code: 'KB_PATH_NOT_FOUND' });
    }
    throw new RuntimeError(`Unable to inspect ${label}: ${err.message}`, { code: 'KB_PATH_IO_ERROR' });
  }
  if (stat.isSymbolicLink()) {
    throw new RuntimeError(`${label} must not be a symbolic link: ${resolved}`, {
      code: 'KB_SYMLINK_REJECTED',
    });
  }
  if (!stat.isDirectory()) {
    throw new RuntimeError(`${label} is not a directory: ${resolved}`, { code: 'KB_NOT_DIRECTORY' });
  }
  return { resolved, exists: true, realPath: fs.realpathSync(resolved) };
}

export function homeOptions(opts = {}) {
  return {
    home: opts.home,
    env: opts.env,
    homedir: opts.homedir,
    username: opts.username,
    ...(opts.instance !== undefined ? { instance: opts.instance } : {}),
  };
}

export function kbHomeOf(opts = {}) {
  return resolveKbHome(homeOptions(opts));
}

export function findSourceById(sources, id) {
  if (typeof id !== 'string' || id.length === 0) return undefined;
  return sources.find((source) => source.id === id);
}

/**
 * Builds the correct driver for a validated `sources.jsonl` record. Driver instances are cached
 * per source id for the lifetime of the owning runtime (dynamic drivers keep etag/shard caches).
 */
export function createDriverFactory(opts = {}) {
  const cache = new Map();
  const kbHome = kbHomeOf(opts);
  const env = opts.env ?? process.env;
  const mutationWall =
    opts.mutationWall ??
    (opts.wall && typeof opts.wall.issue === 'function' && typeof opts.wall.consume === 'function'
      ? {
          issueDryRunToken(operation, args, issueOpts) {
            const issued = opts.wall.issue(operation, args, issueOpts);
            return { ...issued, token: issued.dryRunToken };
          },
          consumeDryRunToken(token, operation, args) {
            return opts.wall.consume(token, operation, args);
          },
        }
      : undefined);

  return Object.freeze({
    kbHome,
    get(source, { fresh = false } = {}) {
      if (!fresh && cache.has(source.id)) return cache.get(source.id);
      const backend = source.backend;
      const expectedTransports = BACKEND_TRANSPORT_MAP[backend];
      if (!expectedTransports) {
        throw new RuntimeError(`Unsupported backend '${String(backend)}' for source '${source.id}'`, {
          code: 'KB_INVALID_TRANSPORT',
        });
      }
      validateSourceConfig(source, {
        expectedBackend: backend,
        allowedTransports: expectedTransports,
      });
      let driver;
      if (backend === 'static') {
        driver = createStaticDriver(source, { env });
      } else if (backend === 'dynamic') {
        driver = createDynamicDriver(source, { env });
      } else {
        const gitEnv =
          opts.instance !== undefined
            ? { ...env, KB_INSTANCE: opts.instance }
            : env;
        driver = createGitDriver(source, {
          kbHome,
          env: gitEnv,
          home: kbHome,
          ...(mutationWall ? { mutationWall } : {}),
        });
      }
      cache.set(source.id, driver);
      return driver;
    },
    invalidate(sourceId) {
      cache.delete(sourceId);
    },
  });
}

/**
 * Wraps a daemon-accelerated read with the spec-mandated `<= 150 ms` graceful fallback to direct
 * driver reads. Any security error from the IPC layer fails closed (no silent fallback).
 */
export async function withDaemonFallback(daemonCall, fallbackFn) {
  try {
    return await daemonCall();
  } catch (err) {
    if (isDaemonSecurityError(err)) throw err;
    if (isDaemonUnavailableError(err) && typeof fallbackFn === 'function') {
      return await fallbackFn(err);
    }
    throw err;
  }
}

export function createRuntimeDaemonClient(opts = {}) {
  if (opts.useDaemon === false) return null;
  try {
    const kbHome = kbHomeOf(opts);
    const paths = daemonPaths({
      home: kbHome,
      env: opts.env,
      tmpRoot: opts.tmpRoot,
      ...(opts.instance !== undefined ? { instance: opts.instance } : {}),
    });
    return createDaemonClient({
      kbHome,
      tmpRoot: opts.tmpRoot,
      timeoutMs: DAEMON_FALLBACK_BUDGET_MS,
      env: opts.env,
      ...(opts.instance !== undefined ? { instance: opts.instance } : {}),
    });
  } catch {
    return null;
  }
}

export function sleep(ms) {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    timer.unref?.();
  });
}
