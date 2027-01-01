import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

import {
  POSIX_SUN_PATH_MAX_BYTES,
  canonicalizeKbHome,
  daemonPaths,
  resolveKbHome,
  resolveInstanceName,
  validateInstanceName,
} from '../core/constants.mjs';
import { DAEMON_METADATA_SCHEMA } from '../core/schemas.mjs';
import {
  ensureInstanceStorage,
  readBindings,
  readDaemonConfig,
  readDaemonMetadata,
} from '../config/registries.mjs';
import { resolveCurrentUid } from './ipc-transport.mjs';

export { DAEMON_METADATA_SCHEMA };

const DEFAULT_PROBE_TIMEOUT_MS = 200;

function defaultIsPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    if (err && err.code === 'EPERM') return true;
    return false;
  }
}

function probeListenerStatus(endpointPath, timeoutMs = DEFAULT_PROBE_TIMEOUT_MS) {
  return new Promise((resolve) => {
    let settled = false;
    let sock = null;
    const finish = (status) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (sock && !sock.destroyed) sock.destroy();
      resolve(status);
    };
    const timer = setTimeout(() => finish({ alive: true, code: 'ETIMEDOUT' }), timeoutMs);
    timer.unref?.();
    try {
      sock = net.createConnection({ path: endpointPath });
    } catch (err) {
      finish({ alive: false, code: err?.code ?? 'EUNKNOWN' });
      return;
    }
    sock.once('connect', () => finish({ alive: true, code: null }));
    sock.once('error', (err) => finish({ alive: false, code: err?.code ?? 'EUNKNOWN' }));
  });
}

function lstatOptional(filePath) {
  try {
    return fs.lstatSync(path.resolve(filePath));
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
}

function isTransientWin32DeleteError(err, platform) {
  return platform === 'win32' && Boolean(err && (err.code === 'EBUSY' || err.code === 'EPERM'));
}

function readPidFileSafe(filePath, { uid, checkPosix, platform = process.platform } = {}) {
  let stat;
  try {
    stat = lstatOptional(filePath);
  } catch (err) {
    if (isTransientWin32DeleteError(err, platform)) {
      return { exists: true, invalid: true, busy: true, pid: null };
    }
    throw err;
  }
  if (stat === null) return { exists: false, pid: null };
  if (stat.isSymbolicLink() || !stat.isFile()) return { exists: true, invalid: true, pid: null };
  if (checkPosix && uid !== undefined && stat.uid !== uid) {
    return { exists: true, invalid: true, pid: null };
  }
  let raw;
  try {
    raw = fs.readFileSync(path.resolve(filePath), 'utf8').trim();
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return { exists: false, pid: null };
    }
    if (isTransientWin32DeleteError(err, platform)) {
      return { exists: true, invalid: true, busy: true, pid: null };
    }
    throw err;
  }
  const pid = /^\d+$/.test(raw) ? Number.parseInt(raw, 10) : null;
  return { exists: true, pid: Number.isInteger(pid) ? pid : null };
}

function collectInstanceNames(opts = {}) {
  const kbHome = resolveKbHome({ ...opts, instance: 'default' });
  const canonicalKbHome = canonicalizeKbHome({ ...opts, instance: 'default' });
  const platform = opts.platform ?? process.platform;
  const uid = resolveCurrentUid(opts);
  const names = ['default'];
  const instancesRoot =
    platform === 'win32' || /^[A-Za-z]:[\\/]/.test(kbHome)
      ? path.win32.join(kbHome, 'instances')
      : path.join(kbHome, 'instances');
  const rootStat = lstatOptional(instancesRoot);
  if (rootStat !== null && !rootStat.isSymbolicLink() && rootStat.isDirectory()) {
    if (platform !== 'win32' && rootStat.uid !== uid) {
      return { kbHome, canonicalKbHome, names };
    }
    let entries = [];
    try {
      entries = fs.readdirSync(instancesRoot, { withFileTypes: true });
    } catch {
      entries = [];
    }
    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      if (entry.name === 'default') continue;
      try {
        validateInstanceName(entry.name);
      } catch {
        continue;
      }
      const child = lstatOptional(path.join(instancesRoot, entry.name));
      if (child === null || child.isSymbolicLink() || !child.isDirectory()) continue;
      if (platform !== 'win32' && child.uid !== uid) continue;
      names.push(entry.name);
    }
  }
  names.sort((a, b) => (a === 'default' ? -1 : b === 'default' ? 1 : a.localeCompare(b)));
  return { kbHome, canonicalKbHome, names };
}

function buildStatusFields(paths, metadata, pid, running, state) {
  return Object.freeze({
    schemaVersion: 1,
    instance: paths.instance,
    running,
    state,
    pid: pid ?? null,
    socketPath: paths.socketPath,
    transport: paths.transport,
    idleTimeoutMs: metadata ? metadata.idleTimeoutMs : null,
    lastActivityAt: metadata ? metadata.lastActivityAt : null,
    expiresAt: metadata ? metadata.expiresAt : null,
  });
}

export async function getDaemonStatus(opts = {}) {
  const instance = resolveInstanceName(opts);
  const pathOpts = { ...opts, instance };
  const paths = daemonPaths(pathOpts);
  const checkPosix = paths.platform !== 'win32' || opts.uid !== undefined;
  const uid = checkPosix ? resolveCurrentUid(opts) : 0;

  let metadata = null;
  try {
    metadata = readDaemonMetadata(pathOpts);
  } catch {
    metadata = null;
  }

  const pidInfo = readPidFileSafe(paths.pidFile, { uid, checkPosix });
  const pidFileExists = pidInfo.exists;
  const pid = metadata?.pid ?? pidInfo.pid ?? null;

  let socketPresent = false;
  let alive = false;
  if (paths.transport === 'unix-socket') {
    const sockStat = lstatOptional(paths.socketPath);
    if (sockStat !== null && !sockStat.isSymbolicLink() && sockStat.isSocket()) {
      socketPresent = true;
      const probe = await probeListenerStatus(paths.socketPath);
      alive = probe.alive;
    }
  } else if (paths.platform === 'win32' && process.platform === 'win32') {
    const probe = await probeListenerStatus(paths.pipePath);
    alive = probe.alive;
    socketPresent = alive;
  }

  let state = 'stopped';
  if (alive) {
    state = 'running';
  } else if (socketPresent || pidFileExists || metadata !== null) {
    state = 'stale';
  }

  return buildStatusFields(paths, metadata, state === 'stopped' ? null : pid, alive, state);
}

export async function listDaemonInstances(opts = {}) {
  const { names } = collectInstanceNames(opts);
  const instances = [];
  for (const name of names) {
    const status = await getDaemonStatus({ ...opts, instance: name });
    instances.push(status);
  }
  return Object.freeze({
    schemaVersion: 1,
    kbHome: resolveKbHome({ ...opts, instance: 'default' }),
    instances,
  });
}

function isSafeParentDir(dirPath, { uid, checkPosix }) {
  const stat = lstatOptional(dirPath);
  if (stat === null) return { ok: false, reason: 'parent_dir_missing' };
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    return { ok: false, reason: 'parent_dir_invalid' };
  }
  if (checkPosix && stat.uid !== uid) {
    return { ok: false, reason: 'parent_dir_uid_mismatch' };
  }
  if (checkPosix && (stat.mode & 0o777) !== 0o700) {
    return { ok: false, reason: 'parent_dir_mode_invalid' };
  }
  return { ok: true };
}

function safeUnlinkVerified(filePath, { uid, checkPosix, expectSocket = false }) {
  const resolved = path.resolve(filePath);
  const stat = fs.lstatSync(resolved);
  if (stat.isSymbolicLink()) {
    return { removed: false, reason: 'symlink' };
  }
  if (expectSocket) {
    if (!stat.isSocket()) return { removed: false, reason: 'not_socket' };
  } else if (!stat.isFile()) {
    return { removed: false, reason: 'not_file' };
  }
  if (checkPosix && stat.uid !== uid) {
    return { removed: false, reason: 'uid_mismatch' };
  }
  fs.unlinkSync(resolved);
  return { removed: true };
}

// Enumerates only instances owned by the current canonical kbHome and removes dead/stale runtime
// artifacts after lstat-verifying the 0700 socket parent directory, socket type/UID, and dead PID.
export async function pruneStaleDaemons(opts = {}) {
  const lstat = lstatOptional;
  const { names, kbHome, canonicalKbHome } = collectInstanceNames(opts);
  const platform = opts.platform ?? process.platform;
  const checkPosix = platform !== 'win32' || opts.uid !== undefined;
  const uid = checkPosix ? resolveCurrentUid(opts) : 0;
  const pruned = [];
  const skipped = [];

  for (const name of names) {
    const pathOpts = { ...opts, instance: name };
    const paths = daemonPaths(pathOpts);
    const entry = {
      instance: name,
      socketPath: paths.socketPath,
      transport: paths.transport,
      removed: [],
    };

    if (paths.transport === 'unix-socket') {
      const parentCheck = isSafeParentDir(paths.dir, { uid, checkPosix });
      if (!parentCheck.ok) {
        if (parentCheck.reason !== 'parent_dir_missing') {
          skipped.push({ instance: name, socketPath: paths.socketPath, reason: parentCheck.reason });
        }
      } else {
        const sockStat = lstat(paths.socketPath);
        let socketLive = false;
        if (sockStat !== null) {
          if (sockStat.isSymbolicLink() || !sockStat.isSocket()) {
            skipped.push({ instance: name, socketPath: paths.socketPath, reason: 'socket_invalid' });
          } else if (checkPosix && sockStat.uid !== uid) {
            skipped.push({ instance: name, socketPath: paths.socketPath, reason: 'socket_uid_mismatch' });
          } else {
            const probe = await probeListenerStatus(paths.socketPath);
            if (probe.alive) {
              socketLive = true;
              skipped.push({ instance: name, socketPath: paths.socketPath, reason: 'live' });
            } else if (probe.code !== 'ECONNREFUSED' && probe.code !== 'ENOENT') {
              skipped.push({ instance: name, socketPath: paths.socketPath, reason: `probe_${probe.code}` });
            } else {
              const res = safeUnlinkVerified(paths.socketPath, {
                uid,
                checkPosix,
                expectSocket: true,
              });
              if (res.removed) entry.removed.push(paths.socketPath);
            }
          }
        }

        if (!socketLive) {
          const pidInfo = readPidFileSafe(paths.pidFile, { uid, checkPosix });
          if (pidInfo.busy) {
            skipped.push({ instance: name, socketPath: paths.socketPath, reason: 'pid_busy' });
            continue;
          }
          const pidAlive = pidInfo.pid !== null && defaultIsPidAlive(pidInfo.pid);
          if (!pidAlive) {
            for (const [label, filePath] of [
              ['pid', paths.pidFile],
              ['token', paths.tokenFile],
              ['metadata', paths.metadataFile],
            ]) {
              const stat = lstatOptional(filePath);
              if (stat === null) continue;
              try {
                const res = safeUnlinkVerified(filePath, {
                  uid,
                  checkPosix,
                  expectSocket: false,
                });
                if (res.removed) entry.removed.push(filePath);
              } catch {
                // Best-effort cleanup of one stale artifact never blocks the rest.
              }
            }
          }
        }
      }
    } else if (paths.platform === 'win32' && process.platform === 'win32') {
      const parentCheck = isSafeParentDir(paths.dir, { uid, checkPosix });
      if (!parentCheck.ok) {
        if (parentCheck.reason !== 'parent_dir_missing') {
          skipped.push({ instance: name, socketPath: paths.socketPath, reason: parentCheck.reason });
        }
      } else {
        const probe = await probeListenerStatus(paths.pipePath);
        if (probe.alive) {
          skipped.push({ instance: name, socketPath: paths.socketPath, reason: 'live' });
        } else if (probe.code !== 'ENOENT') {
          skipped.push({ instance: name, socketPath: paths.socketPath, reason: `probe_${probe.code}` });
        } else {
          const pidInfo = readPidFileSafe(paths.pidFile, { uid, checkPosix });
          if (pidInfo.busy) {
            skipped.push({ instance: name, socketPath: paths.socketPath, reason: 'pid_busy' });
            continue;
          }
          const pidAlive = pidInfo.pid !== null && defaultIsPidAlive(pidInfo.pid);
          if (!pidAlive) {
            for (const filePath of [paths.pidFile, paths.tokenFile, paths.metadataFile]) {
              const stat = lstatOptional(filePath);
              if (stat === null) continue;
              try {
                const res = safeUnlinkVerified(filePath, {
                  uid,
                  checkPosix,
                  expectSocket: false,
                });
                if (res.removed) entry.removed.push(filePath);
              } catch {
                // Best-effort cleanup of one stale artifact never blocks the rest.
              }
            }
          }
        }
      }
    }

    if (entry.removed.length > 0) {
      pruned.push(entry);
    }
  }

  return Object.freeze({
    schemaVersion: 1,
    kbHome,
    canonicalKbHome,
    scanned: names.length,
    pruned,
    skipped,
  });
}

export function ensureInstanceReady(opts = {}) {
  return ensureInstanceStorage(opts);
}

export function readInstanceConfigAndBindings(opts = {}) {
  const config = readDaemonConfig(opts);
  const bindings = readBindings(opts);
  return { config, bindings };
}

export function validateInstanceRuntimePathLength(paths) {
  if (paths.transport !== 'unix-socket') return true;
  return Buffer.byteLength(paths.socketPath, 'utf8') <= POSIX_SUN_PATH_MAX_BYTES;
}

export { defaultIsPidAlive, probeListenerStatus, readPidFileSafe, lstatOptional };
