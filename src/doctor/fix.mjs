import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import {
  daemonPaths,
  resolveInstanceDir,
  resolveKbHome,
} from '../core/constants.mjs';
import { readSources } from '../config/registries.mjs';
import {
  renderJsonMcpServersConfig,
  renderTomlMcpConfig,
  renderVscodeMcpConfig,
  verifyMcpConfigParity,
} from '../bootstrap/mcp-writers.mjs';
import { buildPackIndexes, verifyPackIndexes } from '../pack/indexer.mjs';

export const ALLOWED_FIXES = Object.freeze([
  'create_kb_home_dirs',
  'tighten_file_mode_0600',
  'remove_dead_socket_or_stale_lock',
  'rebuild_stale_index',
  'resync_generated_mcp_config',
]);

export const FORBIDDEN_FIXES = Object.freeze([
  'delete_user_markdown',
  'delete_repository',
  'delete_live_mirror',
  'modify_tier_policy',
  'mutate_remote_source',
  'overwrite_without_backup',
  'execute_external_command',
]);

function currentUid(opts = {}) {
  if (opts.uid !== undefined) return opts.uid;
  return typeof process.getuid === 'function' ? process.getuid() : 0;
}

function isPosix(opts = {}) {
  return (opts.platform ?? process.platform) !== 'win32';
}

function isProcessAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    if (err && err.code === 'EPERM') return true;
    return false;
  }
}

function probeUnixSocketAlive(socketPath, timeoutMs = 250) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (alive) => {
      if (settled) return;
      settled = true;
      resolve(alive);
    };
    const sock = net.createConnection({ path: socketPath });
    sock.setTimeout(timeoutMs);
    sock.once('connect', () => {
      sock.destroy();
      finish(true);
    });
    sock.once('timeout', () => {
      sock.destroy();
      finish(true);
    });
    sock.once('error', (err) => {
      sock.destroy();
      if (err && (err.code === 'ECONNREFUSED' || err.code === 'ENOENT')) {
        finish(false);
        return;
      }
      finish(true);
    });
  });
}

function ensureDirChain0700(targetDir, opts = {}) {
  const resolved = path.resolve(targetDir);
  const parts = [];
  let cursor = resolved;
  while (true) {
    try {
      const stat = fs.lstatSync(cursor);
      if (stat.isSymbolicLink()) {
        return { ok: false, reason: 'symlink_rejected', path: cursor };
      }
      if (!stat.isDirectory()) {
        return { ok: false, reason: 'not_directory', path: cursor };
      }
      break;
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        return { ok: false, reason: err?.message ?? 'stat_failed', path: cursor };
      }
      parts.push(cursor);
      const parent = path.dirname(cursor);
      if (parent === cursor) break;
      cursor = parent;
    }
  }

  let createdAny = false;
  for (let i = parts.length - 1; i >= 0; i -= 1) {
    const dir = parts[i];
    fs.mkdirSync(dir, { mode: 0o700 });
    if (isPosix(opts)) {
      fs.chmodSync(dir, 0o700);
    }
    createdAny = true;
  }

  const finalStat = fs.lstatSync(resolved);
  if (finalStat.isSymbolicLink() || !finalStat.isDirectory()) {
    return { ok: false, reason: 'not_directory_after_create', path: resolved };
  }
  return { ok: true, created: createdAny, path: resolved, stat: finalStat };
}

function atomicWriteFsync(destPath, content, mode = 0o600, opts = {}) {
  const resolved = path.resolve(destPath);
  const dir = path.dirname(resolved);
  const base = path.basename(resolved);
  const nonce = crypto.randomBytes(6).toString('hex');
  const tmpPath = path.join(dir, `.${base}.${process.pid}.${nonce}.tmp`);
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');

  let fd = null;
  try {
    fd = fs.openSync(tmpPath, 'wx', mode);
    fs.writeSync(fd, buf, 0, buf.length, 0);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    if (isPosix(opts)) {
      fs.chmodSync(tmpPath, mode);
    }
    fs.renameSync(tmpPath, resolved);
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close failure
      }
    }
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // ignore temp cleanup failure
    }
    throw err;
  }
  return resolved;
}

export function backupBeforeReplace(targetPath, newContent, opts = {}) {
  const resolved = path.resolve(targetPath);
  const mode = opts.mode ?? 0o600;
  let existingStat = null;
  try {
    existingStat = fs.lstatSync(resolved);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') {
      return { ok: false, backedUp: false, backupPath: null, error: err.message };
    }
  }

  if (existingStat !== null) {
    if (existingStat.isSymbolicLink() || !existingStat.isFile()) {
      return {
        ok: false,
        backedUp: false,
        backupPath: null,
        error: 'Target must be a regular non-symlink file',
      };
    }
  }

  const backupPath = `${resolved}.bak`;
  let backedUp = false;

  if (existingStat !== null) {
    try {
      let bakStat = null;
      try {
        bakStat = fs.lstatSync(backupPath);
      } catch (err) {
        if (!err || err.code !== 'ENOENT') throw err;
      }
      if (bakStat !== null && bakStat.isSymbolicLink()) {
        throw new Error(`Refusing to overwrite symlink backup path: ${backupPath}`);
      }
      fs.copyFileSync(resolved, backupPath);
      const bakFd = fs.openSync(backupPath, 'r+');
      try {
        fs.fsyncSync(bakFd);
      } finally {
        fs.closeSync(bakFd);
      }
      if (isPosix(opts)) {
        fs.chmodSync(backupPath, mode);
      }
      backedUp = true;
    } catch (err) {
      return {
        ok: false,
        backedUp: false,
        backupPath,
        error: `Backup failed (target left untouched): ${err.message}`,
      };
    }
  }

  try {
    atomicWriteFsync(resolved, newContent, mode, opts);
  } catch (err) {
    return {
      ok: false,
      backedUp,
      backupPath: backedUp ? backupPath : null,
      error: `Replacement write failed: ${err.message}`,
    };
  }

  return {
    ok: true,
    backedUp,
    backupPath: backedUp ? backupPath : null,
    error: null,
  };
}

function acquireOuterLock(kbHome, opts = {}) {
  const lockPath = path.join(kbHome, '.doctor-fix.lock');
  const posix = isPosix(opts);
  const uid = currentUid(opts);
  try {
    const stat = fs.lstatSync(lockPath);
    if (stat.isSymbolicLink()) {
      throw new Error('Outer lock path must not be a symbolic link');
    }
    if (!stat.isFile()) {
      throw new Error('Outer lock path must be a regular file');
    }
    if (posix && stat.uid !== uid) {
      throw new Error(`Outer lock owner uid ${stat.uid} differs from current user ${uid}`);
    }
    const raw = fs.readFileSync(lockPath, 'utf8').trim();
    if (!/^\d+$/.test(raw)) {
      throw new Error('Outer lock file is empty or unparseable; refusing to unlink');
    }
    const holderPid = Number.parseInt(raw, 10);
    if (holderPid <= 0 || isProcessAlive(holderPid)) {
      throw new Error(`Outer lock is held by active pid ${holderPid}`);
    }
    fs.unlinkSync(lockPath);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') {
      throw err;
    }
  }

  const fd = fs.openSync(lockPath, 'wx', 0o600);
  try {
    fs.writeSync(fd, `${process.pid}\n`, 0, 'utf8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  return lockPath;
}

function releaseOuterLock(lockPath) {
  if (!lockPath) return;
  try {
    const stat = fs.lstatSync(lockPath);
    if (!stat.isSymbolicLink() && stat.isFile()) {
      fs.unlinkSync(lockPath);
    }
  } catch {
    // Best-effort lock release
  }
}

function appendFixAuditRows(kbHome, rows, opts = {}) {
  if (!Array.isArray(rows) || rows.length === 0) return;
  const auditPath = path.join(kbHome, 'audit.jsonl');
  try {
    const stat = fs.lstatSync(auditPath);
    if (stat.isSymbolicLink() || !stat.isFile()) return;
  } catch (err) {
    if (!err || err.code !== 'ENOENT') return;
  }
  const text = `${rows.map((row) => JSON.stringify(row)).join('\n')}\n`;
  fs.appendFileSync(auditPath, text, { encoding: 'utf8', mode: 0o600 });
  if (isPosix(opts)) {
    fs.chmodSync(auditPath, 0o600);
  }
}

function renderMcpContent(format, spec, existingContent) {
  if (format === 'vscode') return renderVscodeMcpConfig(spec, existingContent);
  if (format === 'json-mcpServers') return renderJsonMcpServersConfig(spec, existingContent);
  if (format === 'toml') return renderTomlMcpConfig(spec, existingContent);
  throw new Error(`Unsupported MCP config format '${format}' for repair`);
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

export async function runFixes(opts = {}) {
  const kbHome = resolveKbHome(opts);
  const uid = currentUid(opts);
  const posix = isPosix(opts);
  const nowIso = () => new Date().toISOString();

  const fixed = [];
  const skipped = [];
  const reported = [];
  const audit = [];

  const recordAudit = (action, target, outcome, detail) => {
    audit.push({
      ts: nowIso(),
      kind: 'doctor_fix',
      action,
      target,
      outcome,
      detail,
    });
  };

  // Case 1: Missing <kbHome> directories -> create with 0700
  const homeResult = ensureDirChain0700(kbHome, opts);
  if (!homeResult.ok) {
    reported.push({
      action: 'create_kb_home_dirs',
      target: kbHome,
      reason: homeResult.reason,
    });
    recordAudit('create_kb_home_dirs', kbHome, 'reported', homeResult.reason);
    return { ok: false, kbHome, fixed, skipped, reported, audit };
  }
  if (homeResult.created) {
    fixed.push({ action: 'create_kb_home_dirs', target: kbHome, mode: '0700' });
    recordAudit('create_kb_home_dirs', kbHome, 'fixed', 'created 0700 directory');
  } else if (posix) {
    const stat = homeResult.stat;
    if (stat.uid !== uid) {
      reported.push({
        action: 'create_kb_home_dirs',
        target: kbHome,
        reason: `owner uid ${stat.uid} differs from current user ${uid}`,
      });
      recordAudit('create_kb_home_dirs', kbHome, 'reported', 'owner mismatch');
      return { ok: false, kbHome, fixed, skipped, reported, audit };
    }
    if ((stat.mode & 0o077) !== 0) {
      fs.chmodSync(kbHome, 0o700);
      fixed.push({ action: 'create_kb_home_dirs', target: kbHome, mode: '0700' });
      recordAudit('create_kb_home_dirs', kbHome, 'fixed', 'tightened kbHome mode to 0700');
    }
  }

  let lockPath = null;
  try {
    lockPath = acquireOuterLock(kbHome, opts);
  } catch (err) {
    reported.push({
      action: 'outer_lock',
      target: path.join(kbHome, '.doctor-fix.lock'),
      reason: err.message,
    });
    recordAudit('outer_lock', kbHome, 'reported', err.message);
    return { ok: false, kbHome, fixed, skipped, reported, audit };
  }

  try {
    const instInfo = resolveInstanceDir({ ...opts, home: kbHome });
    const dPaths = daemonPaths({ ...opts, home: kbHome });

    const requiredDirs = [
      path.join(kbHome, 'cache'),
      path.join(kbHome, 'cache', 'mirrors'),
      path.join(kbHome, 'releases'),
      ...(instInfo.isDefault ? [] : [instInfo.instancesRoot, instInfo.instanceDir]),
    ];

    for (const dirPath of requiredDirs) {
      const res = ensureDirChain0700(dirPath, opts);
      if (!res.ok) {
        reported.push({ action: 'create_kb_home_dirs', target: dirPath, reason: res.reason });
        recordAudit('create_kb_home_dirs', dirPath, 'reported', res.reason);
        continue;
      }
      if (res.created) {
        fixed.push({ action: 'create_kb_home_dirs', target: dirPath, mode: '0700' });
        recordAudit('create_kb_home_dirs', dirPath, 'fixed', 'created 0700 directory');
      } else if (posix) {
        const stat = res.stat;
        if (stat.uid !== uid) {
          reported.push({
            action: 'create_kb_home_dirs',
            target: dirPath,
            reason: `owner uid ${stat.uid} differs from current user ${uid}`,
          });
          recordAudit('create_kb_home_dirs', dirPath, 'reported', 'owner mismatch');
        } else if ((stat.mode & 0o077) !== 0) {
          fs.chmodSync(dirPath, 0o700);
          fixed.push({ action: 'create_kb_home_dirs', target: dirPath, mode: '0700' });
          recordAudit('create_kb_home_dirs', dirPath, 'fixed', 'tightened directory mode to 0700');
        }
      }
    }

    // Case 2: Registry or token file mode looser than 0600 -> tighten to 0600 (never loosen; wrong owner -> report only)
    const sensitiveFiles = [
      instInfo.sourcesFile,
      instInfo.endpointsFile,
      instInfo.bindingsFile,
      instInfo.configFile,
      instInfo.metadataFile,
      instInfo.tokenFile,
      ...(Array.isArray(opts.sensitiveFiles) ? opts.sensitiveFiles : []),
    ];

    for (const filePath of sensitiveFiles) {
      const resolved = path.resolve(filePath);
      let stat;
      try {
        stat = fs.lstatSync(resolved);
      } catch (err) {
        if (err && err.code === 'ENOENT') continue;
        reported.push({ action: 'tighten_file_mode_0600', target: resolved, reason: err.message });
        recordAudit('tighten_file_mode_0600', resolved, 'reported', err.message);
        continue;
      }
      if (stat.isSymbolicLink() || !stat.isFile()) {
        reported.push({
          action: 'tighten_file_mode_0600',
          target: resolved,
          reason: 'symlink_or_non_regular_file',
        });
        recordAudit('tighten_file_mode_0600', resolved, 'reported', 'symlink or non-regular file');
        continue;
      }
      if (!posix) continue;
      if (stat.uid !== uid) {
        reported.push({
          action: 'tighten_file_mode_0600',
          target: resolved,
          reason: `owner uid ${stat.uid} differs from current user ${uid}`,
        });
        recordAudit('tighten_file_mode_0600', resolved, 'reported', 'owner mismatch');
        continue;
      }
      const perms = stat.mode & 0o777;
      const tightenedMode = perms & 0o600;
      if (perms !== tightenedMode) {
        fs.chmodSync(resolved, tightenedMode);
        fixed.push({
          action: 'tighten_file_mode_0600',
          target: resolved,
          fromMode: `0${perms.toString(8)}`,
          toMode: `0${tightenedMode.toString(8)}`,
        });
        recordAudit(
          'tighten_file_mode_0600',
          resolved,
          'fixed',
          `tightened 0${perms.toString(8)} to 0${tightenedMode.toString(8)}`
        );
      } else if (perms !== 0o600) {
        // Mode is already tighter (e.g. 0400): never loosen, report only
        reported.push({
          action: 'tighten_file_mode_0600',
          target: resolved,
          reason: `mode 0${perms.toString(8)} is already tighter than 0600; never loosened`,
        });
        recordAudit(
          'tighten_file_mode_0600',
          resolved,
          'reported',
          `tighter mode 0${perms.toString(8)} preserved`
        );
      }
    }

    // Case 3: Dead socket or stale lock -> remove only when lstat shows socket or regular file
    // owned by current user and PID is not alive; otherwise report
    let daemonPid = null;
    try {
      const pidStat = fs.lstatSync(dPaths.pidFile);
      if (!pidStat.isSymbolicLink() && pidStat.isFile()) {
        const rawPid = fs.readFileSync(dPaths.pidFile, 'utf8').trim();
        if (/^\d+$/.test(rawPid)) {
          daemonPid = Number.parseInt(rawPid, 10);
        }
        const ownerOk = !posix || pidStat.uid === uid;
        if (ownerOk && daemonPid !== null && !isProcessAlive(daemonPid)) {
          fs.unlinkSync(dPaths.pidFile);
          fixed.push({
            action: 'remove_dead_socket_or_stale_lock',
            target: dPaths.pidFile,
            kind: 'stale_pid',
            deadPid: daemonPid,
          });
          recordAudit(
            'remove_dead_socket_or_stale_lock',
            dPaths.pidFile,
            'fixed',
            `removed stale pid file for dead pid ${daemonPid}`
          );
        } else if (!ownerOk) {
          reported.push({
            action: 'remove_dead_socket_or_stale_lock',
            target: dPaths.pidFile,
            reason: 'owner_mismatch',
          });
          recordAudit('remove_dead_socket_or_stale_lock', dPaths.pidFile, 'reported', 'owner mismatch');
        }
      } else if (pidStat.isSymbolicLink()) {
        reported.push({
          action: 'remove_dead_socket_or_stale_lock',
          target: dPaths.pidFile,
          reason: 'symlink_rejected',
        });
        recordAudit('remove_dead_socket_or_stale_lock', dPaths.pidFile, 'reported', 'symlink rejected');
      }
    } catch (err) {
      if (err && err.code !== 'ENOENT') {
        reported.push({
          action: 'remove_dead_socket_or_stale_lock',
          target: dPaths.pidFile,
          reason: err.message,
        });
      }
    }

    if (dPaths.transport === 'unix-socket') {
      try {
        const sockStat = fs.lstatSync(dPaths.socketPath);
        if (sockStat.isSymbolicLink()) {
          reported.push({
            action: 'remove_dead_socket_or_stale_lock',
            target: dPaths.socketPath,
            reason: 'symlink_rejected',
          });
          recordAudit('remove_dead_socket_or_stale_lock', dPaths.socketPath, 'reported', 'symlink rejected');
        } else if (!sockStat.isSocket()) {
          reported.push({
            action: 'remove_dead_socket_or_stale_lock',
            target: dPaths.socketPath,
            reason: 'not_a_socket',
          });
          recordAudit('remove_dead_socket_or_stale_lock', dPaths.socketPath, 'reported', 'not a socket');
        } else if (posix && sockStat.uid !== uid) {
          reported.push({
            action: 'remove_dead_socket_or_stale_lock',
            target: dPaths.socketPath,
            reason: 'owner_mismatch',
          });
          recordAudit('remove_dead_socket_or_stale_lock', dPaths.socketPath, 'reported', 'owner mismatch');
        } else {
          const alive = await probeUnixSocketAlive(dPaths.socketPath);
          const pidAlive = daemonPid !== null && isProcessAlive(daemonPid);
          if (!alive && !pidAlive) {
            fs.unlinkSync(dPaths.socketPath);
            fixed.push({
              action: 'remove_dead_socket_or_stale_lock',
              target: dPaths.socketPath,
              kind: 'dead_socket',
            });
            recordAudit(
              'remove_dead_socket_or_stale_lock',
              dPaths.socketPath,
              'fixed',
              'removed dead unix socket'
            );
          } else {
            skipped.push({
              action: 'remove_dead_socket_or_stale_lock',
              target: dPaths.socketPath,
              reason: 'socket_live',
            });
          }
        }
      } catch (err) {
        if (err && err.code !== 'ENOENT') {
          reported.push({
            action: 'remove_dead_socket_or_stale_lock',
            target: dPaths.socketPath,
            reason: err.message,
          });
        }
      }
    }

    const extraLocks = Array.isArray(opts.staleLockPaths) ? opts.staleLockPaths : [];
    for (const candidateLock of extraLocks) {
      const resolvedLock = path.resolve(candidateLock);
      if (resolvedLock === lockPath) continue;
      let lstat;
      try {
        lstat = fs.lstatSync(resolvedLock);
      } catch (err) {
        if (err && err.code === 'ENOENT') continue;
        continue;
      }
      if (lstat.isSymbolicLink() || !lstat.isFile()) {
        reported.push({
          action: 'remove_dead_socket_or_stale_lock',
          target: resolvedLock,
          reason: 'symlink_or_non_regular_file',
        });
        recordAudit('remove_dead_socket_or_stale_lock', resolvedLock, 'reported', 'symlink or non-regular file');
        continue;
      }
      if (posix && lstat.uid !== uid) {
        reported.push({
          action: 'remove_dead_socket_or_stale_lock',
          target: resolvedLock,
          reason: 'owner_mismatch',
        });
        recordAudit('remove_dead_socket_or_stale_lock', resolvedLock, 'reported', 'owner mismatch');
        continue;
      }
      const raw = fs.readFileSync(resolvedLock, 'utf8').trim();
      const holderPid = /^\d+$/.test(raw) ? Number.parseInt(raw, 10) : -1;
      if (holderPid > 0 && !isProcessAlive(holderPid)) {
        fs.unlinkSync(resolvedLock);
        fixed.push({
          action: 'remove_dead_socket_or_stale_lock',
          target: resolvedLock,
          kind: 'stale_lock',
          deadPid: holderPid,
        });
        recordAudit(
          'remove_dead_socket_or_stale_lock',
          resolvedLock,
          'fixed',
          `removed stale lock for dead pid ${holderPid}`
        );
      } else {
        reported.push({
          action: 'remove_dead_socket_or_stale_lock',
          target: resolvedLock,
          reason: holderPid > 0 ? 'holder_pid_alive' : 'unparseable_lock_pid',
        });
        recordAudit('remove_dead_socket_or_stale_lock', resolvedLock, 'reported', 'lock active or unparseable');
      }
    }

    // Case 4: Stale derived index/*.jsonl -> rebuild deterministically from *.md only
    // (temp file, fsync, rename; no .bak needed for derived data)
    const packDirs = new Set();
    if (Array.isArray(opts.packDirs)) {
      for (const dir of opts.packDirs) {
        if (typeof dir === 'string' && dir.trim().length > 0) {
          packDirs.add(path.resolve(dir));
        }
      }
    }
    try {
      const registeredSources = readSources({ home: kbHome, env: opts.env, instance: instInfo.instance });
      for (const src of registeredSources) {
        if (src.enabled !== false && src.transport === 'static-fs' && typeof src.uri === 'string') {
          packDirs.add(path.resolve(src.uri));
        }
      }
    } catch {
      // Registry schema issues are reported by DOC-07.
    }

    for (const packDir of packDirs) {
      let verification;
      try {
        verification = verifyPackIndexes(packDir);
      } catch (err) {
        reported.push({
          action: 'rebuild_stale_index',
          target: packDir,
          reason: err.message,
        });
        recordAudit('rebuild_stale_index', packDir, 'reported', err.message);
        continue;
      }
      if (verification.ok) {
        skipped.push({ action: 'rebuild_stale_index', target: packDir, reason: 'up_to_date' });
        continue;
      }
      const built = buildPackIndexes(packDir, { write: false });
      const idxDirRes = ensureDirChain0700(built.indexDir, opts);
      if (!idxDirRes.ok) {
        reported.push({
          action: 'rebuild_stale_index',
          target: built.indexDir,
          reason: idxDirRes.reason,
        });
        recordAudit('rebuild_stale_index', built.indexDir, 'reported', idxDirRes.reason);
        continue;
      }
      for (const [kind, filePath] of Object.entries(built.files)) {
        atomicWriteFsync(filePath, built.serialized[kind], 0o644, opts);
      }
      fixed.push({
        action: 'rebuild_stale_index',
        target: packDir,
        rebuiltFiles: Object.keys(built.files).length,
      });
      recordAudit(
        'rebuild_stale_index',
        packDir,
        'fixed',
        `rebuilt ${Object.keys(built.files).length} derived index files`
      );
    }

    // Case 5: Generated harness MCP file
    // - If bytes match last generated version -> regenerate cleanly
    // - If bytes differ (user-edited or corrupt) -> backupBeforeReplace (<file>.bak first);
    //   if .bak fails, leave untouched and report
    const mcpTargets = Array.isArray(opts.mcpTargets) ? opts.mcpTargets : [];
    for (const target of mcpTargets) {
      if (!target || !target.filePath || !target.format || !target.spec) continue;
      const filePath = path.resolve(target.filePath);
      const parity = verifyMcpConfigParity(target.format, target.spec, target);
      if (parity.ok) {
        skipped.push({ action: 'resync_generated_mcp_config', target: filePath, reason: 'in_sync' });
        continue;
      }

      let existingStat = null;
      try {
        existingStat = fs.lstatSync(filePath);
      } catch (err) {
        if (!err || err.code !== 'ENOENT') {
          reported.push({ action: 'resync_generated_mcp_config', target: filePath, reason: err.message });
          recordAudit('resync_generated_mcp_config', filePath, 'reported', err.message);
          continue;
        }
      }

      if (existingStat !== null && (existingStat.isSymbolicLink() || !existingStat.isFile())) {
        reported.push({
          action: 'resync_generated_mcp_config',
          target: filePath,
          reason: 'symlink_or_non_regular_file',
        });
        recordAudit('resync_generated_mcp_config', filePath, 'reported', 'symlink rejected');
        continue;
      }

      let existingBuf = null;
      let existingText = null;
      if (existingStat !== null) {
        existingBuf = fs.readFileSync(filePath);
        existingText = existingBuf.toString('utf8');
      }

      let rendered;
      let wasCorrupt = false;
      try {
        rendered = renderMcpContent(target.format, target.spec, existingText);
      } catch {
        // Existing config is corrupt: render clean generated config from scratch
        wasCorrupt = true;
        rendered = renderMcpContent(target.format, target.spec, null);
      }

      const matchesLastGenerated =
        existingBuf !== null &&
        typeof target.lastGeneratedSha256 === 'string' &&
        sha256Hex(existingBuf) === target.lastGeneratedSha256;

      if (existingStat === null || matchesLastGenerated) {
        const parentRes = ensureDirChain0700(path.dirname(filePath), opts);
        if (!parentRes.ok) {
          reported.push({
            action: 'resync_generated_mcp_config',
            target: filePath,
            reason: parentRes.reason,
          });
          recordAudit('resync_generated_mcp_config', filePath, 'reported', parentRes.reason);
          continue;
        }
        atomicWriteFsync(filePath, rendered, 0o600, opts);
        fixed.push({
          action: 'resync_generated_mcp_config',
          target: filePath,
          backedUp: false,
        });
        recordAudit(
          'resync_generated_mcp_config',
          filePath,
          'fixed',
          existingStat === null ? 'created generated MCP config' : 'regenerated unmodified MCP config'
        );
      } else {
        const replaced = backupBeforeReplace(filePath, rendered, { ...opts, mode: 0o600 });
        if (!replaced.ok) {
          reported.push({
            action: 'resync_generated_mcp_config',
            target: filePath,
            reason: replaced.error,
          });
          recordAudit('resync_generated_mcp_config', filePath, 'reported', replaced.error);
          continue;
        }
        fixed.push({
          action: 'resync_generated_mcp_config',
          target: filePath,
          backedUp: replaced.backedUp,
          backupPath: replaced.backupPath,
          wasCorrupt,
        });
        recordAudit(
          'resync_generated_mcp_config',
          filePath,
          'fixed',
          `backed up to ${replaced.backupPath} and resynced MCP config`
        );
      }
    }

    appendFixAuditRows(kbHome, audit, opts);

    return {
      ok: reported.length === 0,
      kbHome,
      fixed,
      skipped,
      reported,
      audit,
    };
  } finally {
    releaseOuterLock(lockPath);
  }
}

export const applyFixes = runFixes;
