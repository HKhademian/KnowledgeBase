import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

import {
  DAEMON_IDLE_TIMEOUT_MS,
  VAULT_AUTO_LOCK_MS,
  daemonPaths,
  detectLegacySocketPath,
} from '../../src/core/constants.mjs';
import {
  readDaemonMetadata,
  writeDaemonMetadata,
  writeSources,
} from '../../src/config/registries.mjs';
import { createDaemonClient } from '../../src/daemon/client.mjs';
import { parseWorkerArgv } from '../../src/cli/daemon-worker.mjs';
import {
  DAEMON_NODE_MEMORY_FLAG,
  createDaemonServer,
} from '../../src/daemon/server.mjs';
import {
  getDaemonStatus,
  listDaemonInstances,
  pruneStaleDaemons,
  readPidFileSafe,
} from '../../src/daemon/registry.mjs';

function makeSandbox() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-multi-'));
  const kbHome = path.join(root, 'home');
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-multi-t-'));
  fs.mkdirSync(kbHome, { mode: 0o700 });
  return {
    root,
    kbHome,
    tmpRoot,
    cleanup() {
      fs.rmSync(root, { recursive: true, force: true });
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    },
  };
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function spawnListentingUnixSocket(socketPath) {
  return new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      [
        '-e',
        'const net=require("node:net");const s=net.createServer();s.listen(process.env.KB_TEST_SOCK,()=>{process.stdout.write("READY\\n");});setInterval(()=>{},1000);',
      ],
      {
        shell: false,
        windowsHide: true,
        env: { ...process.env, KB_TEST_SOCK: socketPath },
        stdio: ['ignore', 'pipe', 'pipe'],
      }
    );
    let out = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error('socket child did not start'));
    }, 5000);
    child.stdout.on('data', (chunk) => {
      out += chunk.toString('utf8');
      if (out.includes('READY')) {
        clearTimeout(timer);
        resolve(child);
      }
    });
    child.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

async function killChild(child) {
  await new Promise((resolve) => {
    child.once('exit', () => resolve());
    child.kill('SIGKILL');
  });
}

test('two instances run concurrently with distinct sockets, isolated tokens, vaults, and cold-start registries', async (t) => {
  if (process.platform === 'win32') {
    t.skip('POSIX socket multi-instance concurrency test');
    return;
  }
  const sb = makeSandbox();
  const defaultServer = createDaemonServer({ kbHome: sb.kbHome, tmpRoot: sb.tmpRoot });
  const workServer = createDaemonServer({
    kbHome: sb.kbHome,
    tmpRoot: sb.tmpRoot,
    instance: 'work',
  });
  try {
    writeSources(
      [
        {
          id: 'default-src',
          backend: 'git',
          transport: 'git-local',
          uri: path.join(sb.root, 'default.git'),
          trust: 'local',
          mode: 'rw',
          enabled: true,
        },
      ],
      { home: sb.kbHome }
    );

    const startedDefault = await defaultServer.start();
    const startedWork = await workServer.start();
    assert.notEqual(startedDefault.socketPath, startedWork.socketPath);
    assert.equal(defaultServer.paths.instance, 'default');
    assert.equal(workServer.paths.instance, 'work');

    // Named instance cold-starts with empty isolated registries and zero seeding from default
    const workDir = path.join(path.resolve(sb.kbHome), 'instances', 'work');
    assert.equal(fs.readFileSync(path.join(workDir, 'sources.jsonl'), 'utf8'), '');
    assert.equal(fs.readFileSync(path.join(workDir, 'endpoints.jsonl'), 'utf8'), '');
    assert.equal(fs.existsSync(path.join(workDir, 'cache', 'mirrors')), false);

    const defaultClient = createDaemonClient({ kbHome: sb.kbHome, tmpRoot: sb.tmpRoot });
    const workClient = createDaemonClient({
      kbHome: sb.kbHome,
      tmpRoot: sb.tmpRoot,
      instance: 'work',
    });
    assert.equal((await defaultClient.ping()).pong, true);
    assert.equal((await workClient.ping()).pong, true);

    // Cross-instance token rejection: token from default fails on work
    const defaultToken = fs.readFileSync(defaultServer.paths.tokenFile, 'utf8').trim();
    const workToken = fs.readFileSync(workServer.paths.tokenFile, 'utf8').trim();
    assert.notEqual(defaultToken, workToken);
    const crossClient = createDaemonClient({
      kbHome: sb.kbHome,
      tmpRoot: sb.tmpRoot,
      instance: 'work',
      token: defaultToken,
    });
    await assert.rejects(
      () => crossClient.health(),
      (err) => err.code === 'KB_DAEMON_AUTH_REJECTED'
    );

    // RAM vault isolation across instances
    await defaultClient.unlockSecret('vault/shared-ref', 'default-only-secret');
    assert.equal((await defaultClient.getSecret('vault/shared-ref')).unlocked, true);
    assert.equal((await workClient.getSecret('vault/shared-ref')).unlocked, false);
    assert.equal(defaultServer.vaultSize, 1);
    assert.equal(workServer.vaultSize, 0);

    // Default expire for unlocked vault entries honors VAULT_AUTO_LOCK_MS
    const unlockRes = await workClient.unlockSecret('vault/work-ref', 'work-secret');
    assert.ok(unlockRes.expiresAt > Date.now());
    assert.ok(unlockRes.expiresAt - Date.now() <= VAULT_AUTO_LOCK_MS);
    assert.equal(workServer.vaultSize, 1);

    const statuses = await listDaemonInstances({ home: sb.kbHome, tmpRoot: sb.tmpRoot });
    assert.deepEqual(
      statuses.instances.map((s) => s.instance).sort(),
      ['default', 'work']
    );
    for (const status of statuses.instances) {
      assert.equal(status.running, true);
      assert.equal(status.state, 'running');
    }

    await defaultClient.shutdown();
    await workClient.shutdown();
    await defaultServer.waitForExit();
    await workServer.waitForExit();
  } finally {
    await defaultServer.stop();
    await workServer.stop();
    sb.cleanup();
  }
});

test('EADDRINUSE with a live listener exits E_ALREADY_RUNNING and preserves socket/token/pid', async (t) => {
  if (process.platform === 'win32') {
    t.skip('POSIX socket test');
    return;
  }
  const sb = makeSandbox();
  const server = createDaemonServer({ kbHome: sb.kbHome, tmpRoot: sb.tmpRoot, token: 'a'.repeat(64) });
  try {
    const started = await server.start();
    const tokenBefore = fs.readFileSync(server.paths.tokenFile, 'utf8');
    const pidBefore = fs.readFileSync(server.paths.pidFile, 'utf8');
    const sockInodeBefore = fs.lstatSync(started.socketPath).ino;

    const duplicate = createDaemonServer({ kbHome: sb.kbHome, tmpRoot: sb.tmpRoot });
    await assert.rejects(
      () => duplicate.start(),
      (err) => err.code === 'E_ALREADY_RUNNING'
    );
    assert.equal(fs.existsSync(started.socketPath), true);
    assert.equal(fs.lstatSync(started.socketPath).ino, sockInodeBefore);
    assert.equal(fs.readFileSync(server.paths.tokenFile, 'utf8'), tokenBefore);
    assert.equal(fs.readFileSync(server.paths.pidFile, 'utf8'), pidBefore);
  } finally {
    await server.stop();
    sb.cleanup();
  }
});

test('ECONNREFUSED + lstat-valid dead socket unlinks once, is authoritative over live PID, and live legacy socket refuses start', async (t) => {
  if (process.platform === 'win32') {
    t.skip('POSIX socket test');
    return;
  }
  const sb = makeSandbox();
  const paths = daemonPaths({ home: sb.kbHome, tmpRoot: sb.tmpRoot });
  fs.mkdirSync(paths.dir, { mode: 0o700 });
  fs.chmodSync(paths.dir, 0o700);

  // Leave a dead socket file behind by killing a listener child process.
  const child = await spawnListentingUnixSocket(paths.socketPath);
  await killChild(child);
  const deadStat = fs.lstatSync(paths.socketPath);
  assert.equal(deadStat.isSocket(), true);
  fs.chmodSync(paths.socketPath, 0o600);

  // A live PID recorded next to the dead socket must NOT block ECONNREFUSED cleanup.
  const livePid = process.pid;
  fs.writeFileSync(paths.pidFile, `${livePid}\n`, { encoding: 'utf8', mode: 0o600 });
  fs.writeFileSync(paths.tokenFile, `${'b'.repeat(64)}\n`, { encoding: 'utf8', mode: 0o600 });
  if (process.platform !== 'win32') {
    fs.chmodSync(paths.pidFile, 0o600);
    fs.chmodSync(paths.tokenFile, 0o600);
  }

  const server = createDaemonServer({ kbHome: sb.kbHome, tmpRoot: sb.tmpRoot });
  let started;
  try {
    started = await server.start();
    assert.equal(started.stalePidCleaned, livePid);
    const client = createDaemonClient({ kbHome: sb.kbHome, tmpRoot: sb.tmpRoot });
    assert.equal((await client.ping()).pong, true);
  } finally {
    await server.stop();
  }
  assert.equal(fs.existsSync(started.socketPath), false);

  // Live legacy endpoint refuses start with remediation and is never deleted
  const legacyPath = detectLegacySocketPath({ home: sb.kbHome, tmpRoot: sb.tmpRoot });
  const legacyChild = await spawnListentingUnixSocket(legacyPath);
  fs.chmodSync(legacyPath, 0o600);
  try {
    const blocked = createDaemonServer({ kbHome: sb.kbHome, tmpRoot: sb.tmpRoot, instance: 'work' });
    await assert.rejects(
      () => blocked.start(),
      (err) =>
        err.code === 'KB_DAEMON_LEGACY_CONFLICT' &&
        /legacy/i.test(err.message) &&
        /stop|replace/i.test(err.message)
    );
    assert.equal(fs.existsSync(legacyPath), true);
  } finally {
    await killChild(legacyChild);
    try {
      fs.unlinkSync(legacyPath);
    } catch {
      // ignore
    }
    sb.cleanup();
  }
});

test('idle exit waits for activeRequests === 0, wipes the RAM vault, and metadata writes are throttled', async (t) => {
  if (process.platform === 'win32') {
    t.skip('POSIX socket test');
    return;
  }
  const sb = makeSandbox();
  let fakeNowMs = 1_800_000_000_000;
  let releaseLoader;
  const loaderEntered = new Promise((resolve) => {
    releaseLoader = resolve;
  });
  let finishLoader;
  const loaderGate = new Promise((resolve) => {
    finishLoader = resolve;
  });
  const server = createDaemonServer({
    kbHome: sb.kbHome,
    tmpRoot: sb.tmpRoot,
    idleTimeout: '10s',
    now: () => fakeNowMs,
    indexLoader: async () => {
      releaseLoader();
      await loaderGate;
      return { entries: [] };
    },
  });
  let started;
  try {
    started = await server.start();
    assert.equal(fs.existsSync(started.metadataFile), true, 'daemon.json must be written at start');
    const client = createDaemonClient({
      kbHome: sb.kbHome,
      tmpRoot: sb.tmpRoot,
      timeoutMs: 1500,
    });
    await client.unlockSecret('vault/idle', 'wipe-me-on-idle');
    assert.equal(server.vaultSize, 1);

    const slowRequest = client.request('index.query', { key: 'slow-pack', query: {} });
    await loaderEntered;
    fakeNowMs += 15_000;
    assert.equal(server.isRunning(), true, 'daemon must not exit mid-request');
    assert.equal(server.activeRequests, 1);
    finishLoader();
    await slowRequest;
    const exitOutcome = await server.waitForExit();
    assert.equal(exitOutcome.reason, 'idle');
    assert.equal(server.isRunning(), false);
    assert.equal(server.vaultSize, 0);
    assert.equal(fs.existsSync(started.socketPath), false);
    assert.equal(fs.existsSync(started.metadataFile), false);
  } finally {
    finishLoader();
    await server.stop();
    sb.cleanup();
  }

  // Programmatic idleTimeoutMs outside [10_000, 86_400_000] is rejected with IdleTimeoutError
  const sbReject = makeSandbox();
  try {
    for (const invalidMs of [500, 9999, 86_400_001, 0, -1, 10_000.5]) {
      assert.throws(
        () =>
          createDaemonServer({
            kbHome: sbReject.kbHome,
            tmpRoot: sbReject.tmpRoot,
            idleTimeoutMs: invalidMs,
          }),
        (err) => err && err.name === 'IdleTimeoutError' && err.code === 'E_INVALID_IDLE_TIMEOUT'
      );
    }
    const disabledServer = createDaemonServer({
      kbHome: sbReject.kbHome,
      tmpRoot: sbReject.tmpRoot,
      idleTimeoutMs: null,
    });
    assert.equal(disabledServer.idleTimeoutMs, null);
  } finally {
    sbReject.cleanup();
  }

  // Metadata write throttle + start-time TTL fields
  const sb2 = makeSandbox();
  let nowMs = 1_800_000_000_000;
  const server2 = createDaemonServer({
    kbHome: sb2.kbHome,
    tmpRoot: sb2.tmpRoot,
    now: () => nowMs,
  });
  try {
    await server2.start();
    assert.equal(server2.idleTimeoutMs, DAEMON_IDLE_TIMEOUT_MS);
    const first = readDaemonMetadata({ home: sb2.kbHome, env: {} });
    assert.equal(first.schemaVersion, 1);
    assert.equal(first.instance, 'default');
    assert.equal(first.idleTimeoutMs, 3_600_000);
    assert.equal(Date.parse(first.expiresAt) - Date.parse(first.lastActivityAt), 3_600_000);
    assert.equal(server2.metadataWriteCount, 1);
    assert.equal(Object.keys(first).sort().join(','), [
      'expiresAt',
      'idleTimeoutMs',
      'instance',
      'lastActivityAt',
      'pid',
      'schemaVersion',
      'startedAt',
      'updatedAt',
    ].sort().join(','));

    const client = createDaemonClient({ kbHome: sb2.kbHome, tmpRoot: sb2.tmpRoot });
    nowMs += 5_000;
    await client.ping();
    assert.equal(server2.metadataWriteCount, 1, 'rewrites under 60s must be throttled');
    nowMs += 61_000;
    await client.ping();
    assert.equal(server2.metadataWriteCount, 2, 'rewrites at >= 60s must refresh activity');
    const second = readDaemonMetadata({ home: sb2.kbHome, env: {} });
    assert.ok(Date.parse(second.lastActivityAt) > Date.parse(first.lastActivityAt));
    assert.equal(Date.parse(second.expiresAt) - Date.parse(second.lastActivityAt), 3_600_000);

    // Binding idleTimeout never overrides vault auto-lock
    const unlock = await client.unlockSecret('vault/bound', 'secret-value');
    assert.equal(unlock.expiresAt - nowMs, VAULT_AUTO_LOCK_MS);
  } finally {
    await server2.stop();
    sb2.cleanup();
  }
});

test('pruneStaleDaemons lstat-validates sockets, removes dead instance artifacts, and never touches live daemons or symlinks', async (t) => {
  if (process.platform === 'win32') {
    t.skip('POSIX socket prune test');
    return;
  }
  const sb = makeSandbox();
  const live = createDaemonServer({ kbHome: sb.kbHome, tmpRoot: sb.tmpRoot });
  try {
    const startedLive = await live.start();

    // Create stale dead socket for a named instance
    const stalePaths = daemonPaths({
      home: sb.kbHome,
      tmpRoot: sb.tmpRoot,
      instance: 'stale',
    });
    fs.mkdirSync(path.dirname(stalePaths.instanceDir), { recursive: true, mode: 0o700 });
    fs.mkdirSync(stalePaths.instanceDir, { recursive: true, mode: 0o700 });
    fs.chmodSync(stalePaths.instanceDir, 0o700);
    if (process.platform !== 'win32') {
      const parentDir = path.dirname(stalePaths.instanceDir);
      fs.chmodSync(parentDir, 0o700);
      fs.chmodSync(sb.kbHome, 0o700);
    }
    const child = await spawnListentingUnixSocket(stalePaths.socketPath);
    await killChild(child);
    fs.chmodSync(stalePaths.socketPath, 0o600);
    const deadPid = execFileSync(
      process.execPath,
      ['-e', 'process.stdout.write(String(process.pid))'],
      { encoding: 'utf8', shell: false, windowsHide: true }
    ).trim();
    fs.writeFileSync(stalePaths.pidFile, `${deadPid}\n`, { encoding: 'utf8', mode: 0o600 });
    fs.writeFileSync(stalePaths.tokenFile, `${'c'.repeat(64)}\n`, { encoding: 'utf8', mode: 0o600 });
    writeDaemonMetadata(
      {
        schemaVersion: 1,
        instance: 'stale',
        pid: Number.parseInt(deadPid, 10),
        startedAt: '2026-12-31T00:00:00Z',
        updatedAt: '2026-12-31T00:00:00Z',
        idleTimeoutMs: 3_600_000,
        lastActivityAt: '2026-12-31T00:00:00Z',
        expiresAt: null,
      },
      { home: sb.kbHome, instance: 'stale' }
    );
    if (process.platform !== 'win32') {
      fs.chmodSync(stalePaths.pidFile, 0o600);
      fs.chmodSync(stalePaths.tokenFile, 0o600);
    }

    // Create symlink socket for another instance: must be skipped and target preserved
    const symPaths = daemonPaths({ home: sb.kbHome, tmpRoot: sb.tmpRoot, instance: 'sym' });
    fs.mkdirSync(symPaths.instanceDir, { recursive: true, mode: 0o700 });
    const symTarget = path.join(sb.root, 'do-not-delete.txt');
    fs.writeFileSync(symTarget, 'keep', 'utf8');
    fs.symlinkSync(symTarget, symPaths.socketPath);

    const result = await pruneStaleDaemons({ home: sb.kbHome, tmpRoot: sb.tmpRoot });
    assert.equal(result.pruned.some((p) => p.instance === 'stale'), true);
    assert.equal(fs.existsSync(stalePaths.socketPath), false);
    assert.equal(fs.existsSync(stalePaths.pidFile), false);
    assert.equal(fs.existsSync(stalePaths.tokenFile), false);
    assert.equal(fs.existsSync(stalePaths.metadataFile), false);

    assert.equal(result.skipped.some((s) => s.instance === 'default' && s.reason === 'live'), true);
    assert.equal(fs.existsSync(startedLive.socketPath), true);
    assert.equal(result.skipped.some((s) => s.instance === 'sym'), true);
    assert.equal(fs.existsSync(symTarget), true);
    assert.equal(fs.lstatSync(symPaths.socketPath).isSymbolicLink(), true);

    const statuses = await listDaemonInstances({ home: sb.kbHome, tmpRoot: sb.tmpRoot });
    const defaultStatus = statuses.instances.find((s) => s.instance === 'default');
    assert.equal(defaultStatus.state, 'running');
    const status = await getDaemonStatus({ home: sb.kbHome, tmpRoot: sb.tmpRoot });
    assert.equal(status.state, 'running');
  } finally {
    await live.stop();
    sb.cleanup();
  }
});

test('worker argv parses --cwd and rejects invalid values without leaking paths', () => {
  assert.deepEqual(
    parseWorkerArgv(['--home', '/tmp/kb-home', '--instance', 'work', '--cwd', '/tmp/project']),
    { home: '/tmp/kb-home', instance: 'work', cwd: '/tmp/project' }
  );
  assert.throws(
    () => parseWorkerArgv(['--cwd', '']),
    (err) => /Invalid --cwd value/.test(err.message)
  );
  assert.throws(
    () => parseWorkerArgv(['--cwd', '   ']),
    (err) => /Invalid --cwd value/.test(err.message)
  );
  assert.throws(
    () => parseWorkerArgv(['--cwd', '/secret/path\0evil']),
    (err) => /Invalid --cwd value/.test(err.message) && !err.message.includes('/secret/path')
  );
  assert.throws(
    () => parseWorkerArgv(['--cwd']),
    (err) => /Unknown daemon worker argument: --cwd/.test(err.message)
  );
});

test('daemon start fails closed when daemon.json is a symlink and cleans up runtime files', async (t) => {
  if (process.platform === 'win32') {
    t.skip('POSIX symlink test');
    return;
  }
  const sb = makeSandbox();
  try {
    const paths = daemonPaths({ home: sb.kbHome, tmpRoot: sb.tmpRoot, instance: 'work' });
    const target = path.join(sb.root, 'spoofed-daemon.json');
    fs.writeFileSync(target, '', { encoding: 'utf8', mode: 0o600 });
    fs.mkdirSync(path.dirname(paths.instanceDir), { recursive: true, mode: 0o700 });
    fs.mkdirSync(paths.instanceDir, { recursive: true, mode: 0o700 });
    fs.chmodSync(paths.instanceDir, 0o700);
    fs.symlinkSync(target, paths.metadataFile);

    const server = createDaemonServer({
      kbHome: sb.kbHome,
      tmpRoot: sb.tmpRoot,
      instance: 'work',
    });
    await assert.rejects(
      () => server.start(),
      (err) =>
        err &&
        err.code === 'KB_DAEMON_METADATA_WRITE_FAILED' &&
        /daemon\.json/.test(err.message)
    );
    assert.equal(server.isRunning(), false);
    assert.equal(fs.existsSync(paths.socketPath), false);
    assert.equal(fs.existsSync(paths.tokenFile), false);
    assert.equal(fs.existsSync(paths.pidFile), false);
    assert.equal(fs.lstatSync(paths.metadataFile).isSymbolicLink(), true);
  } finally {
    sb.cleanup();
  }
});

test('readPidFileSafe tolerates concurrent unlink races and win32 delete-pending errors without weakening POSIX failures', (t) => {
  const sb = makeSandbox();
  try {
    const pidFile = path.join(sb.root, 'daemon.pid');
    fs.writeFileSync(pidFile, '12345\n', 'utf8');
    const resolvedPid = path.resolve(pidFile);
    const origReadFileSync = fs.readFileSync.bind(fs);
    const origLstatSync = fs.lstatSync.bind(fs);

    const makeErrno = (code) => Object.assign(new Error(`simulated ${code}`), { code });

    // ENOENT between lstatSync and readFileSync (shutdown unlink race on any platform).
    const readMock = t.mock.method(fs, 'readFileSync', (filePath, ...rest) => {
      if (path.resolve(String(filePath)) === resolvedPid) {
        throw makeErrno('ENOENT');
      }
      return origReadFileSync(filePath, ...rest);
    });
    assert.deepEqual(readPidFileSafe(pidFile, { uid: process.getuid?.() ?? 0, checkPosix: false }), {
      exists: false,
      pid: null,
    });

    // Windows DELETE_PENDING (EBUSY / EPERM) on readFileSync returns busy on win32, throws on POSIX.
    readMock.mock.mockImplementation((filePath, ...rest) => {
      if (path.resolve(String(filePath)) === resolvedPid) {
        throw makeErrno('EPERM');
      }
      return origReadFileSync(filePath, ...rest);
    });
    assert.deepEqual(
      readPidFileSafe(pidFile, { checkPosix: false, platform: 'win32' }),
      { exists: true, invalid: true, busy: true, pid: null }
    );
    assert.throws(
      () => readPidFileSafe(pidFile, { checkPosix: false, platform: 'linux' }),
      (err) => err && err.code === 'EPERM'
    );

    // Non-transient EACCES still throws even on win32.
    readMock.mock.mockImplementation((filePath, ...rest) => {
      if (path.resolve(String(filePath)) === resolvedPid) {
        throw makeErrno('EACCES');
      }
      return origReadFileSync(filePath, ...rest);
    });
    assert.throws(
      () => readPidFileSafe(pidFile, { checkPosix: false, platform: 'win32' }),
      (err) => err && err.code === 'EACCES'
    );

    // Windows DELETE_PENDING (EBUSY) on lstatSync returns busy on win32, throws on POSIX.
    readMock.mock.restore();
    t.mock.method(fs, 'lstatSync', (filePath, ...rest) => {
      if (path.resolve(String(filePath)) === resolvedPid) {
        throw makeErrno('EBUSY');
      }
      return origLstatSync(filePath, ...rest);
    });
    assert.deepEqual(
      readPidFileSafe(pidFile, { checkPosix: false, platform: 'win32' }),
      { exists: true, invalid: true, busy: true, pid: null }
    );
    assert.throws(
      () => readPidFileSafe(pidFile, { checkPosix: false, platform: 'linux' }),
      (err) => err && err.code === 'EBUSY'
    );
  } finally {
    sb.cleanup();
  }
});
