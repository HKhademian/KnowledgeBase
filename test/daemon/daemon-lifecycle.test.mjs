import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';

import {
  DAEMON_FALLBACK_TIMEOUT_MS,
  DAEMON_IDLE_TIMEOUT_MS,
  DAEMON_MAX_OLD_SPACE_MB,
  POSIX_SUN_PATH_MAX_BYTES,
  daemonPaths,
} from '../../src/core/constants.mjs';
import { serializeLine1Header } from '../../src/core/header.mjs';
import { serializeJsonl } from '../../src/core/jsonl.mjs';
import { createDaemonClient } from '../../src/daemon/client.mjs';
import {
  DAEMON_NODE_MEMORY_FLAG,
  DaemonIndexLruCache,
  createDaemonServer,
} from '../../src/daemon/server.mjs';
import { buildPackIndexes } from '../../src/pack/indexer.mjs';

const EXEC_OPTS = {
  encoding: 'utf8',
  shell: false,
  windowsHide: true,
};

async function withDaemonSandbox(fn) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kbd-'));
  const kbHome = path.join(root, 'home');
  const tmpRoot = path.join(root, 'tmp');
  fs.mkdirSync(kbHome, { mode: 0o700 });
  fs.mkdirSync(tmpRoot, { mode: 0o700 });
  try {
    return await fn({ root, kbHome, tmpRoot });
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

function createSamplePackOnDisk(baseDir, packId = 'alpha-docs') {
  const packDir = path.join(baseDir, packId);
  fs.mkdirSync(path.join(packDir, 'guides'), { recursive: true });

  const manifest = {
    schemaVersion: 1,
    packId,
    title: 'Alpha Knowledge Pack',
    version: '1.0.0',
    trust: 'official',
    entryCount: 2,
    updatedAt: '2026-12-30T10:00:00Z',
  };
  fs.writeFileSync(path.join(packDir, 'pack.jsonl'), serializeJsonl([manifest]), 'utf8');

  const doc1 = serializeLine1Header(
    {
      id: `${packId}/getting-started`,
      title: 'Getting Started Guide',
      category: 'onboarding',
      tags: ['setup', 'quickstart'],
      phrases: ['getting started', 'initial setup'],
      updatedAt: '2026-12-30T10:00:00Z',
    },
    '# Getting Started\n\nDetailed body prose that stays out of lean RAM indexes.\n'
  );
  fs.writeFileSync(path.join(packDir, 'guides', 'getting-started.md'), doc1, 'utf8');

  const doc2 = serializeLine1Header(
    {
      id: `${packId}/storage-architecture`,
      title: 'Storage Architecture Overview',
      category: 'architecture',
      tags: ['storage', 'cas'],
      phrases: ['atomic cas pointer', 'sharded storage'],
      updatedAt: '2026-12-30T11:00:00Z',
    },
    '# Storage Architecture\n\nBody prose excluded from RAM index.\n'
  );
  fs.writeFileSync(path.join(packDir, 'guides', 'storage-architecture.md'), doc2, 'utf8');

  buildPackIndexes(packDir);
  return packDir;
}

function createBareRepoWithCommit(rootDir) {
  const bareDir = path.join(rootDir, 'repo.git');
  const workDir = path.join(rootDir, 'work');
  fs.mkdirSync(bareDir, { recursive: true });
  fs.mkdirSync(workDir, { recursive: true });

  execFileSync('git', ['init', '--bare', '-q', '--initial-branch=main', bareDir], EXEC_OPTS);
  execFileSync('git', ['init', '-q', '--initial-branch=main', workDir], EXEC_OPTS);
  execFileSync('git', ['-C', workDir, 'config', 'user.name', 'KB Test'], EXEC_OPTS);
  execFileSync('git', ['-C', workDir, 'config', 'user.email', 'kb@example.invalid'], EXEC_OPTS);

  fs.writeFileSync(path.join(workDir, 'README.md'), '# Pack Repo\n', 'utf8');
  execFileSync('git', ['-C', workDir, 'add', 'README.md'], EXEC_OPTS);
  execFileSync('git', ['-C', workDir, 'commit', '-q', '-m', 'feat: initial commit'], EXEC_OPTS);
  execFileSync('git', ['-C', workDir, 'remote', 'add', 'origin', bareDir], EXEC_OPTS);
  execFileSync('git', ['-C', workDir, 'push', '-q', 'origin', 'main'], EXEC_OPTS);

  const sha1 = execFileSync('git', ['--git-dir', bareDir, 'rev-parse', 'HEAD'], EXEC_OPTS).trim();
  return { bareDir, workDir, sha1 };
}

function collectAllFilesRecursive(dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, entry.name);
    const st = fs.lstatSync(abs);
    if (st.isDirectory()) {
      out.push(...collectAllFilesRecursive(abs));
    } else if (st.isFile()) {
      out.push(abs);
    }
  }
  return out;
}

test('TC-P1-05: daemon constants and runtime flags match Phase 1 spec', () => {
  assert.equal(DAEMON_MAX_OLD_SPACE_MB, 128);
  assert.equal(DAEMON_NODE_MEMORY_FLAG, '--max-old-space-size=128');
  assert.equal(DAEMON_IDLE_TIMEOUT_MS, 3_600_000);
  assert.equal(DAEMON_FALLBACK_TIMEOUT_MS, 150);
  assert.equal(POSIX_SUN_PATH_MAX_BYTES, 104);
});

test('TC-P1-05: start, ping, health, index reload/get/query, and clean shutdown', async () => {
  await withDaemonSandbox(async ({ root, kbHome, tmpRoot }) => {
    const expectedPaths = daemonPaths({ home: kbHome, tmpRoot });
    assert.ok(Buffer.byteLength(expectedPaths.socketPath, 'utf8') <= 104);

    const packDir = createSamplePackOnDisk(root, 'alpha-docs');

    const server = createDaemonServer({ kbHome, tmpRoot, maxEntries: 16 });
    const started = await server.start();
    try {
      assert.equal(server.isRunning(), true);
      assert.equal(started.socketPath, expectedPaths.socketPath);

      if (process.platform !== 'win32') {
        const dirStat = fs.lstatSync(expectedPaths.dir);
        assert.equal(dirStat.isSymbolicLink(), false);
        assert.equal(dirStat.mode & 0o777, 0o700);

        const sockStat = fs.lstatSync(expectedPaths.socketPath);
        assert.equal(sockStat.isSymbolicLink(), false);
        assert.equal(sockStat.isSocket(), true);
        assert.equal(sockStat.mode & 0o777, 0o600);

        const tokenStat = fs.lstatSync(expectedPaths.tokenFile);
        assert.equal(tokenStat.isSymbolicLink(), false);
        assert.equal(tokenStat.mode & 0o777, 0o600);

        const pidStat = fs.lstatSync(expectedPaths.pidFile);
        assert.equal(pidStat.isSymbolicLink(), false);
        assert.equal(pidStat.mode & 0o777, 0o600);
      }

      const client = createDaemonClient({ kbHome, tmpRoot });
      assert.equal(client.timeoutMs, 150);

      const pong = await client.ping();
      assert.equal(pong.pong, true);
      assert.equal(pong.pid, process.pid);

      const reloadRes = await client.reloadIndex('alpha-docs', { packDir });
      assert.equal(reloadRes.reloaded, true);
      assert.equal(reloadRes.entryCount, 2);

      const getRes = await client.getIndex('alpha-docs');
      assert.equal(getRes.hit, true);
      assert.equal(getRes.value.packId, 'alpha-docs');
      assert.equal(getRes.value.entries.length, 2);
      for (const cachedEntry of getRes.value.entries) {
        assert.equal(cachedEntry.bodyMd, undefined, 'Lean RAM index must exclude Markdown prose');
      }

      const queryRes = await client.queryIndex('alpha-docs', { tag: 'quickstart' });
      assert.equal(queryRes.hit, true);
      assert.equal(queryRes.total, 1);
      assert.equal(queryRes.entries[0].id, 'alpha-docs/getting-started');
      assert.equal(queryRes.entries[0].bodyMd, undefined);

      const health = await client.health();
      assert.equal(health.ok, true);
      assert.equal(health.maxOldSpaceMb, 128);
      assert.equal(health.cache.entries, 1);

      const shut = await client.shutdown();
      assert.equal(shut.shuttingDown, true);
      const exitInfo = await server.waitForExit();
      assert.equal(exitInfo.reason, 'shutdown');
      assert.equal(server.isRunning(), false);

      assert.equal(fs.existsSync(expectedPaths.socketPath), false);
      assert.equal(fs.existsSync(expectedPaths.tokenFile), false);
      assert.equal(fs.existsSync(expectedPaths.pidFile), false);
    } finally {
      await server.stop();
    }
  });
});

test('TC-P1-05: bounded LRU index cache enforces maxEntries, maxBytes, and LRU promotion', async () => {
  const byteBounded = new DaemonIndexLruCache({ maxEntries: 10, maxBytes: 360 });
  byteBounded.set('k1', { entries: [{ id: 'p/1', title: 'A'.repeat(90) }] });
  byteBounded.set('k2', { entries: [{ id: 'p/2', title: 'B'.repeat(90) }] });
  assert.equal(byteBounded.size, 2);
  assert.equal(byteBounded.evictionCount, 0);

  // Promote k1 to most-recently-used so k2 is evicted next
  assert.ok(byteBounded.get('k1'));
  byteBounded.set('k3', { entries: [{ id: 'p/3', title: 'C'.repeat(90) }] });
  assert.equal(byteBounded.has('k1'), true);
  assert.equal(byteBounded.has('k2'), false);
  assert.equal(byteBounded.has('k3'), true);
  assert.equal(byteBounded.evictionCount, 1);
  assert.ok(byteBounded.bytes <= 360);

  assert.throws(
    () => byteBounded.set('huge', { blob: 'X'.repeat(500) }),
    /exceeds cache maxBytes/
  );

  await withDaemonSandbox(async ({ kbHome, tmpRoot }) => {
    const server = createDaemonServer({ kbHome, tmpRoot, maxEntries: 2, maxBytes: 64 * 1024 });
    await server.start();
    try {
      const client = createDaemonClient({ kbHome, tmpRoot });

      await client.reloadIndex('pack-1', {
        packId: 'pack-1',
        trust: 'team',
        entries: [
          {
            id: 'pack-1/a',
            title: 'First Pack Doc',
            category: 'ref',
            tags: ['one'],
            phrases: ['first'],
            updatedAt: '2026-12-30T10:00:00Z',
          },
        ],
      });
      await client.reloadIndex('pack-2', {
        packId: 'pack-2',
        trust: 'team',
        entries: [
          {
            id: 'pack-2/b',
            title: 'Second Pack Doc',
            category: 'ref',
            tags: ['two'],
            phrases: ['second'],
            updatedAt: '2026-12-30T10:00:00Z',
          },
        ],
      });

      const touch1 = await client.queryIndex('pack-1', { tag: 'one' });
      assert.equal(touch1.total, 1);

      const reload3 = await client.reloadIndex('pack-3', {
        packId: 'pack-3',
        trust: 'team',
        entries: [
          {
            id: 'pack-3/c',
            title: 'Third Pack Doc',
            category: 'ref',
            tags: ['three'],
            phrases: ['third'],
            updatedAt: '2026-12-30T10:00:00Z',
          },
        ],
      });
      assert.equal(reload3.cache.entries, 2);
      assert.equal(reload3.cache.evictionCount, 1);

      const get1 = await client.getIndex('pack-1');
      assert.equal(get1.hit, true);

      const get2 = await client.getIndex('pack-2');
      assert.equal(get2.hit, false);
      assert.equal(get2.value, null);
    } finally {
      await server.stop();
    }
  });
});

test('TC-P1-05: bare-repo ref.check achieves < 0.05 ms warm check and detects ref updates & packed-refs', async () => {
  await withDaemonSandbox(async ({ root, kbHome, tmpRoot }) => {
    const { bareDir, workDir, sha1 } = createBareRepoWithCommit(root);

    const server = createDaemonServer({ kbHome, tmpRoot });
    await server.start();
    try {
      const client = createDaemonClient({ kbHome, tmpRoot });

      const coldIpc = await client.checkRef(bareDir);
      assert.equal(coldIpc.sha, sha1);
      assert.equal(coldIpc.cached, false);
      assert.equal(coldIpc.targetRef, 'refs/heads/main');

      const warmIpc = await client.checkRef(bareDir);
      assert.equal(warmIpc.sha, sha1);
      assert.equal(warmIpc.cached, true);

      // Warm sub-millisecond benchmark on daemon ref checker (< 0.05 ms)
      for (let w = 0; w < 50; w += 1) {
        server.checkRef(bareDir);
      }
      const iterations = 400;
      const samples = [];
      const t0 = performance.now();
      for (let i = 0; i < iterations; i += 1) {
        const res = server.checkRef(bareDir);
        assert.equal(res.sha, sha1);
        assert.equal(res.cached, true);
        samples.push(res.durationMs);
      }
      const avgWallMs = (performance.now() - t0) / iterations;
      samples.sort((a, b) => a - b);
      const medianMs = samples[Math.floor(samples.length / 2)];

      assert.ok(
        medianMs < 0.05,
        `Expected warm bare-repo ref check median < 0.05 ms, got ${medianMs.toFixed(4)} ms (avg ${avgWallMs.toFixed(4)} ms)`
      );

      // Push a second commit and verify immediate invalidation (zero stale SHA)
      fs.writeFileSync(path.join(workDir, 'SECOND.md'), 'second\n', 'utf8');
      execFileSync('git', ['-C', workDir, 'add', 'SECOND.md'], EXEC_OPTS);
      execFileSync('git', ['-C', workDir, 'commit', '-q', '-m', 'feat: second commit'], EXEC_OPTS);
      execFileSync('git', ['-C', workDir, 'push', '-q', 'origin', 'main'], EXEC_OPTS);
      const sha2 = execFileSync('git', ['--git-dir', bareDir, 'rev-parse', 'HEAD'], EXEC_OPTS).trim();
      assert.notEqual(sha2, sha1);

      const updatedCheck = await client.checkRef(bareDir);
      assert.equal(updatedCheck.sha, sha2);
      assert.equal(updatedCheck.cached, false);

      // Pack all refs (deleting loose ref) and verify packed-refs resolution works seamlessly
      execFileSync('git', ['--git-dir', bareDir, 'pack-refs', '--all', '--prune'], EXEC_OPTS);
      const packedCheck = await client.checkRef(bareDir);
      assert.equal(packedCheck.sha, sha2);
    } finally {
      await server.stop();
    }
  });
});

test('TC-P1-05: RAM-only secret vault unlock/get/lock, TTL eviction, and zero-on-disk verification', async () => {
  await withDaemonSandbox(async ({ root, kbHome, tmpRoot }) => {
    const server = createDaemonServer({ kbHome, tmpRoot });
    await server.start();
    try {
      const client = createDaemonClient({ kbHome, tmpRoot });
      const secretA = 'ram-only-scrypt-unlocked-material-98a7b6c5d4e3';
      const secretB = 'ephemeral-ttl-credential-445566778899';

      const unlockRes = await client.unlockSecret('vault/primary-catalog', secretA);
      assert.equal(unlockRes.unlocked, true);
      assert.equal(unlockRes.ref, 'vault/primary-catalog');
      assert.equal(
        JSON.stringify(unlockRes).includes(secretA),
        false,
        'secret.unlock response must never echo secret value'
      );

      const health = await client.health();
      const serializedHealth = JSON.stringify(health);
      assert.equal(serializedHealth.includes(secretA), false);
      assert.equal(serializedHealth.includes('vault/primary-catalog'), false);

      for (const filePath of collectAllFilesRecursive(root)) {
        const content = fs.readFileSync(filePath, 'utf8');
        assert.equal(
          content.includes(secretA),
          false,
          `Secret material must NEVER appear on disk (checked ${filePath})`
        );
      }

      const gotA = await client.getSecret('vault/primary-catalog');
      assert.equal(gotA.unlocked, true);
      assert.equal(gotA.value, secretA);

      await client.unlockSecret('vault/short-ttl', secretB, { ttlMs: 60 });
      const gotBImmediate = await client.getSecret('vault/short-ttl');
      assert.equal(gotBImmediate.unlocked, true);
      assert.equal(gotBImmediate.value, secretB);

      await new Promise((r) => setTimeout(r, 95));
      const gotBExpired = await client.getSecret('vault/short-ttl');
      assert.equal(gotBExpired.unlocked, false);
      assert.equal(gotBExpired.value, null);

      await client.unlockSecret('vault/secondary', 'another-ram-secret-value');
      const lockSingle = await client.lockSecret('vault/primary-catalog');
      assert.equal(lockSingle.locked, true);
      assert.equal(lockSingle.clearedCount, 1);

      const afterSingleLock = await client.getSecret('vault/primary-catalog');
      assert.equal(afterSingleLock.unlocked, false);
      assert.equal(afterSingleLock.value, null);

      const secondaryStillThere = await client.getSecret('vault/secondary');
      assert.equal(secondaryStillThere.unlocked, true);

      const lockAll = await client.lockSecret();
      assert.equal(lockAll.locked, true);
      assert.equal(lockAll.clearedCount, 1);

      const secondaryAfterLockAll = await client.getSecret('vault/secondary');
      assert.equal(secondaryAfterLockAll.unlocked, false);
      assert.equal(secondaryAfterLockAll.value, null);
    } finally {
      await server.stop();
    }
  });
});

test('TC-P1-05: short-TTL idle auto-exit shuts down cleanly and wipes runtime files', async () => {
  await withDaemonSandbox(async ({ kbHome, tmpRoot }) => {
    const paths = daemonPaths({ home: kbHome, tmpRoot });
    let idleEventCount = 0;
    let fakeNowMs = 1_800_000_000_000;

    const server = createDaemonServer({
      kbHome,
      tmpRoot,
      idleTimeout: '10s',
      now: () => fakeNowMs,
      indexLoader: async () => {
        fakeNowMs += 15_000;
        return { entries: [] };
      },
      onIdleExit() {
        idleEventCount += 1;
      },
    });

    await server.start();
    assert.equal(fs.existsSync(paths.metadataFile), true, 'daemon.json must be written at start');
    const client = createDaemonClient({ kbHome, tmpRoot });

    await client.unlockSecret('vault/idle-wipe', 'transient-secret-for-idle-exit');

    fakeNowMs += 4_000;
    const pong = await client.ping();
    assert.equal(pong.pong, true);
    assert.equal(server.isRunning(), true);

    await client.request('index.query', { key: 'idle-pack', query: {} });
    const exitOutcome = await server.waitForExit();
    assert.equal(exitOutcome.reason, 'idle');
    assert.equal(idleEventCount, 1);
    assert.equal(server.isRunning(), false);

    assert.equal(fs.existsSync(paths.socketPath), false);
    assert.equal(fs.existsSync(paths.tokenFile), false);
    assert.equal(fs.existsSync(paths.pidFile), false);
    assert.equal(fs.existsSync(paths.metadataFile), false);
  });
});

test('TC-P1-05: stale-PID lock detection & cleanup via process.kill(pid, 0)', async () => {
  await withDaemonSandbox(async ({ kbHome, tmpRoot }) => {
    const paths = daemonPaths({ home: kbHome, tmpRoot });

    const deadPidRaw = execFileSync(
      process.execPath,
      ['-e', 'process.stdout.write(String(process.pid))'],
      EXEC_OPTS
    ).trim();
    const deadPid = Number.parseInt(deadPidRaw, 10);
    assert.ok(Number.isInteger(deadPid) && deadPid > 0);

    fs.writeFileSync(paths.pidFile, `${deadPid}\n`, { encoding: 'utf8', mode: 0o600 });
    fs.chmodSync(paths.pidFile, 0o600);
    fs.writeFileSync(paths.tokenFile, `${'a'.repeat(64)}\n`, { encoding: 'utf8', mode: 0o600 });
    fs.chmodSync(paths.tokenFile, 0o600);

    const server = createDaemonServer({ kbHome, tmpRoot });
    const started = await server.start();
    try {
      assert.equal(started.stalePidCleaned, deadPid);
      assert.equal(server.stalePidCleaned, deadPid);
      assert.equal(fs.readFileSync(paths.pidFile, 'utf8').trim(), String(process.pid));

      const duplicateServer = createDaemonServer({ kbHome, tmpRoot });
      await assert.rejects(
        () => duplicateServer.start(),
        (err) => err.code === 'E_ALREADY_RUNNING'
      );

      const client = createDaemonClient({ kbHome, tmpRoot });
      const pong = await client.ping();
      assert.equal(pong.pong, true);
    } finally {
      await server.stop();
    }
  });
});

test('TC-P1-05: <= 150 ms graceful fallback when daemon is stopped or unresponsive', async () => {
  await withDaemonSandbox(async ({ kbHome, tmpRoot }) => {
    const client = createDaemonClient({ kbHome, tmpRoot });

    const t0 = performance.now();
    let queryFallbackCalled = false;
    const fallbackRows = await client.queryIndex(
      'offline-pack',
      { tag: 'local' },
      async () => {
        queryFallbackCalled = true;
        return [{ id: 'offline-pack/doc-1', title: 'Direct JSONL Read' }];
      }
    );
    const elapsedStoppedMs = performance.now() - t0;

    const stoppedFallbackBudgetMs = process.platform === 'win32' ? 1000 : 150;
    assert.equal(queryFallbackCalled, true);
    assert.equal(fallbackRows.length, 1);
    assert.equal(fallbackRows[0].id, 'offline-pack/doc-1');
    assert.ok(
      elapsedStoppedMs <= stoppedFallbackBudgetMs,
      `Expected stopped-daemon queryIndex fallback <= ${stoppedFallbackBudgetMs} ms, took ${elapsedStoppedMs.toFixed(2)} ms`
    );

    const t1 = performance.now();
    let refFallbackCalled = false;
    const fallbackRef = await client.checkRef('/nonexistent/repo.git', async () => {
      refFallbackCalled = true;
      return { sha: '0'.repeat(40), source: 'direct-git' };
    });
    const elapsedRefMs = performance.now() - t1;

    assert.equal(refFallbackCalled, true);
    assert.equal(fallbackRef.source, 'direct-git');
    assert.ok(
      elapsedRefMs <= stoppedFallbackBudgetMs,
      `Expected stopped-daemon checkRef fallback <= ${stoppedFallbackBudgetMs} ms, took ${elapsedRefMs.toFixed(2)} ms`
    );
  });

  if (process.platform !== 'win32') {
    await withDaemonSandbox(async ({ kbHome, tmpRoot }) => {
      const paths = daemonPaths({ home: kbHome, tmpRoot });
      fs.mkdirSync(paths.dir, { mode: 0o700 });
      fs.chmodSync(paths.dir, 0o700);
      fs.writeFileSync(paths.tokenFile, `${'b'.repeat(64)}\n`, { encoding: 'utf8', mode: 0o600 });
      fs.chmodSync(paths.tokenFile, 0o600);

      const hungSockets = new Set();
      const hungServer = net.createServer((sock) => {
        hungSockets.add(sock);
        sock.on('close', () => hungSockets.delete(sock));
      });

      await new Promise((resolve) => hungServer.listen(paths.socketPath, resolve));
      fs.chmodSync(paths.socketPath, 0o600);

      try {
        const client = createDaemonClient({ kbHome, tmpRoot });
        const t0 = performance.now();
        const res = await client.queryIndex('stalled-pack', {}, async () => ({
          fallback: true,
          entries: [{ id: 'stalled-pack/direct' }],
        }));
        const elapsedHungMs = performance.now() - t0;

        assert.equal(res.fallback, true);
        assert.ok(
          elapsedHungMs <= 150,
          `Expected hung-daemon fallback <= 150 ms, took ${elapsedHungMs.toFixed(2)} ms`
        );
      } finally {
        for (const s of hungSockets) s.destroy();
        await new Promise((resolve) => hungServer.close(resolve));
      }
    });
  }
});
