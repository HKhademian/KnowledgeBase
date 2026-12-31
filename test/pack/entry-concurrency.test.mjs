import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import { runCli } from '../../src/cli/main.mjs';
import { serializeLine1Header } from '../../src/core/header.mjs';
import { serializeJsonl } from '../../src/core/jsonl.mjs';
import { createDynamicDriver } from '../../src/drivers/dynamic-driver.mjs';
import { createGitDriver, initLocalBareRepo } from '../../src/drivers/git-driver.mjs';
import { createStaticDriver } from '../../src/drivers/static-driver.mjs';
import { buildPackIndexes, computeEntrySha256 } from '../../src/pack/indexer.mjs';
import { createRestApiServer } from '../../src/server/rest-api-router.mjs';
import { KbStorage_File } from '../../src/storage/file-adapter.mjs';

function makeTempDir(prefix = 'kb-cas-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makePack(packDir, packId = 'cas-pack') {
  fs.mkdirSync(path.join(packDir, 'guides'), { recursive: true });
  const manifest = {
    schemaVersion: 1,
    packId,
    title: 'CAS Test Pack',
    version: '1.0.0',
    trust: 'team',
    entryCount: 1,
    updatedAt: '2026-12-30T10:00:00Z',
  };
  fs.writeFileSync(path.join(packDir, 'pack.jsonl'), serializeJsonl([manifest], { schema: 'pack' }), 'utf8');
  const alphaDoc = serializeLine1Header(
    {
      id: `${packId}/alpha`,
      title: 'Alpha',
      category: 'guide',
      tags: ['cas'],
      phrases: ['alpha entry'],
      updatedAt: '2026-12-30T10:00:00Z',
    },
    '# Alpha\n\nOriginal body.\n',
    { packId }
  );
  fs.writeFileSync(path.join(packDir, 'guides', 'alpha.md'), alphaDoc, 'utf8');
  const built = buildPackIndexes(packDir, { write: true });
  return { manifest, alphaDoc, alphaSha: computeEntrySha256(alphaDoc), built };
}

function listenServer(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${server.address().port}`));
  });
}

function closeServer(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

function loopbackGuard(allowedOrigin) {
  return {
    async assertUrlAllowed(rawUrl) {
      const parsed = new URL(rawUrl);
      if (parsed.origin !== allowedOrigin) throw new Error('blocked origin');
      return { url: parsed.toString(), origin: parsed.origin, resolvedIps: ['127.0.0.1'] };
    },
    async safeFetch(rawUrl, init = {}) {
      const check = await this.assertUrlAllowed(rawUrl);
      return fetch(check.url, { ...init, redirect: 'manual' });
    },
  };
}

function makeCapture() {
  let out = '';
  let err = '';
  return {
    stdout: { write: (s) => { out += String(s); } },
    stderr: { write: (s) => { err += String(s); } },
    get out() { return out; },
    get err() { return err; },
  };
}

describe('PA-050: Entry CAS, static-fs rw containment, read-only guards, pack lint & index rebuild', () => {
  it('static-fs rw enforces expectedSha256, ifAbsent, O_EXCL temp, file-then-dir fsync before rename, and reasonCode tombstones', async () => {
    const packDir = makeTempDir('kb-static-rw-');
    try {
      const { alphaDoc, alphaSha } = makePack(packDir);
      const events = [];
      const fdKinds = new Map();
      const spyFs = {
        ...fs,
        constants: fs.constants,
        openSync(targetPath, flags, mode) {
          const fd = fs.openSync(targetPath, flags, mode);
          const isDir = targetPath === path.join(fs.realpathSync(packDir), 'guides') || targetPath === fs.realpathSync(packDir);
          fdKinds.set(fd, isDir ? 'dir' : 'file');
          if (typeof flags === 'number' && (flags & fs.constants.O_EXCL) === fs.constants.O_EXCL) {
            events.push({ op: 'open_O_EXCL', targetPath });
          }
          return fd;
        },
        fsyncSync(fd) {
          events.push({ op: 'fsync', kind: fdKinds.get(fd) ?? 'unknown' });
          return fs.fsyncSync(fd);
        },
        renameSync(from, to) {
          events.push({ op: 'rename', from, to });
          return fs.renameSync(from, to);
        },
      };

      const driver = createStaticDriver(
        {
          id: 'cas-static',
          backend: 'static',
          transport: 'static-fs',
          uri: packDir,
          trust: 'team',
          mode: 'rw',
        },
        { fs: spyFs }
      );

      // Stale expectedSha256 -> KB_ENTRY_CONFLICT, file byte-identical
      await assert.rejects(
        () =>
          driver.saveEntry(
            {
              meta: {
                id: 'cas-pack/alpha',
                path: 'guides/alpha.md',
                title: 'Alpha Stale',
                category: 'guide',
                tags: ['cas'],
                phrases: ['alpha entry'],
                updatedAt: '2026-12-30T11:00:00Z',
              },
              bodyMd: '# Stale\n',
            },
            { expectedSha256: '0'.repeat(64) }
          ),
        { code: 'KB_ENTRY_CONFLICT' }
      );
      assert.equal(fs.readFileSync(path.join(packDir, 'guides', 'alpha.md'), 'utf8'), alphaDoc);

      // ifAbsent on existing entry -> KB_ENTRY_CONFLICT, file byte-identical
      await assert.rejects(
        () =>
          driver.saveEntry(
            {
              meta: {
                id: 'cas-pack/alpha',
                path: 'guides/alpha.md',
                title: 'Alpha Overwrite',
                category: 'guide',
                tags: ['cas'],
                phrases: ['alpha entry'],
                updatedAt: '2026-12-30T11:00:00Z',
              },
              bodyMd: '# Overwrite\n',
            },
            { ifAbsent: true }
          ),
        { code: 'KB_ENTRY_CONFLICT' }
      );
      assert.equal(fs.readFileSync(path.join(packDir, 'guides', 'alpha.md'), 'utf8'), alphaDoc);

      // Matching expectedSha256 succeeds with O_EXCL -> fsync(file) -> fsync(dir) -> rename
      events.length = 0;
      const saved = await driver.saveEntry(
        {
          meta: {
            id: 'cas-pack/alpha',
            path: 'guides/alpha.md',
            title: 'Alpha Updated',
            category: 'guide',
            tags: ['cas'],
            phrases: ['alpha entry'],
            updatedAt: '2026-12-30T12:00:00Z',
          },
          bodyMd: '# Alpha\n\nUpdated body.\n',
        },
        { expectedSha256: alphaSha }
      );
      assert.equal(saved.ok, true);

      const firstOpenIdx = events.findIndex((e) => e.op === 'open_O_EXCL');
      const firstFileFsyncIdx = events.findIndex((e, i) => i > firstOpenIdx && e.op === 'fsync' && e.kind === 'file');
      const firstDirFsyncIdx = events.findIndex((e, i) => i > firstFileFsyncIdx && e.op === 'fsync' && e.kind === 'dir');
      const firstRenameIdx = events.findIndex((e, i) => i > firstDirFsyncIdx && e.op === 'rename');
      assert.ok(firstOpenIdx >= 0, 'Expected temp file opened with O_EXCL');
      assert.ok(firstFileFsyncIdx > firstOpenIdx, 'Expected file fsync after open');
      assert.ok(firstDirFsyncIdx > firstFileFsyncIdx, 'Expected directory fsync after file fsync');
      assert.ok(firstRenameIdx > firstDirFsyncIdx, 'Expected rename after file and dir fsync');

      // Tombstone with --reason cleanup maps to reasonCode 'reorganized'
      const removed = await driver.removeEntry('cas-pack/alpha', { reason: 'cleanup' });
      assert.equal(removed.ok, true);
      assert.equal(removed.tombstone.reasonCode, 'reorganized');

      // Superseded without replacedBy fails
      await assert.rejects(
        () => driver.removeEntry('cas-pack/alpha', { reason: 'superseded' }),
        { code: 'KB_INVALID_TOOL_ARGS' }
      );
    } finally {
      fs.rmSync(packDir, { recursive: true, force: true });
    }
  });

  it('static-fs rw rejects symlinked target, symlinked segment, and outside realpath escape with KB_SYMLINK_REJECTED', async () => {
    const packDir = makeTempDir('kb-static-sym-');
    const outsideDir = makeTempDir('kb-static-out-');
    try {
      makePack(packDir);
      const outsideFile = path.join(outsideDir, 'outside.md');
      fs.writeFileSync(outsideFile, 'do-not-touch', 'utf8');

      // 1. Symlinked target file
      fs.symlinkSync(outsideFile, path.join(packDir, 'guides', 'sym-target.md'));
      const driver = createStaticDriver({
        id: 'cas-static',
        backend: 'static',
        transport: 'static-fs',
        uri: packDir,
        trust: 'team',
        mode: 'rw',
      });
      await assert.rejects(
        () =>
          driver.saveEntry({
            meta: {
              id: 'cas-pack/sym-target',
              path: 'guides/sym-target.md',
              title: 'Symlink Target',
              category: 'guide',
              tags: [],
              phrases: [],
              updatedAt: '2026-12-30T12:00:00Z',
            },
            bodyMd: '# Attack\n',
          }),
        { code: 'KB_SYMLINK_REJECTED' }
      );
      assert.equal(fs.readFileSync(outsideFile, 'utf8'), 'do-not-touch');

      // 2. Symlinked intermediate directory segment
      fs.symlinkSync(outsideDir, path.join(packDir, 'linked-dir'));
      await assert.rejects(
        () =>
          driver.saveEntry({
            meta: {
              id: 'cas-pack/seg-attack',
              path: 'linked-dir/outside.md',
              title: 'Segment Attack',
              category: 'guide',
              tags: [],
              phrases: [],
              updatedAt: '2026-12-30T12:00:00Z',
            },
            bodyMd: '# Attack\n',
          }),
        { code: 'KB_SYMLINK_REJECTED' }
      );
      assert.equal(fs.readFileSync(outsideFile, 'utf8'), 'do-not-touch');

      // 3. Resolved target escaping canonical root (simulated via injected realpathSync)
      const escapeFs = {
        ...fs,
        realpathSync(target) {
          if (String(target).endsWith(path.join('guides', 'alpha.md'))) {
            return outsideFile;
          }
          return fs.realpathSync(target);
        },
      };
      const escapeDriver = createStaticDriver(
        {
          id: 'cas-static',
          backend: 'static',
          transport: 'static-fs',
          uri: packDir,
          trust: 'team',
          mode: 'rw',
        },
        { fs: escapeFs }
      );
      await assert.rejects(
        () =>
          escapeDriver.saveEntry({
            meta: {
              id: 'cas-pack/alpha',
              path: 'guides/alpha.md',
              title: 'Escape',
              category: 'guide',
              tags: [],
              phrases: [],
              updatedAt: '2026-12-30T12:00:00Z',
            },
            bodyMd: '# Attack\n',
          }),
        { code: 'KB_SYMLINK_REJECTED' }
      );
      assert.equal(fs.readFileSync(outsideFile, 'utf8'), 'do-not-touch');
    } finally {
      fs.rmSync(packDir, { recursive: true, force: true });
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }
  });

  it('static-http (mode rw/ro) and static-fs (mode: ro) reject all mutating methods with KB_DRIVER_READ_ONLY', async () => {
    const packDir = makeTempDir('kb-ro-pack-');
    try {
      makePack(packDir);
      const drivers = [
        createStaticDriver({
          backend: 'static',
          transport: 'static-fs',
          uri: packDir,
          trust: 'team',
          mode: 'ro',
        }),
        createStaticDriver({
          backend: 'static',
          transport: 'static-http',
          uri: 'https://packs.example.com/static',
          trust: 'team',
          mode: 'rw',
        }),
        createStaticDriver({
          backend: 'static',
          transport: 'static-http',
          uri: 'https://packs.example.com/static',
          trust: 'team',
          mode: 'ro',
        }),
      ];
      for (const drv of drivers) {
        await assert.rejects(() => drv.save({}), { code: 'KB_DRIVER_READ_ONLY' });
        await assert.rejects(() => drv.remove('cas-pack/alpha'), { code: 'KB_DRIVER_READ_ONLY' });
        await assert.rejects(() => drv.saveEntry({}), { code: 'KB_DRIVER_READ_ONLY' });
        await assert.rejects(() => drv.removeEntry('cas-pack/alpha'), { code: 'KB_DRIVER_READ_ONLY' });
      }
    } finally {
      fs.rmSync(packDir, { recursive: true, force: true });
    }
  });

  it('git-local enforces expectedSha256 and ifAbsent with KB_ENTRY_CONFLICT leaving branch untouched', async () => {
    const tmp = makeTempDir('kb-git-cas-');
    try {
      const packDir = path.join(tmp, 'pack');
      const bareDir = path.join(tmp, 'bare.git');
      makePack(packDir);
      await initLocalBareRepo(bareDir);
      const workDir = path.join(tmp, 'work');
      fs.cpSync(packDir, workDir, { recursive: true });
      execFileSync('git', ['init', '-b', 'main'], { cwd: workDir, stdio: 'ignore' });
      execFileSync('git', ['add', '--all'], { cwd: workDir, stdio: 'ignore' });
      execFileSync('git', ['-c', 'user.name=T', '-c', 'user.email=t@invalid', 'commit', '-m', 'init'], {
        cwd: workDir,
        stdio: 'ignore',
      });
      execFileSync('git', ['push', bareDir, 'HEAD:refs/heads/main'], { cwd: workDir, stdio: 'ignore' });
      execFileSync('git', ['symbolic-ref', 'HEAD', 'refs/heads/main'], { cwd: bareDir, stdio: 'ignore' });

      const gitDriver = createGitDriver({
        id: 'git-cas',
        backend: 'git',
        transport: 'git-local',
        uri: bareDir,
        trust: 'team',
        mode: 'rw',
      });
      const beforeHead = (await gitDriver.getHead()).activeSha;
      const alphaSha = (await gitDriver.getIndex('entries')).find((e) => e.id === 'cas-pack/alpha').sha256;

      await assert.rejects(
        () =>
          gitDriver.saveEntry(
            {
              meta: {
                id: 'cas-pack/alpha',
                path: 'guides/alpha.md',
                title: 'Alpha Stale',
                category: 'guide',
                tags: ['cas'],
                phrases: ['alpha entry'],
                updatedAt: '2026-12-30T11:00:00Z',
              },
              bodyMd: '# Conflict\n',
            },
            { expectedSha256: 'f'.repeat(64) }
          ),
        { code: 'KB_ENTRY_CONFLICT' }
      );
      assert.equal((await gitDriver.getHead()).activeSha, beforeHead);

      await assert.rejects(
        () =>
          gitDriver.saveEntry(
            {
              meta: {
                id: 'cas-pack/alpha',
                path: 'guides/alpha.md',
                title: 'Alpha Dup',
                category: 'guide',
                tags: ['cas'],
                phrases: ['alpha entry'],
                updatedAt: '2026-12-30T11:00:00Z',
              },
              bodyMd: '# Dup\n',
            },
            { ifAbsent: true }
          ),
        { code: 'KB_ENTRY_CONFLICT' }
      );
      assert.equal((await gitDriver.getHead()).activeSha, beforeHead);

      const ok = await gitDriver.saveEntry(
        {
          meta: {
            id: 'cas-pack/alpha',
            path: 'guides/alpha.md',
            title: 'Alpha Git Updated',
            category: 'guide',
            tags: ['cas'],
            phrases: ['alpha entry'],
            updatedAt: '2026-12-30T12:00:00Z',
          },
          bodyMd: '# Alpha\n\nGit updated.\n',
        },
        { expectedSha256: alphaSha }
      );
      assert.equal(ok.ok, true);
      assert.notEqual((await gitDriver.getHead()).activeSha, beforeHead);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('dynamic rest-api driver and router return 409 KB_ENTRY_CONFLICT leaving shard untouched', async () => {
    const storageDir = makeTempDir('kb-dyn-cas-');
    const packDir = makeTempDir('kb-dyn-pack-');
    let server;
    try {
      const { manifest, built, alphaSha } = makePack(packDir);
      const storage = new KbStorage_File(storageDir);
      const commitSha = 'a'.repeat(40);
      await storage.writeEntryShard('cas-pack', commitSha, [
        {
          entryId: 'cas-pack/alpha',
          meta: { ...built.entries[0], tags: ['cas'], phrases: ['alpha entry'] },
          bodyMd: '# Alpha\n\nOriginal body.\n',
          tombstoned: false,
        },
      ]);
      await storage.putRepoHead(
        {
          sourceKey: 'cas-pack',
          activeSha: commitSha,
          trust: 'team',
          packJson: manifest,
          updatedAt: manifest.updatedAt,
        },
        null
      );

      server = createRestApiServer({
        storage,
        sourceKeys: ['cas-pack'],
        authenticate: () => ({ ok: true, principalId: 'p1', trust: 'team', scopes: ['*'] }),
      });
      const url = await listenServer(server);
      const dynDriver = createDynamicDriver(
        {
          id: 'cas-pack',
          packId: 'cas-pack',
          backend: 'dynamic',
          transport: 'rest-api',
          uri: url,
          trust: 'team',
          mode: 'rw',
        },
        { ssrfGuard: loopbackGuard(url) }
      );

      const badEntry = {
        meta: {
          id: 'cas-pack/alpha',
          path: 'guides/alpha.md',
          title: 'Alpha Stale',
          category: 'guide',
          tags: ['cas'],
          phrases: ['alpha entry'],
          updatedAt: '2026-12-30T11:00:00Z',
        },
        bodyMd: '# Conflict\n',
      };

      // Stale expectedSha256 -> 409 KB_ENTRY_CONFLICT
      await assert.rejects(
        () => dynDriver.saveEntry(badEntry, { dryRun: true, expectedSha256: '0'.repeat(64) }),
        (err) => err.code === 'KB_ENTRY_CONFLICT' && err.statusCode === 409
      );
      assert.equal((await dynDriver.getHead()).activeSha, commitSha);

      // ifAbsent -> 409 KB_ENTRY_CONFLICT
      await assert.rejects(
        () => dynDriver.saveEntry(badEntry, { dryRun: true, ifAbsent: true }),
        (err) => err.code === 'KB_ENTRY_CONFLICT' && err.statusCode === 409
      );
      assert.equal((await dynDriver.getHead()).activeSha, commitSha);

      // Matching expectedSha256 dry-run + confirm with dryRunToken succeeds
      const goodEntry = { ...badEntry, bodyMd: '# Alpha\n\nUpdated via CAS.\n' };
      const preview = await dynDriver.saveEntry(goodEntry, {
        dryRun: true,
        expectedSha256: alphaSha,
      });
      assert.equal(preview.dryRun, true);
      assert.equal(typeof preview.dryRunToken, 'string');

      const saved = await dynDriver.saveEntry(goodEntry, {
        dryRunToken: preview.dryRunToken,
        expectedSha256: alphaSha,
      });
      assert.equal(saved.ok, true);
      assert.notEqual(saved.activeSha, commitSha);
    } finally {
      if (server) await closeServer(server);
      fs.rmSync(storageDir, { recursive: true, force: true });
      fs.rmSync(packDir, { recursive: true, force: true });
    }
  });

  it('CLI pack lint and index rebuild work deterministically from .md only', async () => {
    const home = makeTempDir('kb-cli-lint-home-');
    const packDir = makeTempDir('kb-cli-lint-pack-');
    try {
      makePack(packDir);

      // pack lint clean
      const lintCap = makeCapture();
      const lintCode = await runCli(['--home', home, '--json', 'pack', 'lint', '--dir', packDir], {
        stdout: lintCap.stdout,
        stderr: lintCap.stderr,
        home,
      });
      assert.equal(lintCode, 0);
      assert.equal(JSON.parse(lintCap.out).ok, true);

      // index rebuild is deterministic byte-for-byte
      const cap1 = makeCapture();
      assert.equal(
        await runCli(['--home', home, '--json', 'index', 'rebuild', '--dir', packDir], {
          stdout: cap1.stdout,
          stderr: cap1.stderr,
          home,
        }),
        0
      );
      const snap1 = fs.readFileSync(path.join(packDir, 'index', 'entries.jsonl'), 'utf8');

      // Corrupt index file and rebuild -> byte-identical restoration from .md only
      fs.writeFileSync(path.join(packDir, 'index', 'entries.jsonl'), '{"corrupt":true}\n', 'utf8');
      const cap2 = makeCapture();
      assert.equal(
        await runCli(['--home', home, '--json', 'index', 'rebuild', '--dir', packDir], {
          stdout: cap2.stdout,
          stderr: cap2.stderr,
          home,
        }),
        0
      );
      const snap2 = fs.readFileSync(path.join(packDir, 'index', 'entries.jsonl'), 'utf8');
      assert.equal(snap2, snap1);
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
      fs.rmSync(packDir, { recursive: true, force: true });
    }
  });
});
