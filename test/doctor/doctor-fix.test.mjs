import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { daemonPaths } from '../../src/core/constants.mjs';
import { readSources, writeSources } from '../../src/config/registries.mjs';
import { writeMcpConfig } from '../../src/bootstrap/mcp-writers.mjs';
import { DEFAULT_DOCS_PACK_FIXTURE } from '../../src/bootstrap/templates.mjs';
import {
  ALLOWED_FIXES,
  FORBIDDEN_FIXES,
  backupBeforeReplace,
  runFixes,
} from '../../src/doctor/fix.mjs';
import { buildPackIndexes, verifyPackIndexes } from '../../src/pack/indexer.mjs';
import { makeSandbox, parseJson, runKb } from '../cli/helpers.mjs';

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('PA-055: kb doctor --fix per-case table and --pointer one-action bootstrap', () => {
  it('exports ALLOWED_FIXES and FORBIDDEN_FIXES tables', () => {
    assert.ok(ALLOWED_FIXES.length >= 5);
    assert.ok(FORBIDDEN_FIXES.length >= 5);
  });

  it('creates missing 0700 dirs, tightens 0644 files to 0600, never loosens 0400, and removes dead sockets/locks', async (t) => {
    if (process.platform === 'win32') {
      t.skip('POSIX permission & Unix socket test');
      return;
    }
    const root = makeTempDir('kb-fix-perms-');
    const kbHome = path.join(root, 'kbhome');
    const tmpRoot = makeTempDir('kbf-');

    try {
      // Missing kbHome -> created 0700
      const first = await runFixes({ home: kbHome, tmpRoot });
      assert.equal(fs.lstatSync(kbHome).mode & 0o777, 0o700);
      assert.equal(fs.lstatSync(path.join(kbHome, 'cache', 'mirrors')).mode & 0o777, 0o700);
      assert.ok(first.fixed.some((f) => f.action === 'create_kb_home_dirs'));
      assert.ok(first.audit.length > 0);

      // Loose kbHome (0755) -> tightened to 0700
      fs.chmodSync(kbHome, 0o755);

      // Loose sources.jsonl (0644) -> tightened to 0600; read-only 0444 -> 0400 (never adds 0200);
      // already-tight 0400 -> untouched
      const docsPackCopy = path.join(root, 'kb-docs-pack');
      fs.cpSync(DEFAULT_DOCS_PACK_FIXTURE, docsPackCopy, { recursive: true });
      writeSources(
        [
          {
            id: 'local-team',
            backend: 'static',
            transport: 'static-fs',
            uri: docsPackCopy,
            trust: 'team',
            mode: 'ro',
            enabled: true,
          },
        ],
        { home: kbHome }
      );
      const sourcesPath = path.join(kbHome, 'sources.jsonl');
      fs.chmodSync(sourcesPath, 0o644);

      const endpointsPath = path.join(kbHome, 'endpoints.jsonl');
      fs.writeFileSync(endpointsPath, '', { mode: 0o400 });
      fs.chmodSync(endpointsPath, 0o400);

      const roTokenPath = path.join(kbHome, 'daemon.token');
      fs.writeFileSync(roTokenPath, 'deadbeef\n', { mode: 0o444 });
      fs.chmodSync(roTokenPath, 0o444);

      // Real stale Unix socket inode left on disk by SIGKILLing a listener child
      const dPaths = daemonPaths({ home: kbHome, tmpRoot });
      fs.mkdirSync(dPaths.dir, { recursive: true, mode: 0o700 });
      const child = spawn(
        process.execPath,
        [
          '-e',
          `const net = require('node:net'); const s = net.createServer(); s.listen(${JSON.stringify(dPaths.socketPath)}, () => { console.log('READY'); });`,
        ],
        { stdio: ['ignore', 'pipe', 'ignore'] }
      );
      await new Promise((resolve, reject) => {
        child.once('error', reject);
        child.stdout.once('data', resolve);
      });
      child.kill('SIGKILL');
      await new Promise((resolve) => child.once('exit', resolve));
      assert.equal(fs.lstatSync(dPaths.socketPath).isSocket(), true, 'stale socket inode must exist before fix');

      const staleLock = path.join(kbHome, 'stale.lock');
      fs.writeFileSync(staleLock, '999999\n', 'utf8');

      const symlinkTarget = path.join(root, 'do-not-delete.txt');
      fs.writeFileSync(symlinkTarget, 'intact\n', 'utf8');
      const symlinkLock = path.join(kbHome, 'symlink.lock');
      fs.symlinkSync(symlinkTarget, symlinkLock);

      const second = await runFixes({
        home: kbHome,
        tmpRoot,
        staleLockPaths: [staleLock, symlinkLock],
      });

      assert.equal(fs.lstatSync(kbHome).mode & 0o777, 0o700, 'loose kbHome must be tightened to 0700');
      assert.equal(fs.lstatSync(sourcesPath).mode & 0o777, 0o600);
      assert.equal(fs.lstatSync(endpointsPath).mode & 0o777, 0o400, 'tighter mode must never be loosened');
      assert.equal(fs.lstatSync(roTokenPath).mode & 0o777, 0o400, '0444 must tighten to 0400, never adding owner write');
      assert.equal(fs.existsSync(dPaths.socketPath), false, 'dead Unix socket inode must be removed');
      assert.ok(second.fixed.some((f) => f.kind === 'dead_socket'));
      assert.equal(fs.existsSync(staleLock), false, 'stale lock with dead PID should be removed');
      assert.equal(fs.lstatSync(symlinkLock).isSymbolicLink(), true, 'symlink lock must never be unlinked');
      assert.equal(fs.readFileSync(symlinkTarget, 'utf8'), 'intact\n');
      assert.ok(second.reported.some((r) => r.target === symlinkLock));

      // Verify trust tier on sources.jsonl was untouched
      const afterSources = readSources({ home: kbHome });
      assert.equal(afterSources[0].trust, 'team');

      // Unparseable outer .doctor-fix.lock must NOT be unlinked blindly
      const outerLock = path.join(kbHome, '.doctor-fix.lock');
      fs.writeFileSync(outerLock, 'not-a-pid\n', { mode: 0o600 });
      const blockedLockRun = await runFixes({ home: kbHome, tmpRoot });
      assert.equal(blockedLockRun.ok, false);
      assert.equal(fs.existsSync(outerLock), true, 'unparseable outer lock must not be unlinked');
      fs.unlinkSync(outerLock);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('rebuilds stale index/entries.jsonl deterministically without touching *.md files', async () => {
    const root = makeTempDir('kb-fix-idx-');
    const kbHome = path.join(root, 'kbhome');
    const packDir = path.join(root, 'pack');
    fs.mkdirSync(packDir, { recursive: true });

    try {
      fs.writeFileSync(
        path.join(packDir, 'pack.jsonl'),
        `${JSON.stringify({
          schemaVersion: 1,
          packId: 'sample',
          title: 'Sample Pack',
          version: '1.0.0',
          trust: 'local',
          entryCount: 1,
          updatedAt: '2026-12-31T09:00:00Z',
        })}\n`,
        'utf8'
      );
      const mdPath = path.join(packDir, 'guide.md');
      const mdContent =
        '<!-- kb: {"id":"sample/guide","title":"Guide","category":"guide","tags":["a"],"phrases":["sample guide"],"updatedAt":"2026-12-31T09:00:00Z"} -->\n# Guide\n\nBody.\n';
      fs.writeFileSync(mdPath, mdContent, 'utf8');
      const expected = buildPackIndexes(packDir, { write: true });
      const mdBeforeSha = crypto.createHash('sha256').update(fs.readFileSync(mdPath)).digest('hex');

      // Corrupt/stale index/entries.jsonl
      fs.writeFileSync(path.join(packDir, 'index', 'entries.jsonl'), '', 'utf8');
      assert.equal(verifyPackIndexes(packDir).ok, false);

      const res = await runFixes({ home: kbHome, packDirs: [packDir] });
      assert.equal(res.ok, true);
      assert.ok(res.fixed.some((f) => f.action === 'rebuild_stale_index'));
      assert.equal(verifyPackIndexes(packDir).ok, true);
      assert.equal(
        fs.readFileSync(path.join(packDir, 'index', 'entries.jsonl'), 'utf8'),
        expected.serialized.entries
      );
      // User .md file is untouched
      assert.equal(
        crypto.createHash('sha256').update(fs.readFileSync(mdPath)).digest('hex'),
        mdBeforeSha
      );
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('backs up user-edited and corrupt MCP configs to .bak before replacing, and leaves untouched if .bak fails', async () => {
    const root = makeTempDir('kb-fix-mcp-');
    const kbHome = path.join(root, 'kbhome');
    fs.mkdirSync(kbHome, { recursive: true, mode: 0o700 });

    try {
      const spec = {
        name: 'kb',
        command: process.execPath,
        args: ['bin/kb.mjs', 'mcp'],
      };

      // 1. User-edited MCP config -> backed up to .bak before resync
      const editedPath = path.join(root, 'edited-mcp.json');
      const editedBytes = '{"mcpServers":{"kb":{"command":"custom","args":[]}}}\n';
      fs.writeFileSync(editedPath, editedBytes, { mode: 0o600 });

      // 2. Corrupt MCP config -> backed up to .bak before resync
      const corruptPath = path.join(root, 'corrupt-mcp.json');
      const corruptBytes = '{not valid json!!!\n';
      fs.writeFileSync(corruptPath, corruptBytes, { mode: 0o600 });

      // 3. Unwritable .bak (symlink at .bak) -> target left untouched and reported
      const blockedPath = path.join(root, 'blocked-mcp.json');
      const blockedBytes = '{corrupt-do-not-overwrite\n';
      fs.writeFileSync(blockedPath, blockedBytes, { mode: 0o600 });
      fs.symlinkSync(path.join(root, 'nonexistent-target'), `${blockedPath}.bak`);

      const res = await runFixes({
        home: kbHome,
        mcpTargets: [
          { format: 'json-mcpServers', spec, filePath: editedPath },
          { format: 'json-mcpServers', spec, filePath: corruptPath },
          { format: 'json-mcpServers', spec, filePath: blockedPath },
        ],
      });

      assert.equal(fs.readFileSync(`${editedPath}.bak`, 'utf8'), editedBytes);
      assert.equal(fs.readFileSync(`${corruptPath}.bak`, 'utf8'), corruptBytes);
      assert.equal(JSON.parse(fs.readFileSync(editedPath, 'utf8')).mcpServers.kb.command, process.execPath);
      assert.equal(JSON.parse(fs.readFileSync(corruptPath, 'utf8')).mcpServers.kb.command, process.execPath);

      // Blocked file must remain untouched!
      assert.equal(fs.readFileSync(blockedPath, 'utf8'), blockedBytes);
      assert.ok(res.reported.some((r) => r.target === blockedPath));

      // Direct unit check on backupBeforeReplace with symlink target
      const symTarget = path.join(root, 'sym-cfg.json');
      fs.symlinkSync(editedPath, symTarget);
      const symRes = backupBeforeReplace(symTarget, '{}\n');
      assert.equal(symRes.ok, false);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('runs end-to-end `kb bootstrap --pointer <pack>` and `kb doctor --fix --json` reaching 12/12 pass with 0 manual edits', async () => {
    const sandbox = makeSandbox('kb-e2e-ptr-');
    const pointerDir = path.join(sandbox.root, 'pointer-pack');
    fs.mkdirSync(sandbox.workspace, { recursive: true });
    fs.mkdirSync(pointerDir, { recursive: true });

    try {
      const docsPackCopy = path.join(sandbox.root, 'kb-docs-pack');
      fs.cpSync(DEFAULT_DOCS_PACK_FIXTURE, docsPackCopy, { recursive: true });
      const vscodeCfg = path.join(sandbox.workspace, '.vscode', 'mcp.json');
      const manifest = {
        schemaVersion: 1,
        title: 'One-Action Local Pointer Bootstrap',
        trust: 'team',
        operations: [
          {
            op: 'register_source',
            id: 'kb-docs',
            backend: 'static',
            transport: 'static-fs',
            uri: docsPackCopy,
            trust: 'team',
            mode: 'ro',
          },
          {
            op: 'enable_pack',
            packId: 'kb-docs',
          },
          {
            op: 'write_harness_mcp_config',
            format: 'vscode',
            configPath: vscodeCfg,
          },
        ],
      };
      fs.writeFileSync(path.join(pointerDir, 'bootstrap.jsonl'), `${JSON.stringify(manifest)}\n`, 'utf8');

      const boot = await runKb([
        '--home',
        sandbox.kbHome,
        '--tmp-root',
        sandbox.tmpRoot,
        'bootstrap',
        '--pointer',
        pointerDir,
        '--dir',
        sandbox.workspace,
        '--docs-pack',
        docsPackCopy,
        '--json',
      ]);
      assert.equal(boot.code, 0, boot.stdout + boot.stderr);
      assert.ok(Buffer.byteLength(boot.stdout, 'utf8') <= 4096, 'compact bootstrap report must be <= 4 KB');
      const bootJson = parseJson(boot.stdout);
      assert.equal(bootJson.ok, true);
      assert.equal(bootJson.doctor.pass, 12);
      assert.equal(bootJson.doctor.fail, 0);
      assert.ok(bootJson._meta && typeof bootJson._meta.bytes === 'number');
      assert.equal(fs.existsSync(vscodeCfg), true);

      // Run `kb doctor --fix --json` directly
      const fixRun = await runKb([
        '--home',
        sandbox.kbHome,
        '--tmp-root',
        sandbox.tmpRoot,
        'doctor',
        '--fix',
        '--dir',
        sandbox.workspace,
        '--json',
      ]);
      assert.equal(fixRun.code, 0, fixRun.stdout + fixRun.stderr);
      const fixJson = parseJson(fixRun.stdout);
      assert.equal(fixJson.ok, true);
      assert.equal(fixJson.summary.pass, 12);
      assert.ok(fixJson._meta);

      // If doctor fixes report an unfixable issue (fixes.ok === false), bootstrap --pointer must fail closed
      const staleFixLock = path.join(sandbox.kbHome, '.doctor-fix.lock');
      fs.writeFileSync(staleFixLock, '{"pid":999999}\n', { encoding: 'utf8', mode: 0o600 });
      try {
        const failedBoot = await runKb([
          '--home',
          sandbox.kbHome,
          '--tmp-root',
          sandbox.tmpRoot,
          'bootstrap',
          '--pointer',
          pointerDir,
          '--dir',
          sandbox.workspace,
          '--docs-pack',
          docsPackCopy,
          '--json',
        ]);
        assert.notEqual(failedBoot.code, 0, 'bootstrap --pointer must exit non-zero when doctorReport.fixes.ok is false');
        const failedBootJson = parseJson(failedBoot.stdout);
        assert.equal(failedBootJson.ok, false);
        assert.equal(failedBootJson.doctor.fail, 0);
      } finally {
        fs.rmSync(staleFixLock, { force: true });
      }
    } finally {
      sandbox.cleanup();
    }
  });
});
