import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import { readSources, updateSource, upsertSource } from '../../src/config/registries.mjs';
import { runCli } from '../../src/cli/main.mjs';
import { serializeLine1Header } from '../../src/core/header.mjs';
import { serializeJsonl } from '../../src/core/jsonl.mjs';
import { createCoreToolDispatcher } from '../../src/mcp/tools.mjs';
import { buildPackIndexes } from '../../src/pack/indexer.mjs';
import {
  mirrorsRootPath,
  pruneOrphanMirrors,
  resolveMirrorPath,
} from '../../src/security/mirror-guard.mjs';

function makeTempDir(prefix = 'kb-src-upd-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makePack(dir, packId = 'sample') {
  fs.mkdirSync(dir, { recursive: true });
  const manifest = {
    schemaVersion: 1,
    packId,
    title: 'Sample Pack',
    version: '1.0.0',
    trust: 'team',
    entryCount: 1,
    updatedAt: '2026-12-30T10:00:00Z',
  };
  fs.writeFileSync(path.join(dir, 'pack.jsonl'), serializeJsonl([manifest], { schema: 'pack' }), 'utf8');
  fs.writeFileSync(
    path.join(dir, 'hello.md'),
    serializeLine1Header(
      {
        id: `${packId}/hello`,
        title: 'Hello',
        category: 'guide',
        tags: ['intro'],
        phrases: ['hello world'],
        updatedAt: '2026-12-30T10:00:00Z',
      },
      '# Hello\n\nBody text.\n',
      { packId }
    ),
    'utf8'
  );
  buildPackIndexes(dir, { write: true });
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

describe('PA-049: source update, source doctor, and pruneOrphanMirrors', () => {
  it('updateSource updates allowed fields and rejects immutable or secret fields', () => {
    const home = makeTempDir('kb-upd-reg-');
    const packDir = makeTempDir('kb-upd-pack-');
    try {
      makePack(packDir);
      upsertSource(
        {
          id: 'local-pack',
          backend: 'static',
          transport: 'static-fs',
          uri: packDir,
          trust: 'team',
          mode: 'ro',
          enabled: true,
          tags: ['orig'],
        },
        { home }
      );

      const res = updateSource(
        'local-pack',
        { label: 'Updated Label', tags: ['a', 'b'], timeoutMs: 5000, enabled: false },
        { home }
      );
      assert.equal(res.source.label, 'Updated Label');
      assert.deepStrictEqual(res.source.tags, ['a', 'b']);
      assert.equal(res.source.timeoutMs, 5000);
      assert.equal(res.source.enabled, false);

      assert.throws(() => updateSource('local-pack', { uri: 'https://evil.example/x' }, { home }), {
        code: 'KB_REGISTRY_INVALID_ARGUMENT',
      });
      assert.throws(() => updateSource('local-pack', { token: 'plaintext-secret' }, { home }), {
        code: 'KB_SECRET_FIELD_REJECTED',
      });
      assert.throws(() => updateSource('missing-id', { label: 'x' }, { home }), {
        code: 'KB_SOURCE_NOT_FOUND',
      });
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
      fs.rmSync(packDir, { recursive: true, force: true });
    }
  });

  it('kb_source_update enforces 2-step dryRunToken wall on remote sources and works directly locally', async () => {
    const home = makeTempDir('kb-upd-mcp-');
    const packDir = makeTempDir('kb-upd-mcp-pack-');
    try {
      makePack(packDir);
      upsertSource(
        {
          id: 'loc',
          backend: 'static',
          transport: 'static-fs',
          uri: packDir,
          trust: 'team',
          mode: 'ro',
          enabled: true,
        },
        { home }
      );
      upsertSource(
        {
          id: 'rem',
          backend: 'git',
          transport: 'git-remote',
          uri: 'https://git.example.com/org/repo.git',
          trust: 'team',
          mode: 'ro',
          enabled: true,
        },
        { home }
      );

      const dispatcher = createCoreToolDispatcher({ home, useDaemon: false });

      // Local update succeeds directly
      const localRes = await dispatcher.dispatch('kb_source_update', {
        id: 'loc',
        label: 'Local Updated',
        tags: ['local'],
      });
      assert.equal(localRes.dryRun, false);
      assert.equal(localRes.result.source.label, 'Local Updated');

      // Remote update without dryRunToken fails closed via wall.precheck
      await assert.rejects(
        () => dispatcher.dispatch('kb_source_update', { id: 'rem', label: 'No Token' }),
        { code: 'KB_TOKEN_MISSING' }
      );

      // Step 1: dry-run preview mints bound single-use dryRunToken
      const preview = await dispatcher.dispatch('kb_source_update', {
        id: 'rem',
        label: 'Remote Label',
        timeoutMs: 9000,
        dryRun: true,
      });
      assert.equal(preview.dryRun, true);
      assert.match(preview.dryRunToken, /^[0-9a-f]{64}$/);

      // Tampered patch fails closed
      await assert.rejects(
        () =>
          dispatcher.dispatch('kb_source_update', {
            id: 'rem',
            label: 'Tampered Label',
            timeoutMs: 9000,
            dryRunToken: preview.dryRunToken,
          }),
        { code: 'KB_TOKEN_MISMATCH' }
      );

      // Exact confirm succeeds
      const confirmed = await dispatcher.dispatch('kb_source_update', {
        id: 'rem',
        label: 'Remote Label',
        timeoutMs: 9000,
        dryRunToken: preview.dryRunToken,
      });
      assert.equal(confirmed.confirmed, true);
      assert.equal(confirmed.result.source.label, 'Remote Label');
      assert.equal(confirmed.result.source.timeoutMs, 9000);

      // Replay fails closed
      await assert.rejects(
        () =>
          dispatcher.dispatch('kb_source_update', {
            id: 'rem',
            label: 'Remote Label',
            timeoutMs: 9000,
            dryRunToken: preview.dryRunToken,
          }),
        { code: 'KB_TOKEN_REPLAY' }
      );

      // Verify kb_source_doctor runs real diagnostics
      const docOk = await dispatcher.dispatch('kb_source_doctor', { id: 'loc' });
      assert.equal(docOk.ok, true);
      assert.ok(docOk.checks.some((c) => c.name === 'config' && c.ok));
      assert.ok(docOk.checks.some((c) => c.name === 'transport' && c.ok));
      assert.ok(docOk.checks.some((c) => c.name === 'manifest' && c.ok));
      assert.ok(docOk.checks.some((c) => c.name === 'head' && c.ok));
      assert.ok(docOk.checks.some((c) => c.name === 'indexes' && c.ok));

      // Verify doctor catches missing source directory / broken state
      upsertSource(
        {
          id: 'rem-doc',
          backend: 'git',
          transport: 'git-remote',
          uri: 'https://git.example.com/org/repo2.git',
          trust: 'team',
          mode: 'ro',
          enabled: true,
        },
        { home }
      );
      const docRem = await dispatcher.dispatch('kb_source_doctor', { id: 'rem-doc' });
      assert.ok(docRem.checks.some((c) => c.name === 'mirror' && c.state === 'absent'));
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
      fs.rmSync(packDir, { recursive: true, force: true });
    }
  });

  it('pruneOrphanMirrors preserves live mirrors, skips symlinks and outside escapes, and respects instance scope', async () => {
    const home = makeTempDir('kb-prune-home-');
    const outsideDir = makeTempDir('kb-prune-outside-');
    try {
      const outsideFile = path.join(outsideDir, 'keep.txt');
      fs.writeFileSync(outsideFile, 'outside-untouched', 'utf8');

      // Test both default and named instance (B8-3)
      for (const instance of ['default', 'work']) {
        const opts = instance === 'default' ? { home } : { home, instance };
        const mRoot = mirrorsRootPath(opts);
        if (instance === 'default') {
          assert.equal(mRoot, path.join(path.resolve(home), 'cache', 'mirrors'));
        } else {
          assert.equal(mRoot, path.join(path.resolve(home), 'instances', 'work', 'cache', 'mirrors'));
        }
        fs.mkdirSync(mRoot, { recursive: true });

        const liveSource = {
          id: 'live-src',
          backend: 'git',
          transport: 'git-remote',
          uri: 'https://git.example.com/org/live.git',
          trust: 'team',
          mode: 'ro',
          enabled: true,
        };
        const liveMirror = resolveMirrorPath(`${liveSource.id}:${liveSource.uri}`, opts);
        fs.mkdirSync(liveMirror, { recursive: true });
        fs.writeFileSync(path.join(liveMirror, 'HEAD'), 'ref: refs/heads/main\n', 'utf8');

        const orphanMirror = resolveMirrorPath('gone-src:https://git.example.com/org/gone.git', opts);
        fs.mkdirSync(orphanMirror, { recursive: true });
        fs.writeFileSync(path.join(orphanMirror, 'HEAD'), 'ref: refs/heads/main\n', 'utf8');

        // Symlink inside mirrorsRoot pointing outside
        const symName = crypto.createHash('sha256').update(`sym-${instance}`).digest('hex');
        const symPath = path.join(mRoot, symName);
        fs.symlinkSync(outsideDir, symPath);

        // Non-sha256 child name
        const weirdPath = path.join(mRoot, 'not-a-mirror-hash');
        fs.mkdirSync(weirdPath, { recursive: true });

        // Dry run keeps everything
        const dry = pruneOrphanMirrors([liveSource], { ...opts, dryRun: true });
        assert.equal(dry.pruned.length, 1);
        assert.equal(dry.kept.length, 1);
        assert.equal(dry.skipped.length, 2);
        assert.equal(fs.existsSync(orphanMirror), true);

        // Real prune deletes ONLY orphaned valid mirror
        const res = pruneOrphanMirrors([liveSource], opts);
        assert.equal(res.pruned.length, 1);
        assert.equal(res.pruned[0].removed, true);
        assert.equal(fs.existsSync(orphanMirror), false);
        assert.equal(fs.existsSync(liveMirror), true);
        assert.equal(fs.existsSync(weirdPath), true);
        assert.equal(fs.existsSync(outsideFile), true);
        assert.equal(fs.readFileSync(outsideFile, 'utf8'), 'outside-untouched');

        // CLI cache prune end-to-end
        upsertSource(liveSource, opts);
        const cap = makeCapture();
        const code = await runCli(
          ['--home', home, ...(instance !== 'default' ? ['--instance', instance] : []), '--json', 'cache', 'prune'],
          { stdout: cap.stdout, stderr: cap.stderr, home }
        );
        assert.equal(code, 0);
        const parsed = JSON.parse(cap.out);
        assert.equal(parsed.kept.length, 1);
        assert.equal(readSources(opts).length, 1);
      }
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }
  });
});
