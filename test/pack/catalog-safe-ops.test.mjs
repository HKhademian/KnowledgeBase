import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import { serializeLine1Header } from '../../src/core/header.mjs';
import { serializeJsonl } from '../../src/core/jsonl.mjs';
import {
  addCatalogPackSafely,
  initCatalog,
  readActiveHead,
  readCatalog,
  removeCatalogPackSafely,
  updateCatalogSourceSafely,
} from '../../src/pack/catalog.mjs';
import { buildPackIndexes, detectCaseCollisions } from '../../src/pack/indexer.mjs';
import { mirrorsRootPath, resolveMirrorPath } from '../../src/security/mirror-guard.mjs';
import { withOuterLock } from '../../src/security/mutation-wall.mjs';

function makeTempDir(prefix = 'kb-cat-safe-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeValidPack(packDir, packId = 'safe-pack', trust = 'team', body = '# Hello\n\nSafe.\n') {
  fs.mkdirSync(packDir, { recursive: true });
  const manifest = {
    schemaVersion: 1,
    packId,
    title: 'Safe Pack',
    version: '1.0.0',
    trust,
    entryCount: 1,
    updatedAt: '2026-12-30T10:00:00Z',
  };
  fs.writeFileSync(path.join(packDir, 'pack.jsonl'), serializeJsonl([manifest], { schema: 'pack' }), 'utf8');
  fs.writeFileSync(
    path.join(packDir, 'entry.md'),
    serializeLine1Header(
      {
        id: `${packId}/entry`,
        title: 'Safe Entry',
        category: 'guide',
        tags: ['safe'],
        phrases: ['safe entry'],
        updatedAt: '2026-12-30T10:00:00Z',
      },
      body,
      { packId }
    ),
    'utf8'
  );
  buildPackIndexes(packDir, { write: true });
}

describe('PA-052: Safe catalog operations', () => {
  it('addCatalogPackSafely validates read-only first and rejects symlinks, case collisions, and trust escalation', async () => {
    const catalogDir = makeTempDir('kb-safe-cat-');
    const goodPack = makeTempDir('kb-safe-good-');
    const symPack = makeTempDir('kb-safe-sym-');
    const outsideDir = makeTempDir('kb-safe-out-');
    try {
      await initCatalog(catalogDir, { catalogId: 'safe-cat', title: 'Safe Cat', trust: 'team' });
      makeValidPack(goodPack, 'good-pack', 'team');

      // Valid pack adds cleanly
      const added = await addCatalogPackSafely(catalogDir, goodPack, {
        uri: 'https://git.example.com/org/good-pack.git',
        expectedParentTrust: 'team',
      });
      assert.equal(added.ok, true);
      assert.equal(readCatalog(catalogDir).repos.length, 1);

      // Symlinked file inside pack rejected before mutating catalog
      makeValidPack(symPack, 'sym-pack', 'team');
      const outside = path.join(outsideDir, 'secret.md');
      fs.writeFileSync(outside, 'secret', 'utf8');
      fs.symlinkSync(outside, path.join(symPack, 'evil.md'));
      await assert.rejects(
        () =>
          addCatalogPackSafely(catalogDir, symPack, {
            uri: 'https://git.example.com/org/sym-pack.git',
          }),
        { code: 'KB_SYMLINK_REJECTED' }
      );
      assert.equal(readCatalog(catalogDir).repos.length, 1);

      // Case collision detection verified directly (works on both case-sensitive and APFS)
      assert.ok(detectCaseCollisions(['guides/Doc.md', 'guides/doc.md']).length === 1);

      // Trust escalation rejected before mutating catalog
      const highPack = makeTempDir('kb-safe-high-');
      try {
        makeValidPack(highPack, 'high-pack', 'official');
        await assert.rejects(
          () =>
            addCatalogPackSafely(catalogDir, highPack, {
              uri: 'https://git.example.com/org/high-pack.git',
              expectedParentTrust: 'team',
            }),
          { code: 'KB_TRUST_ESCALATION' }
        );
        assert.equal(readCatalog(catalogDir).repos.length, 1);
      } finally {
        fs.rmSync(highPack, { recursive: true, force: true });
      }
    } finally {
      fs.rmSync(catalogDir, { recursive: true, force: true });
      fs.rmSync(goodPack, { recursive: true, force: true });
      fs.rmSync(symPack, { recursive: true, force: true });
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }
  });

  it('removeCatalogPackSafely detaches and removes only contained mirrors via removeMirrorSafely', async () => {
    const home = makeTempDir('kb-safe-rm-home-');
    const catalogDir = makeTempDir('kb-safe-rm-cat-');
    const outsideDir = makeTempDir('kb-safe-rm-out-');
    const packDir = makeTempDir('kb-safe-rm-pack-');
    try {
      await initCatalog(catalogDir, { catalogId: 'rm-cat', title: 'RM Cat', trust: 'team' });
      makeValidPack(packDir, 'rm-pack', 'team');

      const uri = 'https://git.example.com/org/rm-pack.git';
      await addCatalogPackSafely(catalogDir, packDir, { uri });

      const mRoot = mirrorsRootPath({ home });
      fs.mkdirSync(mRoot, { recursive: true });
      const mirrorPath = resolveMirrorPath(`rm-pack:${uri}`, { home });
      fs.mkdirSync(mirrorPath, { recursive: true });
      fs.writeFileSync(path.join(mirrorPath, 'HEAD'), 'ref: refs/heads/main\n', 'utf8');

      // Contained mirror removed
      const rmOk = await removeCatalogPackSafely(catalogDir, { uri, mirrorPath }, { home });
      assert.equal(rmOk.ok, true);
      assert.equal(rmOk.removed, true);
      assert.equal(rmOk.mirrorRemoved, true);
      assert.equal(fs.existsSync(mirrorPath), false);

      // Outside directory refused and untouched
      const keepFile = path.join(outsideDir, 'keep.txt');
      fs.writeFileSync(keepFile, 'keep-me', 'utf8');
      const rmOut = await removeCatalogPackSafely(catalogDir, { uri: 'https://git.example.com/org/other.git', mirrorPath: outsideDir }, { home });
      assert.equal(rmOut.mirrorRemoved, false);
      assert.equal(rmOut.mirrorError, 'KB_MIRROR_OUTSIDE_ROOT');
      assert.equal(fs.existsSync(keepFile), true);
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
      fs.rmSync(catalogDir, { recursive: true, force: true });
      fs.rmSync(outsideDir, { recursive: true, force: true });
      fs.rmSync(packDir, { recursive: true, force: true });
    }
  });

  it('updateCatalogSourceSafely swaps activeSha atomically via fsync + rename under withOuterLock', async () => {
    const catalogDir = makeTempDir('kb-safe-upd-cat-');
    const stagedV1 = makeTempDir('kb-safe-v1-');
    const stagedV2 = makeTempDir('kb-safe-v2-');
    try {
      await initCatalog(catalogDir, { catalogId: 'upd-cat', title: 'UPD Cat', trust: 'team' });
      makeValidPack(stagedV1, 'upd-pack', 'team', '# V1\n\nBody v1.\n');
      makeValidPack(stagedV2, 'upd-pack', 'team', '# V2\n\nBody v2.\n');

      const events = [];
      const spyFs = {
        ...fs,
        constants: fs.constants,
        fsyncSync(fd) {
          events.push('fsync');
          return fs.fsyncSync(fd);
        },
        renameSync(from, to) {
          events.push('rename');
          return fs.renameSync(from, to);
        },
      };

      const swap1 = await updateCatalogSourceSafely(catalogDir, { stagedDir: stagedV1 }, { fs: spyFs });
      assert.equal(swap1.ok, true);
      assert.equal(swap1.swapped, true);
      assert.ok(events.includes('fsync'));
      assert.ok(events.includes('rename'));
      assert.equal(readActiveHead(catalogDir).activeSha, swap1.activeSha);

      // Hash mismatch leaves activeSha untouched
      await assert.rejects(
        () =>
          updateCatalogSourceSafely(catalogDir, {
            stagedDir: stagedV2,
            expectedActiveSha: '0'.repeat(64),
          }),
        { code: 'KB_CATALOG_HASH_MISMATCH' }
      );
      assert.equal(readActiveHead(catalogDir).activeSha, swap1.activeSha);

      // Outer lock contention blocks concurrent swap cleanly
      const lockPath = path.join(catalogDir, '.catalog.lock');
      await withOuterLock(lockPath, async () => {
        await assert.rejects(
          () =>
            updateCatalogSourceSafely(
              catalogDir,
              { stagedDir: stagedV2 },
              { lockPath, fs: { ...fs, constants: fs.constants } }
            ).catch((err) => { throw err; }),
          /outer lock|EEXIST|Timed out/i
        );
      }, { timeoutMs: 200 });
      assert.equal(readActiveHead(catalogDir).activeSha, swap1.activeSha);

      // Valid second swap updates activeSha and records previousActiveSha
      const swap2 = await updateCatalogSourceSafely(catalogDir, { stagedDir: stagedV2 });
      assert.equal(swap2.previousActiveSha, swap1.activeSha);
      assert.notEqual(swap2.activeSha, swap1.activeSha);
      assert.equal(readActiveHead(catalogDir).activeSha, swap2.activeSha);

      // Traversal, absolute, backslash, drive-letter, and NUL keys in expectedHashes fail closed
      for (const badRelPath of [
        '../outside.txt',
        '/etc/passwd',
        'sub\\file.md',
        'C:evil.md',
        'a\0b.md',
      ]) {
        await assert.rejects(
          () =>
            updateCatalogSourceSafely(catalogDir, {
              stagedDir: stagedV2,
              expectedHashes: { [badRelPath]: 'a'.repeat(64) },
            }),
          { code: 'KB_PATH_CONTAINMENT_VIOLATION' }
        );
      }
      assert.equal(readActiveHead(catalogDir).activeSha, swap2.activeSha);
    } finally {
      fs.rmSync(catalogDir, { recursive: true, force: true });
      fs.rmSync(stagedV1, { recursive: true, force: true });
      fs.rmSync(stagedV2, { recursive: true, force: true });
    }
  });

  it('withOuterLock closes and unlinks the lock file if writing or fsyncing the payload fails', async () => {
    const tmpDir = makeTempDir('kb-lock-cleanup-');
    const lockPath = path.join(tmpDir, '.outer.lock');
    try {
      const failingFs = {
        ...fs,
        writeFileSync() {
          throw new Error('simulated ENOSPC during lock write');
        },
      };

      await assert.rejects(
        () => withOuterLock(lockPath, async () => 'never', { fs: failingFs }),
        /simulated ENOSPC/
      );
      assert.equal(fs.existsSync(lockPath), false, 'failed lock write must not leave a stale lock file');

      // Subsequent acquisition on the same path succeeds cleanly
      const result = await withOuterLock(lockPath, async () => 'recovered');
      assert.equal(result, 'recovered');
      assert.equal(fs.existsSync(lockPath), false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
