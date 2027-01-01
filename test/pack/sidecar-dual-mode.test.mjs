import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { checkCollisions, findOrphanSidecars } from '../../scripts/check-collisions.mjs';
import {
  HeaderValidationError,
  parseMetaSidecar,
  readEntryDocument,
  serializeLine1Header,
} from '../../src/core/header.mjs';
import { serializeJsonl } from '../../src/core/jsonl.mjs';
import { createGitDriver, initLocalBareRepo } from '../../src/drivers/git-driver.mjs';
import { createStaticDriver } from '../../src/drivers/static-driver.mjs';
import { buildPackIndexes, computeEntrySha256 } from '../../src/pack/indexer.mjs';

const ISO_TS = '2026-12-31T09:00:00Z';

async function withTempDir(prefix, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  try {
    return await fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('PA-077: parseMetaSidecar enforces schema, packId prefix, UTF-8/LF/no-BOM, and zero prototype keys', () => {
  const meta = {
    id: 'sidecar-pack/vendored',
    title: 'Vendored Spec',
    category: 'reference',
    tags: ['vendored'],
    phrases: ['vendored doc'],
    updatedAt: ISO_TS,
  };
  const json = `${JSON.stringify(meta)}\n`;
  const parsed = parseMetaSidecar(json, { packId: 'sidecar-pack' });
  assert.deepEqual(parsed.header, meta);

  assert.throws(
    () => parseMetaSidecar(`\uFEFF${json}`, { packId: 'sidecar-pack' }),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_BOM_REJECTED'
  );
  assert.throws(
    () => parseMetaSidecar(`${JSON.stringify(meta)}\r\n`, { packId: 'sidecar-pack' }),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_CRLF_REJECTED'
  );
  assert.throws(
    () => parseMetaSidecar(json, { packId: 'other-pack' }),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_HEADER_PACK_MISMATCH'
  );
  assert.throws(
    () => parseMetaSidecar(`{"__proto__":{"x":1}}\n`),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_HEADER_PROTOTYPE_KEY'
  );
});

test('PA-077: readEntryDocument preserves canonical digest parity via serializeLine1Header and rejects dual-carrier conflict', () => {
  const meta = {
    id: 'sidecar-pack/instructions',
    title: 'Byte-Identical Instructions',
    category: 'instructions',
    tags: ['agent'],
    phrases: ['byte identical'],
    updatedAt: ISO_TS,
  };
  const rawBody = '# Instructions\n\nKeep these exact bytes unmodified.\n';
  const summaryMd = '## Summary\n\nPure Markdown summary sidecar.\n';

  const sidecarDoc = readEntryDocument(rawBody, {
    packId: 'sidecar-pack',
    metaInput: `${JSON.stringify(meta)}\n`,
    summaryInput: summaryMd,
    relPath: 'instructions.md',
  });
  assert.equal(sidecarDoc.metaMode, 'sidecar');
  assert.equal(sidecarDoc.headerBytes, 0);
  assert.equal(sidecarDoc.bodyMd, rawBody);
  assert.equal(sidecarDoc.summaryMd, summaryMd);

  const inlineText = serializeLine1Header(meta, rawBody, { packId: 'sidecar-pack' });
  const inlineDoc = readEntryDocument(inlineText, {
    packId: 'sidecar-pack',
    relPath: 'instructions.md',
  });
  assert.equal(inlineDoc.metaMode, 'inline');
  assert.ok(inlineDoc.headerBytes > 0);
  assert.equal(
    computeEntrySha256(sidecarDoc.canonicalDoc),
    computeEntrySha256(inlineDoc.canonicalDoc)
  );

  // Dual-carrier conflict rejected
  assert.throws(
    () =>
      readEntryDocument(inlineText, {
        packId: 'sidecar-pack',
        metaInput: `${JSON.stringify(meta)}\n`,
        relPath: 'instructions.md',
      }),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_SIDECAR_CONFLICT'
  );
});

test('PA-077: indexer, static-driver, and git-driver support .meta/.summary.md sidecars and reject orphans', async () => {
  await withTempDir('kb-sidecar-pack-', async (root) => {
    const packDir = path.join(root, 'pack');
    const bareDir = path.join(root, 'bare.git');
    fs.mkdirSync(packDir, { recursive: true });

    const meta = {
      id: 'sc-pack/vendor-doc',
      title: 'Vendor Document',
      category: 'reference',
      tags: ['vendor'],
      phrases: ['vendor doc'],
      updatedAt: ISO_TS,
    };
    const bodyMd = '# Vendor Document\n\nUntouched upstream prose.\n';
    const summaryMd = 'Pure Markdown summary sidecar.\n';

    fs.writeFileSync(
      path.join(packDir, 'pack.jsonl'),
      serializeJsonl([
        {
          schemaVersion: 1,
          packId: 'sc-pack',
          title: 'Sidecar Pack',
          version: '1.0.0',
          trust: 'official',
          entryCount: 1,
          updatedAt: ISO_TS,
        },
      ]),
      'utf8'
    );
    fs.writeFileSync(path.join(packDir, 'vendor-doc.md'), bodyMd, 'utf8');
    fs.writeFileSync(path.join(packDir, 'vendor-doc.md.meta'), `${JSON.stringify(meta)}\n`, 'utf8');
    fs.writeFileSync(path.join(packDir, 'vendor-doc.md.summary.md'), summaryMd, 'utf8');

    const built = buildPackIndexes(packDir);
    assert.equal(built.entries.length, 1);
    assert.equal(built.hashes[0].headerBytes, 0);
    assert.equal(
      built.entries[0].sha256,
      computeEntrySha256(serializeLine1Header(meta, bodyMd, { packId: 'sc-pack' }))
    );

    // static-fs reads sidecar entry cleanly
    const staticDriver = createStaticDriver({
      id: 'sc-static',
      backend: 'static',
      transport: 'static-fs',
      uri: packDir,
      trust: 'official',
      mode: 'ro',
    });
    const staticEntry = await staticDriver.readEntry('sc-pack/vendor-doc', { includeBody: true });
    assert.equal(staticEntry.bodyMd, bodyMd);

    // git-local reads sidecar entry and reports metaMode: 'sidecar'
    await initLocalBareRepo(bareDir);
    const workDir = path.join(root, 'work');
    fs.cpSync(packDir, workDir, { recursive: true });
    execFileSync('git', ['init', '-b', 'main'], { cwd: workDir, stdio: 'ignore' });
    execFileSync('git', ['add', '--all'], { cwd: workDir, stdio: 'ignore' });
    execFileSync(
      'git',
      ['-c', 'user.name=KB', '-c', 'user.email=kb@local.invalid', 'commit', '-m', 'sidecar'],
      { cwd: workDir, stdio: 'ignore' }
    );
    execFileSync('git', ['push', bareDir, 'HEAD:refs/heads/main'], { cwd: workDir, stdio: 'ignore' });
    execFileSync('git', ['symbolic-ref', 'HEAD', 'refs/heads/main'], { cwd: bareDir, stdio: 'ignore' });

    const gitDriver = createGitDriver({
      id: 'sc-git',
      backend: 'git',
      transport: 'git-local',
      uri: bareDir,
      trust: 'official',
      mode: 'ro',
    });
    const gitEntry = await gitDriver.readEntry('sc-pack/vendor-doc', {
      includeBody: true,
      includeMetaMode: true,
    });
    assert.equal(gitEntry.bodyMd, bodyMd);
    assert.equal(gitEntry.metaMode, 'sidecar');

    // Orphan sidecars rejected by indexer and check-collisions
    fs.writeFileSync(path.join(packDir, 'ghost.md.meta'), `${JSON.stringify(meta)}\n`, 'utf8');
    assert.throws(
      () => buildPackIndexes(packDir, { write: false }),
      (err) => err.code === 'KB_ORPHAN_SIDECAR'
    );
    const colRes = checkCollisions(packDir, { useFilesystem: true });
    assert.equal(colRes.ok, false);
    assert.ok(colRes.orphanSidecars.some((o) => o.code === 'KB_ORPHAN_SIDECAR' && o.path === 'ghost.md.meta'));

    assert.deepEqual(findOrphanSidecars(['docs/a.md', 'docs/a.md.meta', 'docs/b.md.summary.md']), [
      {
        code: 'KB_ORPHAN_SIDECAR',
        path: 'docs/b.md.summary.md',
        expectedEntry: 'docs/b.md',
      },
    ]);
  });
});
