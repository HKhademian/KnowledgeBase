import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { parseLine1Header, serializeLine1Header } from '../../src/core/header.mjs';
import { parseJsonl, serializeJsonl } from '../../src/core/jsonl.mjs';
import { validateSchema } from '../../src/core/schemas.mjs';
import { createDynamicDriver } from '../../src/drivers/dynamic-driver.mjs';
import { createGitDriver, initLocalBareRepo } from '../../src/drivers/git-driver.mjs';
import { createStaticDriver } from '../../src/drivers/static-driver.mjs';
import {
  PackIndexError,
  buildPackIndexes,
  computeClaimScopeDigest,
  verifyPackIndexes,
} from '../../src/pack/indexer.mjs';
import { createRestApiServer } from '../../src/server/rest-api-router.mjs';
import { KbStorage_File } from '../../src/storage/file-adapter.mjs';

const ISO_TS = '2026-12-30T20:00:00Z';
const ISO_TS_LATER = '2026-12-31T08:30:00Z';

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-prov-idx-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function writeManifest(packDir, entryCount, packId = 'prov-pack') {
  const manifest = {
    schemaVersion: 1,
    packId,
    title: 'Provenance Test Pack',
    version: '1.0.0',
    trust: 'team',
    entryCount,
    updatedAt: ISO_TS,
  };
  fs.writeFileSync(
    path.join(packDir, 'pack.jsonl'),
    serializeJsonl([manifest], { schema: 'pack' }),
    'utf8'
  );
  return manifest;
}

function listenServer(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve(`http://127.0.0.1:${addr.port}`);
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => {
    if (!server) return resolve();
    server.close(() => resolve());
  });
}

function createLoopbackGuard(allowedOrigin) {
  return {
    async assertUrlAllowed(rawUrl) {
      const parsed = new URL(rawUrl);
      if (parsed.origin !== allowedOrigin) {
        const err = new Error('Origin denied');
        err.code = 'KB_SSRF_ORIGIN_DENIED';
        throw err;
      }
      return {
        url: parsed.toString(),
        origin: parsed.origin,
        hostname: parsed.hostname,
        resolvedIps: ['127.0.0.1'],
      };
    },
    async safeFetch(rawUrl, init = {}) {
      const check = await this.assertUrlAllowed(rawUrl);
      return fetch(check.url, { ...init, redirect: 'manual' });
    },
  };
}

test('PA-063: provenance.jsonl is derived, sorted, prose-free, schema-valid, and supports sha256/artifact/label versionScope', () => {
  withTempDir((packDir) => {
    writeManifest(packDir, 4);

    // 1. Self-hashed claim-scope digest entry
    const zetaBody = '# Zeta\n\nUNIQUE_PROSE_BODY_9911 must never appear in provenance index.\n';
    const zetaHeaderNoScope = {
      id: 'prov-pack/zeta',
      title: 'Zeta Claim',
      category: 'guide',
      tags: ['claim'],
      phrases: ['zeta claim'],
      updatedAt: ISO_TS,
      status: 'active',
      evidenceTier: 'verified-code',
      provenance: {
        sourceRef: 'src/core/schemas.mjs',
        observedAt: ISO_TS,
        sourceTrust: 'first-party',
      },
    };
    const digest = computeClaimScopeDigest(zetaHeaderNoScope, zetaBody);
    const zetaHeader = {
      ...zetaHeaderNoScope,
      provenance: { ...zetaHeaderNoScope.provenance, versionScope: `sha256:${digest}` },
    };
    fs.writeFileSync(
      path.join(packDir, 'zeta.md'),
      serializeLine1Header(zetaHeader, zetaBody, { packId: 'prov-pack' }),
      'utf8'
    );

    // 2. External artifact:sha256:<hex> passthrough (never recomputed)
    const artifactHeader = {
      id: 'prov-pack/alpha',
      title: 'Alpha Artifact',
      category: 'guide',
      tags: ['artifact'],
      phrases: ['alpha artifact'],
      updatedAt: ISO_TS,
      status: 'active',
      evidenceTier: 'verified-live',
      provenance: {
        sourceRef: 'tool:probe-42',
        observedAt: ISO_TS,
        versionScope: `artifact:sha256:${'d'.repeat(64)}`,
        sourceTrust: 'tool-verified',
      },
    };
    fs.writeFileSync(
      path.join(packDir, 'alpha.md'),
      serializeLine1Header(artifactHeader, '# Alpha\n\nBody.\n', { packId: 'prov-pack' }),
      'utf8'
    );

    // 3. Label versionScope passthrough
    const labelHeader = {
      id: 'prov-pack/middle',
      title: 'Middle Label',
      category: 'guide',
      tags: ['label'],
      phrases: ['middle label'],
      updatedAt: ISO_TS,
      status: 'active',
      evidenceTier: 'reported-by-peer',
      provenance: {
        sourceRef: 'notes/peer.md',
        observedAt: ISO_TS,
        versionScope: 'release-2026.12',
        sourceTrust: 'peer-reported',
      },
    };
    fs.writeFileSync(
      path.join(packDir, 'middle.md'),
      serializeLine1Header(labelHeader, '# Middle\n\nBody.\n', { packId: 'prov-pack' }),
      'utf8'
    );

    // 4. Legacy entry without evidenceTier/provenance produces no row
    const legacyHeader = {
      id: 'prov-pack/legacy',
      title: 'Legacy Entry',
      category: 'guide',
      tags: ['legacy'],
      phrases: ['legacy entry'],
      updatedAt: ISO_TS,
    };
    fs.writeFileSync(
      path.join(packDir, 'legacy.md'),
      serializeLine1Header(legacyHeader, '# Legacy\n\nBody.\n', { packId: 'prov-pack' }),
      'utf8'
    );

    const built = buildPackIndexes(packDir);
    assert.equal(verifyPackIndexes(packDir).ok, true);

    const provBuf = fs.readFileSync(path.join(packDir, 'index', 'provenance.jsonl'));
    const provText = provBuf.toString('utf8');
    assert.equal(provText.includes('UNIQUE_PROSE_BODY_9911'), false);

    const rows = parseJsonl(provBuf, { schema: 'provenanceRow' });
    assert.deepEqual(
      rows.map((r) => r.id),
      ['prov-pack/alpha', 'prov-pack/middle', 'prov-pack/zeta']
    );
    for (const row of rows) {
      assert.equal(validateSchema('provenanceRow', row).ok, true);
      assert.ok(Buffer.byteLength(JSON.stringify(row), 'utf8') <= 512);
    }
    assert.equal(rows[2].versionScope, `sha256:${digest}`);

    // Digest stays valid after bumping only updatedAt
    const zetaResaved = { ...zetaHeader, updatedAt: ISO_TS_LATER };
    fs.writeFileSync(
      path.join(packDir, 'zeta.md'),
      serializeLine1Header(zetaResaved, zetaBody, { packId: 'prov-pack' }),
      'utf8'
    );
    buildPackIndexes(packDir);
    assert.equal(verifyPackIndexes(packDir).ok, true);

    // Flipping one hex nibble fails closed with KB_VERSION_SCOPE_MISMATCH and leaves index/ untouched
    const indexEntriesBefore = fs.readFileSync(path.join(packDir, 'index', 'entries.jsonl'));
    const indexProvBefore = fs.readFileSync(path.join(packDir, 'index', 'provenance.jsonl'));
    const flipped = (digest[0] === '0' ? '1' : '0') + digest.slice(1);
    const badHeader = {
      ...zetaResaved,
      provenance: { ...zetaResaved.provenance, versionScope: `sha256:${flipped}` },
    };
    fs.writeFileSync(
      path.join(packDir, 'zeta.md'),
      serializeLine1Header(badHeader, zetaBody, { packId: 'prov-pack' }),
      'utf8'
    );
    assert.throws(
      () => buildPackIndexes(packDir),
      (err) => err instanceof PackIndexError && err.code === 'KB_VERSION_SCOPE_MISMATCH'
    );
    assert.equal(
      fs.readFileSync(path.join(packDir, 'index', 'entries.jsonl')).equals(indexEntriesBefore),
      true
    );
    assert.equal(
      fs.readFileSync(path.join(packDir, 'index', 'provenance.jsonl')).equals(indexProvBefore),
      true
    );
  });
});

test('PA-063: re-save preserves evidenceTier and provenance across git-local, static-fs, dynamic, and REST router paths', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-prov-resave-'));
  let restServer;
  try {
    const prov = {
      sourceRef: 'src/core/header.mjs',
      observedAt: ISO_TS,
      versionScope: 'v1.0.0',
      sourceTrust: 'first-party',
    };
    const initialHeader = {
      id: 'prov-pack/entry',
      title: 'Initial Title',
      category: 'guide',
      tags: ['prov'],
      phrases: ['prov entry'],
      updatedAt: ISO_TS,
      status: 'active',
      evidenceTier: 'verified-code',
      provenance: prov,
    };
    const initialBody = '# Entry\n\nBody text.\n';

    // 1. static-fs (mode: rw)
    const staticDir = path.join(tmp, 'static-pack');
    fs.mkdirSync(path.join(staticDir, 'guides'), { recursive: true });
    writeManifest(staticDir, 1);
    fs.writeFileSync(
      path.join(staticDir, 'guides', 'entry.md'),
      serializeLine1Header(initialHeader, initialBody, { packId: 'prov-pack' }),
      'utf8'
    );
    const built = buildPackIndexes(staticDir);

    const staticDriver = createStaticDriver({
      id: 'prov-pack',
      backend: 'static',
      transport: 'static-fs',
      uri: staticDir,
      trust: 'team',
      mode: 'rw',
    });
    await staticDriver.saveEntry({
      meta: {
        id: 'prov-pack/entry',
        path: 'guides/entry.md',
        title: 'Updated Static Title',
        category: 'guide',
        tags: ['prov'],
        phrases: ['prov entry'],
        updatedAt: ISO_TS_LATER,
        status: 'active',
      },
      bodyMd: '# Entry\n\nUpdated body.\n',
    });
    const staticAfter = parseLine1Header(
      fs.readFileSync(path.join(staticDir, 'guides', 'entry.md')),
      { packId: 'prov-pack' }
    ).header;
    assert.equal(staticAfter.evidenceTier, 'verified-code');
    assert.deepEqual(staticAfter.provenance, prov);

    // 2. git-local (mode: rw)
    const bareDir = path.join(tmp, 'bare.git');
    await initLocalBareRepo(bareDir);
    const seedWork = path.join(tmp, 'seed-work');
    fs.mkdirSync(path.join(seedWork, 'guides'), { recursive: true });
    writeManifest(seedWork, 1);
    fs.writeFileSync(
      path.join(seedWork, 'guides', 'entry.md'),
      serializeLine1Header(initialHeader, initialBody, { packId: 'prov-pack' }),
      'utf8'
    );
    buildPackIndexes(seedWork);
    execFileSync('git', ['init', '-b', 'main'], { cwd: seedWork, stdio: 'ignore' });
    execFileSync('git', ['add', '--all'], { cwd: seedWork, stdio: 'ignore' });
    execFileSync(
      'git',
      ['-c', 'user.name=KB Test', '-c', 'user.email=test@example.invalid', 'commit', '-m', 'seed'],
      { cwd: seedWork, stdio: 'ignore' }
    );
    execFileSync('git', ['push', bareDir, 'HEAD:refs/heads/main'], { cwd: seedWork, stdio: 'ignore' });
    execFileSync('git', ['symbolic-ref', 'HEAD', 'refs/heads/main'], { cwd: bareDir, stdio: 'ignore' });

    const gitDriver = createGitDriver({
      id: 'prov-pack',
      backend: 'git',
      transport: 'git-local',
      uri: bareDir,
      trust: 'team',
      mode: 'rw',
    });
    await gitDriver.saveEntry({
      meta: {
        id: 'prov-pack/entry',
        path: 'guides/entry.md',
        title: 'Updated Git Title',
        category: 'guide',
        tags: ['prov'],
        phrases: ['prov entry'],
        updatedAt: ISO_TS_LATER,
        status: 'active',
      },
      bodyMd: '# Entry\n\nUpdated git body.\n',
    });
    const gitProvRows = parseJsonl(
      execFileSync('git', ['show', 'HEAD:index/provenance.jsonl'], { cwd: bareDir }),
      { schema: 'provenanceRow' }
    );
    assert.equal(gitProvRows.length, 1);
    assert.equal(gitProvRows[0].evidenceTier, 'verified-code');
    assert.equal(gitProvRows[0].versionScope, 'v1.0.0');

    // 3. REST router + dynamic driver
    const storageDir = path.join(tmp, 'storage');
    fs.mkdirSync(storageDir, { recursive: true });
    const storage = new KbStorage_File(storageDir);
    const seedSha = 'b'.repeat(40);
    await storage.writeEntryShard('prov-pack', seedSha, [
      {
        entryId: 'prov-pack/entry',
        meta: {
          ...initialHeader,
          path: 'guides/entry.md',
          sha256: built.entries[0].sha256,
          byteLength: built.entries[0].byteLength,
        },
        bodyMd: initialBody,
        tombstoned: false,
      },
    ]);
    await storage.putRepoHead(
      {
        sourceKey: 'prov-pack',
        activeSha: seedSha,
        trust: 'team',
        packJson: built.pack,
        updatedAt: ISO_TS,
      },
      null
    );

    restServer = createRestApiServer({
      storage,
      sourceKeys: ['prov-pack'],
      authenticate: (req) =>
        req.headers.authorization === 'Bearer prov-token'
          ? { ok: true, principalId: 'principal-prov', trust: 'team', scopes: ['*'] }
          : { ok: false, status: 401 },
    });
    const restUrl = await listenServer(restServer);

    const dynamicDriver = createDynamicDriver(
      {
        id: 'prov-pack',
        packId: 'prov-pack',
        backend: 'dynamic',
        transport: 'rest-api',
        uri: restUrl,
        trust: 'team',
        mode: 'rw',
        authRef: 'prov-ref',
      },
      {
        ssrfGuard: createLoopbackGuard(restUrl),
        resolveAuth: async () => 'prov-token',
      }
    );

    // Re-save without evidenceTier/provenance -> server inherits from stored header
    const resaveEntry = {
      meta: {
        id: 'prov-pack/entry',
        path: 'guides/entry.md',
        title: 'Updated Dynamic Title',
        category: 'guide',
        tags: ['prov'],
        phrases: ['prov entry'],
        updatedAt: ISO_TS_LATER,
        status: 'active',
      },
      bodyMd: '# Entry\n\nUpdated dynamic body.\n',
    };
    const dryRun = await dynamicDriver.saveEntry(resaveEntry, { dryRun: true });
    const saved = await dynamicDriver.saveEntry(resaveEntry, { dryRunToken: dryRun.dryRunToken });
    assert.equal(saved.ok, true);
    assert.equal(saved.meta.evidenceTier, 'verified-code');
    assert.deepEqual(saved.meta.provenance, prov);

    // Verify GET raw markdown returns both fields on line 1
    const getRes = await fetch(`${restUrl}/v1/packs/prov-pack/entries/prov-pack%2Fentry`, {
      headers: { Authorization: 'Bearer prov-token' },
    });
    assert.equal(getRes.status, 200);
    const mdText = await getRes.text();
    const gotHeader = parseLine1Header(mdText, { packId: 'prov-pack' }).header;
    assert.equal(gotHeader.evidenceTier, 'verified-code');
    assert.deepEqual(gotHeader.provenance, prov);

    // Dynamic driver also forwards explicit evidenceTier/provenance on update
    const updatedProv = { ...prov, versionScope: 'v2.0.0' };
    const updateEntry = {
      meta: {
        ...resaveEntry.meta,
        evidenceTier: 'verified-live',
        provenance: updatedProv,
      },
      bodyMd: '# Entry\n\nExplicit provenance update.\n',
    };
    const dryRun2 = await dynamicDriver.saveEntry(updateEntry, { dryRun: true });
    const saved2 = await dynamicDriver.saveEntry(updateEntry, { dryRunToken: dryRun2.dryRunToken });
    assert.equal(saved2.meta.evidenceTier, 'verified-live');
    assert.deepEqual(saved2.meta.provenance, updatedProv);
  } finally {
    await closeServer(restServer);
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
