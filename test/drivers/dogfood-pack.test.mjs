import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { parseLine1Header, serializeLine1Header } from '../../src/core/header.mjs';
import { serializeJsonl } from '../../src/core/jsonl.mjs';
import { createDynamicDriver } from '../../src/drivers/dynamic-driver.mjs';
import { createGitDriver, initLocalBareRepo } from '../../src/drivers/git-driver.mjs';
import { createStaticDriver } from '../../src/drivers/static-driver.mjs';
import { buildPackIndexes } from '../../src/pack/indexer.mjs';
import { createRestApiServer } from '../../src/server/rest-api-router.mjs';
import { KbStorage_File } from '../../src/storage/file-adapter.mjs';

function makeTempDir(prefix = 'kb-dogfood-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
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

function createLoopbackTestSsrfGuard(allowedOrigin) {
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

function buildEmbeddedDogfoodFixture(destDir) {
  fs.mkdirSync(path.join(destDir, 'decisions'), { recursive: true });

  const manifest = {
    schemaVersion: 1,
    packId: 'kb-dogfood',
    title: 'KnowledgeBase Portable Dogfood Pack',
    version: '1.0.0',
    trust: 'official',
    description: 'Embedded clean-room fixture pack when no external pack is provided',
    entryCount: 2,
    updatedAt: '2026-12-30T10:00:00Z',
  };
  fs.writeFileSync(path.join(destDir, 'pack.jsonl'), serializeJsonl([manifest]), 'utf8');

  const specHeader = {
    id: 'kb-dogfood/spec-v1',
    title: 'Microkernel Specification',
    category: 'specification',
    tags: ['microkernel', 'jsonl', 'catalog'],
    phrases: ['microkernel specification', 'catalog heads'],
    updatedAt: '2026-12-30T10:00:00Z',
  };
  fs.writeFileSync(
    path.join(destDir, 'SPEC.md'),
    serializeLine1Header(
      specHeader,
      '# Microkernel Specification\n\nDomain-agnostic local-first knowledge base.\n',
      { packId: 'kb-dogfood' }
    ),
    'utf8'
  );

  const adrHeader = {
    id: 'kb-dogfood/adr-0001',
    title: 'Catalog Naming Decision',
    category: 'decision',
    tags: ['catalog', 'adr'],
    phrases: ['catalog naming'],
    updatedAt: '2026-12-30T10:00:00Z',
  };
  fs.writeFileSync(
    path.join(destDir, 'decisions', '0001-catalog.md'),
    serializeLine1Header(
      adrHeader,
      '# ADR 0001\n\nMulti-repo container is named Catalog.\n',
      { packId: 'kb-dogfood' }
    ),
    'utf8'
  );
}

/**
 * Portable pack resolution order:
 * 1. process.env.KB_DOCS_PACK (if set and contains pack.jsonl)
 * 2. ../docs relative to cwd (if exists and contains pack.jsonl)
 * 3. Embedded clean-room temp fixture
 */
function resolveDogfoodPackIntoTemp(destDir) {
  const envPack = process.env.KB_DOCS_PACK;
  if (typeof envPack === 'string' && envPack.trim().length > 0) {
    const resolvedEnv = path.resolve(envPack);
    if (fs.existsSync(path.join(resolvedEnv, 'pack.jsonl'))) {
      fs.cpSync(resolvedEnv, destDir, {
        recursive: true,
        filter: (src) => path.basename(src) !== '.git' && path.basename(src) !== 'node_modules',
      });
      return 'env:KB_DOCS_PACK';
    }
  }

  const relativeDocs = path.resolve(process.cwd(), '..', 'docs');
  if (fs.existsSync(path.join(relativeDocs, 'pack.jsonl'))) {
    fs.cpSync(relativeDocs, destDir, {
      recursive: true,
      filter: (src) => path.basename(src) !== '.git' && path.basename(src) !== 'node_modules',
    });
    return 'relative:../docs';
  }

  buildEmbeddedDogfoodFixture(destDir);
  return 'embedded-fixture';
}

describe('TC-P1-03 Dogfood: Portable Pack Parity Across static-fs, git-local, and rest-api', () => {
  it('resolves pack portably and verifies identical results across static, git-local, and rest-api', async () => {
    const tmpRoot = makeTempDir('kb-dogfood-run-');
    const packCopy = path.join(tmpRoot, 'pack');
    const bareDir = path.join(tmpRoot, 'pack.git');
    const storageDir = path.join(tmpRoot, 'storage');
    let server;

    try {
      fs.mkdirSync(packCopy, { recursive: true });
      fs.mkdirSync(storageDir, { recursive: true });

      const originKind = resolveDogfoodPackIntoTemp(packCopy);
      assert.ok(['env:KB_DOCS_PACK', 'relative:../docs', 'embedded-fixture'].includes(originKind));

      const built = buildPackIndexes(packCopy, { write: true });
      assert.ok(built.entries.length >= 1, 'Dogfood pack must have at least 1 indexed entry');

      // Seed git-local bare repo from the built pack
      await initLocalBareRepo(bareDir);
      const workDir = path.join(tmpRoot, 'work');
      fs.cpSync(packCopy, workDir, { recursive: true });
      execFileSync('git', ['init', '-b', 'main'], { cwd: workDir, stdio: 'ignore' });
      execFileSync('git', ['add', '--all'], { cwd: workDir, stdio: 'ignore' });
      execFileSync(
        'git',
        ['-c', 'user.name=KB Test', '-c', 'user.email=test@example.invalid', 'commit', '-m', 'dogfood'],
        { cwd: workDir, stdio: 'ignore' }
      );
      execFileSync('git', ['push', bareDir, 'HEAD:refs/heads/main'], {
        cwd: workDir,
        stdio: 'ignore',
      });
      execFileSync('git', ['symbolic-ref', 'HEAD', 'refs/heads/main'], {
        cwd: bareDir,
        stdio: 'ignore',
      });

      // Seed KbStorage_File + REST API server from the exact same built pack
      const storage = new KbStorage_File(storageDir);
      const commitSha = 'b'.repeat(40);
      const entryRows = built.entries.map((entryMeta) => {
        const rawBuf = fs.readFileSync(path.join(packCopy, ...entryMeta.path.split('/')));
        const parsed = parseLine1Header(rawBuf, { packId: built.pack.packId });
        return {
          entryId: entryMeta.id,
          meta: entryMeta,
          bodyMd: parsed.bodyMd,
          tombstoned: false,
        };
      });
      for (const ts of built.tombstones) {
        entryRows.push({
          entryId: ts.id,
          meta: {
            id: ts.id,
            title: '',
            category: 'tombstone',
            tags: [],
            phrases: [],
            updatedAt: ts.deletedAt,
            tombstoneReason: ts.reason,
            deletedAt: ts.deletedAt,
            ...(ts.targetTrust ? { targetTrust: ts.targetTrust } : {}),
            ...(ts.replacedBy ? { replacedBy: ts.replacedBy } : {}),
          },
          bodyMd: '',
          tombstoned: true,
        });
      }

      await storage.writeEntryShard(built.pack.packId, commitSha, entryRows);
      await storage.writeEdges(
        built.pack.packId,
        commitSha,
        built.repos.map((r) => ({ childUri: r.uri, declaredTrust: r.trust }))
      );
      await storage.putRepoHead(
        {
          sourceKey: built.pack.packId,
          activeSha: commitSha,
          trust: built.pack.trust,
          packJson: built.pack,
          updatedAt: built.pack.updatedAt,
        },
        null
      );

      server = createRestApiServer({
        storage,
        sourceKeys: [built.pack.packId],
        authenticate: (req) => {
          if (req.headers.authorization === 'Bearer dogfood-token') {
            return {
              ok: true,
              principalId: 'principal-dogfood',
              trust: built.pack.trust,
              scopes: ['*'],
            };
          }
          return { ok: false, status: 401 };
        },
      });
      const baseUrl = await listenServer(server);

      const staticDriver = createStaticDriver({
        id: built.pack.packId,
        backend: 'static',
        transport: 'static-fs',
        uri: packCopy,
        trust: built.pack.trust,
        mode: 'ro',
      });

      const gitDriver = createGitDriver({
        id: built.pack.packId,
        backend: 'git',
        transport: 'git-local',
        uri: bareDir,
        trust: built.pack.trust,
        mode: 'ro',
      });

      const restDriver = createDynamicDriver(
        {
          id: built.pack.packId,
          packId: built.pack.packId,
          backend: 'dynamic',
          transport: 'rest-api',
          uri: baseUrl,
          trust: built.pack.trust,
          mode: 'ro',
          authRef: 'dogfood-ref',
        },
        {
          ssrfGuard: createLoopbackTestSsrfGuard(baseUrl),
          resolveAuth: async () => 'dogfood-token',
        }
      );

      const [staticManifest, gitManifest, restManifest] = await Promise.all([
        staticDriver.getManifest(),
        gitDriver.getManifest(),
        restDriver.getManifest(),
      ]);
      assert.deepStrictEqual(gitManifest, staticManifest);
      assert.deepStrictEqual(restManifest, staticManifest);

      const [staticQuery, gitQuery, restQuery] = await Promise.all([
        staticDriver.query(),
        gitDriver.query(),
        restDriver.query(),
      ]);
      assert.equal(staticQuery.total, built.entries.length);
      assert.deepStrictEqual(gitQuery, staticQuery);
      assert.deepStrictEqual(restQuery, staticQuery);

      // Verify metadata-only default & full includeBody parity on first entry
      const firstId = built.entries[0].id;
      const [sMeta, gMeta, rMeta] = await Promise.all([
        staticDriver.readEntry(firstId),
        gitDriver.readEntry(firstId),
        restDriver.readEntry(firstId),
      ]);
      assert.equal(Object.prototype.hasOwnProperty.call(sMeta, 'bodyMd'), false);
      assert.deepStrictEqual(gMeta, sMeta);
      assert.deepStrictEqual(rMeta, sMeta);

      const [sFull, gFull, rFull] = await Promise.all([
        staticDriver.readEntry(firstId, { includeBody: true }),
        gitDriver.readEntry(firstId, { includeBody: true }),
        restDriver.readEntry(firstId, { includeBody: true }),
      ]);
      assert.equal(typeof sFull.bodyMd, 'string');
      assert.ok(sFull.bodyMd.length > 0);
      assert.deepStrictEqual(gFull, sFull);
      assert.deepStrictEqual(rFull, sFull);
    } finally {
      await closeServer(server);
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
