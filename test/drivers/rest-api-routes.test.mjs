import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import crypto from 'node:crypto';
import { parseLine1Header } from '../../src/core/header.mjs';
import { parseJsonl } from '../../src/core/jsonl.mjs';
import { createDynamicDriver } from '../../src/drivers/dynamic-driver.mjs';
import { INDEX_KINDS } from '../../src/drivers/normalize.mjs';
import { AclCache, PartitionedShardCache } from '../../src/security/acl-cache.mjs';
import { MutationWall } from '../../src/security/mutation-wall.mjs';
import { CANONICAL_REST_ROUTES, createRestApiServer } from '../../src/server/rest-api-router.mjs';
import { KbStorage_File } from '../../src/storage/file-adapter.mjs';

function makeTempDir(prefix = 'kb-rest-api-') {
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

function rawHttpGet(baseUrl, rawPath, headers = {}) {
  const parsed = new URL(baseUrl);
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: parsed.hostname,
        port: Number(parsed.port),
        method: 'GET',
        path: rawPath,
        headers,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({
            status: res.statusCode,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );
    req.on('error', reject);
    req.end();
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

async function seedPack(storage, { packId, trust, entries, edges = [] }) {
  const commitSha = `sha-${packId}-v1`;
  const packJson = {
    schemaVersion: 1,
    packId,
    title: `Pack ${packId}`,
    version: '1.0.0',
    trust,
    entryCount: entries.length,
    updatedAt: '2026-12-30T10:00:00Z',
  };
  await storage.writeEntryShard(packId, commitSha, entries);
  await storage.writeEdges(packId, commitSha, edges);
  await storage.putRepoHead(
    {
      sourceKey: packId,
      activeSha: commitSha,
      trust,
      packJson,
      updatedAt: packJson.updatedAt,
    },
    null
  );
}

describe('PA-021: All 8 Canonical REST API Routes, Mutation Wall, Tombstones & SEC-P1-07 ACL Isolation', () => {
  let tmpDir;
  let storage;
  let server;
  let baseUrl;
  let nowMs;
  let aclCache;
  let mutationWall;
  let revokedTokens;
  let authzOverrides;

  before(async () => {
    tmpDir = makeTempDir('kb-rest-routes-');
    nowMs = Date.parse('2026-12-30T12:00:00Z');
    storage = new KbStorage_File(tmpDir, { now: () => nowMs });
    aclCache = new AclCache({ now: () => nowMs, ttlMs: 300_000 });
    mutationWall = new MutationWall({ now: () => nowMs, defaultTtlMs: 60_000 });
    revokedTokens = new Set();
    authzOverrides = new Map();

    await seedPack(storage, {
      packId: 'official-pack',
      trust: 'official',
      entries: [
        {
          entryId: 'official-pack/core-guide',
          meta: {
            id: 'official-pack/core-guide',
            path: 'core-guide.md',
            title: 'Official Core Guide',
            category: 'core',
            tags: ['official', 'spec'],
            phrases: ['official core guide'],
            updatedAt: '2026-12-30T10:00:00Z',
            sha256: 'a'.repeat(64),
            byteLength: 128,
          },
          bodyMd: '# Official Core Guide\n\nAuthoritative content.\n',
          tombstoned: false,
        },
      ],
      edges: [{ childUri: 'https://git.example.com/org/team-pack.git', declaredTrust: 'team' }],
    });

    await seedPack(storage, {
      packId: 'team-pack',
      trust: 'team',
      entries: [
        {
          entryId: 'team-pack/runbook',
          meta: {
            id: 'team-pack/runbook',
            path: 'runbook.md',
            title: 'Team Runbook',
            category: 'operations',
            tags: ['ops', 'team'],
            phrases: ['team runbook'],
            updatedAt: '2026-12-30T10:00:00Z',
            sha256: 'b'.repeat(64),
            byteLength: 128,
          },
          bodyMd: '# Team Runbook\n\nPrivate team procedures.\n',
          tombstoned: false,
        },
      ],
    });

    await seedPack(storage, {
      packId: 'private-alice',
      trust: 'personal',
      entries: [
        {
          entryId: 'private-alice/secret-note',
          meta: {
            id: 'private-alice/secret-note',
            path: 'secret-note.md',
            title: 'Alice Private Note',
            category: 'notes',
            tags: ['private'],
            phrases: ['alice private note'],
            updatedAt: '2026-12-30T10:00:00Z',
            sha256: 'c'.repeat(64),
            byteLength: 128,
          },
          bodyMd: '# Private\n\nOnly Alice may read this.\n',
          tombstoned: false,
        },
      ],
    });

    const tokens = {
      'token-alice': { principalId: 'principal-alice', trust: 'team' },
      'token-bob': { principalId: 'principal-bob', trust: 'team' },
      'token-admin': { principalId: 'principal-admin', trust: 'official' },
    };

    server = createRestApiServer({
      storage,
      aclCache,
      mutationWall,
      now: () => nowMs,
      sourceKeys: ['official-pack', 'team-pack', 'private-alice'],
      authenticate: (req) => {
        const header = req.headers.authorization ?? '';
        const match = /^Bearer\s+(\S+)$/i.exec(header);
        if (!match) return { ok: false, status: 401, reason: 'missing bearer token' };
        const tok = match[1];
        const user = tokens[tok];
        if (!user) return { ok: false, status: 401, reason: 'unknown token' };
        if (revokedTokens.has(tok)) {
          return { ok: false, status: 401, principalId: user.principalId, reason: 'revoked' };
        }
        return { ok: true, ...user };
      },
      authorize: ({ principalId, packId, action }) => {
        const overrideKey = `${principalId}:${packId}:${action}`;
        if (authzOverrides.has(overrideKey)) {
          return authzOverrides.get(overrideKey);
        }
        if (packId === 'private-alice') {
          return principalId === 'principal-alice';
        }
        if (packId === 'official-pack' && action === 'write') {
          return principalId === 'principal-admin' || principalId === 'principal-bob';
        }
        return true;
      },
    });
    baseUrl = await listenServer(server);
  });

  after(async () => {
    await closeServer(server);
    if (tmpDir && fs.existsSync(tmpDir)) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('declares all 8 canonical routes and serves GET /v1/catalog/heads with ETag/304 & per-principal filtering', async () => {
    assert.equal(CANONICAL_REST_ROUTES.length, 8);

    // Alice sees all 3 packs (including private-alice)
    const aliceRes = await fetch(`${baseUrl}/v1/catalog/heads`, {
      headers: { Authorization: 'Bearer token-alice' },
    });
    assert.equal(aliceRes.status, 200);
    const aliceEtag = aliceRes.headers.get('etag');
    assert.ok(aliceEtag);
    const aliceData = await aliceRes.json();
    assert.deepEqual(
      aliceData.heads.map((h) => h.packId),
      ['official-pack', 'private-alice', 'team-pack']
    );

    // Conditional GET with matching If-None-Match returns 304 Not Modified
    const notModRes = await fetch(`${baseUrl}/v1/catalog/heads`, {
      headers: {
        Authorization: 'Bearer token-alice',
        'If-None-Match': aliceEtag,
      },
    });
    assert.equal(notModRes.status, 304);

    // Bob does NOT see private-alice
    const bobRes = await fetch(`${baseUrl}/v1/catalog/heads`, {
      headers: { Authorization: 'Bearer token-bob' },
    });
    assert.equal(bobRes.status, 200);
    const bobData = await bobRes.json();
    assert.deepEqual(
      bobData.heads.map((h) => h.packId),
      ['official-pack', 'team-pack']
    );
  });

  it('serves manifest (with 304), all 6 index kinds (metadata-only, zero bodyMd), and full entries', async () => {
    // Route 2: GET /v1/packs/{packId}/manifest
    const manRes = await fetch(`${baseUrl}/v1/packs/official-pack/manifest`, {
      headers: { Authorization: 'Bearer token-alice' },
    });
    assert.equal(manRes.status, 200);
    const manEtag = manRes.headers.get('etag');
    const manData = await manRes.json();
    assert.equal(manData.packJson.packId, 'official-pack');
    assert.equal(manData.activeSha, 'sha-official-pack-v1');

    const man304 = await fetch(`${baseUrl}/v1/packs/official-pack/manifest`, {
      headers: { Authorization: 'Bearer token-alice', 'If-None-Match': manEtag },
    });
    assert.equal(man304.status, 304);

    // Route 3: GET /v1/packs/{packId}/index/{kind}
    for (const kind of INDEX_KINDS) {
      const idxRes = await fetch(`${baseUrl}/v1/packs/official-pack/index/${kind}`, {
        headers: { Authorization: 'Bearer token-alice' },
      });
      assert.equal(idxRes.status, 200, `index/${kind} should return 200`);
      const text = await idxRes.text();
      assert.equal(text.includes('Authoritative content'), false, `index/${kind} must not leak bodyMd`);
      const rows = parseJsonl(text);
      if (kind === 'entries') {
        assert.equal(rows.length, 1);
        assert.equal(Object.prototype.hasOwnProperty.call(rows[0], 'bodyMd'), false);
      }
      if (kind === 'repos') {
        assert.equal(rows.length, 1);
        assert.equal(rows[0].uri, 'https://git.example.com/org/team-pack.git');
      }
    }

    // Invalid index kind rejected with 400
    const badKind = await fetch(`${baseUrl}/v1/packs/official-pack/index/invalidkind`, {
      headers: { Authorization: 'Bearer token-alice' },
    });
    assert.equal(badKind.status, 400);

    // Route 4: GET /v1/packs/{packId}/entries/{entryId} serves raw canonical markdown
    const entryRes = await fetch(
      `${baseUrl}/v1/packs/official-pack/entries/${encodeURIComponent('official-pack/core-guide')}`,
      { headers: { Authorization: 'Bearer token-alice' } }
    );
    assert.equal(entryRes.status, 200);
    assert.match(entryRes.headers.get('content-type'), /^text\/markdown; charset=utf-8$/);
    assert.equal(entryRes.headers.get('x-content-type-options'), 'nosniff');
    const etag = entryRes.headers.get('etag');
    assert.match(etag, /^"sha256:[0-9a-f]{64}"$/);
    const rawText = await entryRes.text();
    assert.equal(entryRes.headers.get('content-length'), String(Buffer.byteLength(rawText, 'utf8')));
    const parsedEntry = parseLine1Header(rawText, { packId: 'official-pack' });
    assert.equal(parsedEntry.header.id, 'official-pack/core-guide');
    assert.equal(parsedEntry.bodyMd, '# Official Core Guide\n\nAuthoritative content.\n');
    const digest = crypto.createHash('sha256').update(Buffer.from(rawText, 'utf8')).digest('hex');
    assert.equal(etag, `"sha256:${digest}"`);
  });

  it('enforces 2-step single-use dryRunToken mutation wall on POST and DELETE + canTombstone non-escalation', async () => {
    const newEntry = {
      meta: {
        id: 'team-pack/deploy-checklist',
        title: 'Deploy Checklist',
        category: 'operations',
        tags: ['deploy', 'ops'],
        phrases: ['deploy checklist'],
        updatedAt: '2026-12-30T12:00:00Z',
      },
      bodyMd: '# Deploy Checklist\n\nVerify green CI.\n',
    };

    // Route 5: POST without dryRunToken fails closed (400)
    const missingTokRes = await fetch(`${baseUrl}/v1/packs/team-pack/entries`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer token-alice',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(newEntry),
    });
    assert.equal(missingTokRes.status, 400);

    // Step 1: dryRun: true issues bound single-use token
    const dryRunRes = await fetch(`${baseUrl}/v1/packs/team-pack/entries`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer token-alice',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ ...newEntry, dryRun: true }),
    });
    assert.equal(dryRunRes.status, 200);
    const dryRunData = await dryRunRes.json();
    assert.equal(dryRunData.dryRun, true);
    assert.equal(typeof dryRunData.dryRunToken, 'string');

    // Altered args with valid token fails closed (409 KB_TOKEN_MISMATCH)
    const tamperedRes = await fetch(`${baseUrl}/v1/packs/team-pack/entries`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer token-alice',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        ...newEntry,
        bodyMd: '# Tampered Body\n',
        dryRunToken: dryRunData.dryRunToken,
      }),
    });
    assert.equal(tamperedRes.status, 409);
    const tamperedBody = await tamperedRes.json();
    assert.equal(tamperedBody.code, 'KB_TOKEN_MISMATCH');

    // Cross-principal token theft fails closed (409)
    const bobStealRes = await fetch(`${baseUrl}/v1/packs/team-pack/entries`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer token-bob',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ ...newEntry, dryRunToken: dryRunData.dryRunToken }),
    });
    assert.equal(bobStealRes.status, 409);

    // Step 2: Valid commit succeeds (201)
    const commitRes = await fetch(`${baseUrl}/v1/packs/team-pack/entries`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer token-alice',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ ...newEntry, dryRunToken: dryRunData.dryRunToken }),
    });
    assert.equal(commitRes.status, 201);
    const commitData = await commitRes.json();
    assert.equal(commitData.ok, true);
    assert.equal(commitData.entryId, 'team-pack/deploy-checklist');

    // Replay of same token fails closed (409 KB_TOKEN_REPLAY)
    const replayRes = await fetch(`${baseUrl}/v1/packs/team-pack/entries`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer token-alice',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ ...newEntry, dryRunToken: dryRunData.dryRunToken }),
    });
    assert.equal(replayRes.status, 409);
    assert.equal((await replayRes.json()).code, 'KB_TOKEN_REPLAY');

    // Expired token fails closed (409 KB_TOKEN_EXPIRED)
    const expDryRun = await fetch(`${baseUrl}/v1/packs/team-pack/entries`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer token-alice',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ ...newEntry, dryRun: true }),
    });
    assert.equal(expDryRun.status, 200);
    const expDryData = await expDryRun.json();
    nowMs += 120_000;
    const expCommit = await fetch(`${baseUrl}/v1/packs/team-pack/entries`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer token-alice',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ ...newEntry, dryRunToken: expDryData.dryRunToken }),
    });
    assert.equal(expCommit.status, 409);
    assert.equal((await expCommit.json()).code, 'KB_TOKEN_EXPIRED');

    // Route 6: DELETE cross-pack namespace spoofing rejected (403)
    const crossNsRes = await fetch(
      `${baseUrl}/v1/packs/team-pack/entries/${encodeURIComponent('official-pack/core-guide')}`,
      {
        method: 'DELETE',
        headers: {
          Authorization: 'Bearer token-alice',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ dryRun: true, reason: 'spoof' }),
      }
    );
    assert.equal(crossNsRes.status, 403);
    assert.equal((await crossNsRes.json()).code, 'KB_TOMBSTONE_UNAUTHORIZED');

    // Route 6: DELETE trust non-escalation — team caller cannot tombstone official entry (403)
    const trustEscalationRes = await fetch(
      `${baseUrl}/v1/packs/official-pack/entries/${encodeURIComponent('official-pack/core-guide')}`,
      {
        method: 'DELETE',
        headers: {
          Authorization: 'Bearer token-bob',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ dryRun: true, reason: 'escalation attempt' }),
      }
    );
    assert.equal(trustEscalationRes.status, 403);
    assert.equal((await trustEscalationRes.json()).code, 'KB_TOMBSTONE_UNAUTHORIZED');

    // Valid 2-step DELETE on team-pack entry succeeds
    const delDryRun = await fetch(
      `${baseUrl}/v1/packs/team-pack/entries/${encodeURIComponent('team-pack/deploy-checklist')}`,
      {
        method: 'DELETE',
        headers: {
          Authorization: 'Bearer token-alice',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ dryRun: true, reason: 'deprecated' }),
      }
    );
    assert.equal(delDryRun.status, 200);
    const delDryData = await delDryRun.json();

    const delCommit = await fetch(
      `${baseUrl}/v1/packs/team-pack/entries/${encodeURIComponent('team-pack/deploy-checklist')}`,
      {
        method: 'DELETE',
        headers: {
          Authorization: 'Bearer token-alice',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ dryRunToken: delDryData.dryRunToken, reason: 'deprecated' }),
      }
    );
    assert.equal(delCommit.status, 200);
    const delData = await delCommit.json();
    assert.equal(delData.tombstoned, true);

    // Tombstoned entry appears in index/tombstones and is excluded from index/entries
    const tsIdx = parseJsonl(
      await (
        await fetch(`${baseUrl}/v1/packs/team-pack/index/tombstones`, {
          headers: { Authorization: 'Bearer token-alice' },
        })
      ).text()
    );
    assert.ok(tsIdx.some((t) => t.id === 'team-pack/deploy-checklist' && t.reasonCode === 'withdrawn'));

    const entriesIdx = parseJsonl(
      await (
        await fetch(`${baseUrl}/v1/packs/team-pack/index/entries`, {
          headers: { Authorization: 'Bearer token-alice' },
        })
      ).text()
    );
    assert.equal(entriesIdx.some((e) => e.id === 'team-pack/deploy-checklist'), false);
  });

  it('serves Routes 7 & 8: GET and PUT /v1/catalog/sources backed by syncUserSubs', async () => {
    const driver = createDynamicDriver(
      {
        id: 'team-pack',
        packId: 'team-pack',
        backend: 'dynamic',
        transport: 'rest-api',
        uri: baseUrl,
        trust: 'team',
        mode: 'rw',
        authRef: 'alice-ref',
      },
      {
        ssrfGuard: createLoopbackTestSsrfGuard(baseUrl),
        resolveAuth: async () => 'token-alice',
        principalId: 'principal-alice',
      }
    );

    const initial = await driver.getCatalogSources();
    assert.equal(initial.principalId, 'principal-alice');
    assert.deepEqual(initial.sources, []);

    const putRes = await driver.putCatalogSources([
      { op: 'upsert', sourceId: 'official-pack', enabled: true, pinnedRef: 'v1.0.0' },
      { op: 'upsert', sourceId: 'team-pack', enabled: true, pinnedRef: null },
    ]);
    assert.equal(putRes.sources.length, 2);

    const toggled = await driver.putCatalogSources([
      { op: 'toggle', sourceId: 'team-pack' },
    ]);
    const teamSub = toggled.sources.find((s) => s.sourceId === 'team-pack');
    assert.equal(teamSub.enabled, false);

    const afterGet = await driver.getCatalogSources();
    assert.deepStrictEqual(afterGet.sources, toggled.sources);

    // Dynamic driver pins absent meta.updatedAt client-side across dryRun/confirm
    const draftEntry = {
      meta: {
        id: 'team-pack/pinned-updated',
        title: 'Pinned UpdatedAt',
        category: 'operations',
        tags: ['ops'],
        phrases: ['pinned updatedAt'],
      },
      bodyMd: '# Pinned UpdatedAt\n',
    };
    const draftPreview = await driver.saveEntry(draftEntry, { dryRun: true });
    assert.equal(draftPreview.dryRun, true);
    const draftConfirm = await driver.saveEntry(draftEntry, {
      dryRunToken: draftPreview.dryRunToken,
    });
    assert.equal(draftConfirm.ok, true);
    assert.equal(draftConfirm.entryId, 'team-pack/pinned-updated');

    // Dynamic driver ETag / 304 support on getCatalogHeads
    const h1 = await driver.getCatalogHeads();
    assert.equal(h1.notModified, false);
    const h2 = await driver.getCatalogHeads({ useCachedEtag: true });
    assert.equal(h2.notModified, true);
    assert.deepStrictEqual(h2.heads, h1.heads);
  });

  it('SEC-P1-07: enforces cross-principal isolation and immediate 401/403 ACL cache invalidation', async () => {
    // 1. Alice populates private-alice shardCache and aclCache
    const alicePrivateRes = await fetch(`${baseUrl}/v1/packs/private-alice/index/entries`, {
      headers: { Authorization: 'Bearer token-alice' },
    });
    assert.equal(alicePrivateRes.status, 200);
    assert.equal(aclCache.has('principal-alice', 'private-alice', 'pack:read'), true);

    // 2. Bob MUST receive 403 and cannot read Alice's cached shard
    const bobPrivateRes = await fetch(`${baseUrl}/v1/packs/private-alice/index/entries`, {
      headers: { Authorization: 'Bearer token-bob' },
    });
    assert.equal(bobPrivateRes.status, 403);
    assert.equal(aclCache.has('principal-bob', 'private-alice', 'pack:read'), false);

    // 3. Revoking Alice's token (401) immediately invalidates Alice's server ACL cache
    revokedTokens.add('token-alice');
    try {
      const clientAcl = new AclCache();
      clientAcl.set('principal-alice', 'private-alice', 'pack:read', { allowed: true });

      const aliceDriver = createDynamicDriver(
        {
          id: 'private-alice',
          packId: 'private-alice',
          backend: 'dynamic',
          transport: 'rest-api',
          uri: baseUrl,
          trust: 'personal',
          mode: 'ro',
          authRef: 'alice-ref',
        },
        {
          aclCache: clientAcl,
          principalId: 'principal-alice',
          ssrfGuard: createLoopbackTestSsrfGuard(baseUrl),
          resolveAuth: async () => 'token-alice',
        }
      );

      await assert.rejects(() => aliceDriver.getManifest(), { code: 'KB_UNAUTHORIZED' });
      // Both server ACL cache and client ACL cache were invalidated immediately on 401
      assert.equal(aclCache.has('principal-alice', 'private-alice', 'pack:read'), false);
      assert.equal(clientAcl.has('principal-alice', 'private-alice', 'pack:read'), false);
    } finally {
      revokedTokens.delete('token-alice');
    }
  });

  it('rejects path traversal (%2e%2e, .., %00) and prototype pollution keys (__proto__, constructor)', async () => {
    const traversalPaths = [
      '/v1/packs/%2e%2e/manifest',
      '/v1/packs/../manifest',
      '/v1/packs/team-pack/index/%2e%2e',
      '/v1/packs/team-pack/entries/team-pack%2f%2e%2e%2fsecret',
      '/v1/packs/team-pack/entries/team-pack%00evil',
    ];

    for (const badPath of traversalPaths) {
      const res = await rawHttpGet(baseUrl, badPath, {
        Authorization: 'Bearer token-alice',
      });
      assert.equal(res.status, 400, `Expected 400 for traversal path ${badPath}, got ${res.status}`);
    }

    // Prototype pollution via raw JSON string containing __proto__
    const protoRes = await fetch(`${baseUrl}/v1/packs/team-pack/entries`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer token-alice',
        'Content-Type': 'application/json',
      },
      body: '{"__proto__":{"polluted":true},"meta":{"id":"team-pack/x"},"bodyMd":"hi"}',
    });
    assert.equal(protoRes.status, 400);
    assert.equal((await protoRes.json()).code, 'KB_PROTOTYPE_KEY_REJECTED');

    // Anti-CSRF enforcement on dedicated server instance
    const csrfServer = createRestApiServer({
      storage,
      authenticate: () => ({ ok: true, principalId: 'principal-alice', trust: 'team' }),
      validateCsrf: {
        allowedOrigins: ['https://app.example.com'],
        expectedCsrfToken: 'csrf-secret-123',
      },
    });
    const csrfUrl = await listenServer(csrfServer);
    try {
      const badOriginRes = await fetch(`${csrfUrl}/v1/catalog/sources`, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://evil.example.net',
          'X-CSRF-Token': 'csrf-secret-123',
        },
        body: JSON.stringify({ ops: [] }),
      });
      assert.equal(badOriginRes.status, 403);

      const goodCsrfRes = await fetch(`${csrfUrl}/v1/catalog/sources`, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://app.example.com',
          'X-CSRF-Token': 'csrf-secret-123',
        },
        body: JSON.stringify({ ops: [] }),
      });
      assert.equal(goodCsrfRes.status, 200);
    } finally {
      await closeServer(csrfServer);
    }
  });

  it('fail-closed ACL: authenticated caller with neither authorize nor scopes is denied 403 on all pack routes', async () => {
    const strictServer = createRestApiServer({
      storage,
      sourceKeys: ['official-pack', 'team-pack'],
      authenticate: () => ({ ok: true, principalId: 'principal-noscope' }),
    });
    const strictUrl = await listenServer(strictServer);
    try {
      const authHeaders = { Authorization: 'Bearer token-alice' };
      const getPaths = [
        '/v1/packs/team-pack/manifest',
        '/v1/packs/team-pack/index/entries',
        '/v1/packs/team-pack/entries/team-pack/runbook',
      ];
      for (const routePath of getPaths) {
        const res = await fetch(`${strictUrl}${routePath}`, { headers: authHeaders });
        assert.equal(res.status, 403, `Expected 403 for ${routePath}`);
        assert.equal((await res.json()).code, 'KB_FORBIDDEN');
      }

      const postRes = await fetch(`${strictUrl}/v1/packs/team-pack/entries`, {
        method: 'POST',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          meta: {
            id: 'team-pack/no-scope',
            title: 'No Scope',
            category: 'operations',
            tags: [],
            phrases: [],
            updatedAt: '2026-12-30T12:00:00Z',
          },
          bodyMd: '# No Scope\n',
        }),
      });
      assert.equal(postRes.status, 403);
      assert.equal((await postRes.json()).code, 'KB_FORBIDDEN');

      const delRes = await fetch(
        `${strictUrl}/v1/packs/team-pack/entries/${encodeURIComponent('team-pack/runbook')}`,
        {
          method: 'DELETE',
          headers: { ...authHeaders, 'Content-Type': 'application/json' },
          body: JSON.stringify({ dryRun: true, reason: 'denied' }),
        }
      );
      assert.equal(delRes.status, 403);
      assert.equal((await delRes.json()).code, 'KB_FORBIDDEN');
    } finally {
      await closeServer(strictServer);
    }
  });

  it('validates PUT /v1/catalog/sources op.sourceId and rejects unsafe IDs with 400', async () => {
    const badIds = ['../escape', 'UPPER', 'has space', 'a'.repeat(200)];
    for (const badId of badIds) {
      const res = await fetch(`${baseUrl}/v1/catalog/sources`, {
        method: 'PUT',
        headers: {
          Authorization: 'Bearer token-alice',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ ops: [{ op: 'upsert', sourceId: badId, enabled: true }] }),
      });
      assert.equal(res.status, 400, `Expected 400 for sourceId ${badId}`);
    }
  });

  it('rejects simple/unsupported Content-Type on mutating routes without CSRF config', async () => {
    const textRes = await fetch(`${baseUrl}/v1/packs/team-pack/entries`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer token-alice',
        'Content-Type': 'text/plain',
      },
      body: JSON.stringify({
        meta: {
          id: 'team-pack/text-plain',
          title: 'Text Plain',
          category: 'operations',
          tags: [],
          phrases: [],
          updatedAt: '2026-12-30T12:00:00Z',
        },
        bodyMd: '# Text Plain\n',
      }),
    });
    assert.equal(textRes.status, 403);
    assert.equal((await textRes.json()).code, 'KB_CSRF_INVALID');

    const putTextRes = await fetch(`${baseUrl}/v1/catalog/sources`, {
      method: 'PUT',
      headers: {
        Authorization: 'Bearer token-alice',
        'Content-Type': 'text/plain',
      },
      body: JSON.stringify({ ops: [] }),
    });
    assert.equal(putTextRes.status, 403);
    assert.equal((await putTextRes.json()).code, 'KB_CSRF_INVALID');
  });

  it('dynamic driver rejects tampered body digests and mismatched line-1 ids', async () => {
    const makeGuard = (fetchImpl) => ({
      async assertUrlAllowed(rawUrl) {
        return { url: rawUrl, origin: new URL(rawUrl).origin, hostname: new URL(rawUrl).hostname, resolvedIps: ['127.0.0.1'] };
      },
      async safeFetch(rawUrl, init = {}) {
        return fetchImpl ? fetchImpl(rawUrl, init) : fetch(rawUrl, { ...init, redirect: 'manual' });
      },
    });
    const encoder = new TextEncoder();
    const makeDriver = (fetchImpl) =>
      createDynamicDriver(
        {
          id: 'team-pack',
          packId: 'team-pack',
          backend: 'dynamic',
          transport: 'rest-api',
          uri: 'https://rest.example.invalid',
          trust: 'team',
          mode: 'ro',
          authRef: 'a',
        },
        {
          lookup: async () => [{ address: '93.184.216.34', family: 4 }],
          fetch: fetchImpl,
          resolveAuth: async () => 'token',
          ssrfGuard: makeGuard(fetchImpl),
        }
      );

    const baseMeta = {
      schemaVersion: 1,
      packId: 'team-pack',
      title: 'Team Pack',
      version: '1.0.0',
      trust: 'team',
      entryCount: 1,
      updatedAt: '2026-12-30T10:00:00Z',
    };
    const scalarEntry = {
      id: 'team-pack/runbook',
      path: 'runbook.md',
      title: 'Team Runbook',
      category: 'operations',
      updatedAt: '2026-12-30T10:00:00Z',
      sha256: 'b'.repeat(64),
      byteLength: 64,
    };
    const tagRows = [{ tag: 'ops', count: 1, ids: ['team-pack/runbook'] }];
    const phraseRows = [{ phrase: 'team runbook', count: 1, ids: ['team-pack/runbook'] }];

    const jsonResponse = (payload, headers = {}) =>
      new Response(JSON.stringify(payload), { status: 200, headers: { 'content-type': 'application/json', ...headers } });
    const linesResponse = (rows) =>
      new Response(rows.length > 0 ? `${rows.map((row) => JSON.stringify(row)).join('\n')}\n` : '', {
        status: 200,
        headers: { 'content-type': 'application/x-ndjson', 'x-kb-active-sha': 'c'.repeat(64) },
      });

    const digestBadDriver = makeDriver(async (url) => {
      if (url.endsWith('/manifest')) return jsonResponse({ sourceKey: 'team-pack', packId: 'team-pack', activeSha: 'c'.repeat(64), trust: 'team', etag: '"e1"', updatedAt: '2026-12-30T10:00:00Z', packJson: baseMeta });
      if (url.endsWith('/index/entries')) return linesResponse([scalarEntry]);
      if (url.endsWith('/index/tags')) return linesResponse(tagRows);
      if (url.endsWith('/index/phrases')) return linesResponse(phraseRows);
      if (url.endsWith('/index/tombstones')) return linesResponse([]);
      if (url.includes('/entries/')) {
        const body = encoder.encode('<!-- kb: {"id":"team-pack/runbook","title":"Team Runbook","category":"operations","tags":["ops"],"phrases":["team runbook"],"updatedAt":"2026-12-30T10:00:00Z"} -->\nTampered\n');
        return new Response(body, { status: 200, headers: { 'content-type': 'text/markdown; charset=utf-8', etag: `"sha256:${'0'.repeat(64)}"` } });
      }
      return new Response('{}', { status: 404 });
    });
    await assert.rejects(
      () => digestBadDriver.readEntry('team-pack/runbook', { includeBody: true }),
      { code: 'KB_ENTRY_DIGEST_MISMATCH' }
    );

    const idBadDriver = makeDriver(async (url) => {
      if (url.endsWith('/manifest')) return jsonResponse({ sourceKey: 'team-pack', packId: 'team-pack', activeSha: 'c'.repeat(64), trust: 'team', etag: '"e1"', updatedAt: '2026-12-30T10:00:00Z', packJson: baseMeta });
      if (url.endsWith('/index/entries')) return linesResponse([scalarEntry]);
      if (url.endsWith('/index/tags')) return linesResponse(tagRows);
      if (url.endsWith('/index/phrases')) return linesResponse(phraseRows);
      if (url.endsWith('/index/tombstones')) return linesResponse([]);
      if (url.includes('/entries/')) {
        const body = encoder.encode('<!-- kb: {"id":"team-pack/other","title":"Other","category":"operations","tags":["ops"],"phrases":["team runbook"],"updatedAt":"2026-12-30T10:00:00Z"} -->\nBody\n');
        const digest = crypto.createHash('sha256').update(Buffer.from(body)).digest('hex');
        return new Response(body, { status: 200, headers: { 'content-type': 'text/markdown; charset=utf-8', etag: `"sha256:${digest}"` } });
      }
      return new Response('{}', { status: 404 });
    });
    await assert.rejects(
      () => idBadDriver.readEntry('team-pack/runbook', { includeBody: true }),
      { code: 'KB_ENTRY_ID_MISMATCH' }
    );
  });

  it('rejects raw entry bodies over 1 MiB with KB_ENTRY_TOO_LARGE', async () => {
    const tmpDir = makeTempDir('kb-rest-large-');
    const largeStorage = new KbStorage_File(tmpDir);
    const largeServer = createRestApiServer({
      storage: largeStorage,
      sourceKeys: ['large-pack'],
      authenticate: () => ({ ok: true, principalId: 'principal-large', scopes: ['*'] }),
    });
    const largeUrl = await listenServer(largeServer);
    try {
      await seedPack(largeStorage, {
        packId: 'large-pack',
        trust: 'team',
        entries: [
          {
            entryId: 'large-pack/huge',
            meta: {
              id: 'large-pack/huge',
              path: 'huge.md',
              title: 'Huge Entry',
              category: 'operations',
              tags: ['huge'],
              phrases: ['huge entry'],
              updatedAt: '2026-12-30T10:00:00Z',
              sha256: 'd'.repeat(64),
              byteLength: 1_048_700,
            },
            bodyMd: 'A'.repeat(1_048_600),
            tombstoned: false,
          },
        ],
      });
      const res = await fetch(`${largeUrl}/v1/packs/large-pack/entries/${encodeURIComponent('large-pack/huge')}`, {
        headers: { Authorization: 'Bearer token-alice' },
      });
      assert.equal(res.status, 413);
      assert.equal((await res.json()).code, 'KB_ENTRY_TOO_LARGE');
    } finally {
      await closeServer(largeServer);
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('keys shardCache on stable cacheHostKey instead of client-controlled Host header', async () => {
    const shardCache = new PartitionedShardCache({ maxEntries: 8 });
    const hostServer = createRestApiServer({
      storage,
      shardCache,
      sourceKeys: ['official-pack'],
      authenticate: () => ({ ok: true, principalId: 'principal-host', scopes: ['*'] }),
    });
    const hostUrl = await listenServer(hostServer);
    try {
      const authHeaders = { Authorization: 'Bearer token-alice' };
      const r1 = await rawHttpGet(hostUrl, '/v1/packs/official-pack/index/entries', {
        ...authHeaders,
        Host: 'host-a.example',
      });
      assert.equal(r1.status, 200);
      assert.equal(shardCache.size, 1);
      const r2 = await rawHttpGet(hostUrl, '/v1/packs/official-pack/index/entries', {
        ...authHeaders,
        Host: 'host-b.example',
      });
      assert.equal(r2.status, 200);
      assert.equal(r2.body, r1.body);
      assert.equal(shardCache.size, 1);
      const raw = shardCache.getRaw(
        'local-server',
        'official-pack',
        'sha-official-pack-v1',
        'index:entries'
      );
      assert.equal(typeof raw, 'string');
    } finally {
      await closeServer(hostServer);
    }
  });
});
