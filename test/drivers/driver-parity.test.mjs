import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { parseLine1Header, serializeLine1Header } from '../../src/core/header.mjs';
import { serializeJsonl } from '../../src/core/jsonl.mjs';
import { createDynamicDriver } from '../../src/drivers/dynamic-driver.mjs';
import { createGitDriver, initLocalBareRepo } from '../../src/drivers/git-driver.mjs';
import { INDEX_KINDS } from '../../src/drivers/normalize.mjs';
import { createStaticDriver } from '../../src/drivers/static-driver.mjs';
import { buildPackIndexes } from '../../src/pack/indexer.mjs';
import { resolveMirrorPath } from '../../src/security/mirror-guard.mjs';
import { createRestApiServer } from '../../src/server/rest-api-router.mjs';
import { KbStorage_File } from '../../src/storage/file-adapter.mjs';

function makeTempDir(prefix = 'kb-parity-') {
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
        const err = new Error(`Origin '${parsed.origin}' not allowed in test guard`);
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

function createFixturePack(packDir) {
  fs.mkdirSync(path.join(packDir, 'guides'), { recursive: true });

  const manifest = {
    schemaVersion: 1,
    packId: 'parity-pack',
    title: 'Parity Verification Pack',
    version: '1.0.0',
    trust: 'team',
    entryCount: 3,
    updatedAt: '2026-12-30T10:00:00Z',
  };
  fs.writeFileSync(path.join(packDir, 'pack.jsonl'), serializeJsonl([manifest]), 'utf8');

  const docs = [
    {
      relPath: 'guides/alpha.md',
      header: {
        id: 'parity-pack/alpha',
        title: 'Alpha Arrow --> Escaping Guide',
        category: 'architecture',
        tags: ['jsonl', 'alpha'],
        phrases: ['alpha guide', 'strict jsonl'],
        updatedAt: '2026-12-30T09:00:00Z',
        status: 'active',
      },
      bodyMd: '# Alpha Guide\n\nAlpha body prose with zero duplication in index.\n',
    },
    {
      relPath: 'guides/beta.md',
      header: {
        id: 'parity-pack/beta',
        title: 'Beta Security Reference',
        category: 'security',
        tags: ['zero-trust', 'beta'],
        phrases: ['beta security', 'ssrf guard'],
        updatedAt: '2026-12-30T09:30:00Z',
        status: 'active',
      },
      bodyMd: '# Beta Reference\n\nBeta body content.\n',
    },
    {
      relPath: 'guides/gamma.md',
      header: {
        id: 'parity-pack/gamma',
        title: 'Gamma Deprecated Entry',
        category: 'architecture',
        tags: ['legacy'],
        phrases: ['gamma deprecated'],
        updatedAt: '2026-12-30T08:00:00Z',
        status: 'deprecated',
      },
      bodyMd: '# Gamma\n\nDeprecated entry prose.\n',
    },
  ];

  for (const doc of docs) {
    const abs = path.join(packDir, ...doc.relPath.split('/'));
    fs.writeFileSync(abs, serializeLine1Header(doc.header, doc.bodyMd, { packId: 'parity-pack' }), 'utf8');
  }

  const repos = [
    {
      uri: 'https://git.example.com/org/child-pack.git',
      trust: 'project',
    },
  ];
  fs.writeFileSync(path.join(packDir, 'repos.jsonl'), serializeJsonl(repos), 'utf8');

  const tombstones = [
    {
      id: 'parity-pack/retired-entry',
      reasonCode: 'superseded',
      replacedBy: 'parity-pack/alpha',
      deletedAt: '2026-12-30T08:30:00Z',
      emitterPackId: 'parity-pack',
      targetTrust: 'team',
    },
  ];
  fs.writeFileSync(path.join(packDir, 'tombstones.jsonl'), serializeJsonl(tombstones), 'utf8');

  return buildPackIndexes(packDir, { write: true });
}

async function seedStorageFromBuiltPack(storage, packDir, built) {
  const commitSha = 'a'.repeat(40);
  const entryRows = built.entries.map((entryMeta) => {
    const rawBuf = fs.readFileSync(path.join(packDir, ...entryMeta.path.split('/')));
    const parsed = parseLine1Header(rawBuf, { packId: built.pack.packId });
    return {
      entryId: entryMeta.id,
      meta: { ...entryMeta, tags: parsed.header.tags, phrases: parsed.header.phrases },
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
        reasonCode: ts.reasonCode,
        deletedAt: ts.deletedAt,
        ...(ts.replacedBy ? { replacedBy: ts.replacedBy } : {}),
        targetTrust: ts.targetTrust,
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
}

async function pushPackToBareRepo(packDir, bareDir) {
  await initLocalBareRepo(bareDir);
  const workDir = makeTempDir('kb-git-seed-');
  try {
    fs.cpSync(packDir, workDir, { recursive: true });
    execFileSync('git', ['init', '-b', 'main'], { cwd: workDir, stdio: 'ignore' });
    execFileSync('git', ['add', '--all'], { cwd: workDir, stdio: 'ignore' });
    execFileSync(
      'git',
      ['-c', 'user.name=KB Test', '-c', 'user.email=test@example.invalid', 'commit', '-m', 'seed'],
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
    // Enable dumb HTTP serving for git-remote parity test
    execFileSync('git', ['update-server-info'], { cwd: bareDir, stdio: 'ignore' });
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

describe('TC-P1-03: 3-Backend Driver Parity (static-fs, static-http, rest-api, git-local, git-remote)', () => {
  let tmpRoot;
  let packDir;
  let bareDir;
  let storageDir;
  let kbHome;
  let staticHttpServer;
  let staticHttpUrl;
  let gitHttpServer;
  let gitHttpUrl;
  let restServer;
  let restUrl;
  let drivers;
  let gitAuthSeen = false;
  let staticAuthSeen = false;

  before(async () => {
    tmpRoot = makeTempDir('kb-parity-suite-');
    packDir = path.join(tmpRoot, 'pack');
    bareDir = path.join(tmpRoot, 'bare.git');
    storageDir = path.join(tmpRoot, 'storage');
    kbHome = path.join(tmpRoot, 'kb-home');
    fs.mkdirSync(packDir, { recursive: true });
    fs.mkdirSync(storageDir, { recursive: true });
    fs.mkdirSync(kbHome, { recursive: true });

    const built = createFixturePack(packDir);
    await pushPackToBareRepo(packDir, bareDir);

    // 1. Static HTTP server (requires Bearer auth)
    staticHttpServer = http.createServer((req, res) => {
      if (req.headers.authorization !== 'Bearer static-secret-token') {
        res.writeHead(401, { 'Content-Type': 'text/plain' });
        res.end('Unauthorized');
        return;
      }
      staticAuthSeen = true;
      const reqPath = (req.url ?? '/').replace(/^\/+/, '');
      const full = path.join(packDir, ...reqPath.split('/'));
      if (!fs.existsSync(full) || !fs.statSync(full).isFile()) {
        res.writeHead(404);
        res.end('Not found');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(fs.readFileSync(full));
    });
    staticHttpUrl = await listenServer(staticHttpServer);

    // 2. Dumb HTTP Git server (requires Basic auth via origin-pinned GIT_ASKPASS)
    const expectedBasic = `Basic ${Buffer.from('x-access-token:git-remote-token', 'utf8').toString('base64')}`;
    gitHttpServer = http.createServer((req, res) => {
      if (req.headers.authorization !== expectedBasic) {
        res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="kb-git"' });
        res.end('Auth required');
        return;
      }
      gitAuthSeen = true;
      const urlPath = (req.url ?? '/').split('?')[0];
      const prefix = '/parity-pack.git/';
      if (!urlPath.startsWith(prefix)) {
        res.writeHead(404);
        res.end('Not found');
        return;
      }
      const rel = urlPath.slice(prefix.length);
      const full = path.join(bareDir, ...rel.split('/'));
      if (!fs.existsSync(full) || !fs.statSync(full).isFile()) {
        res.writeHead(404);
        res.end('Not found');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
      res.end(fs.readFileSync(full));
    });
    gitHttpUrl = await listenServer(gitHttpServer);

    // 3. Dynamic REST API server backed by KbStorage_File
    const storage = new KbStorage_File(storageDir);
    await seedStorageFromBuiltPack(storage, packDir, built);
    restServer = createRestApiServer({
      storage,
      sourceKeys: ['parity-pack'],
      authenticate: (req) => {
        if (req.headers.authorization === 'Bearer api-secret-token') {
          return { ok: true, principalId: 'principal-parity', trust: 'team', scopes: ['*'] };
        }
        return { ok: false, status: 401 };
      },
    });
    restUrl = await listenServer(restServer);

    const resolveToken = async (authRef) => {
      const map = {
        'ref-static': 'static-secret-token',
        'ref-api': 'api-secret-token',
        'ref-git': 'git-remote-token',
      };
      return map[authRef] ?? null;
    };

    drivers = {
      'static-fs': createStaticDriver({
        id: 'parity-pack',
        backend: 'static',
        transport: 'static-fs',
        uri: packDir,
        trust: 'team',
        mode: 'ro',
      }),
      'static-http': createStaticDriver(
        {
          id: 'parity-pack',
          backend: 'static',
          transport: 'static-http',
          uri: staticHttpUrl,
          trust: 'team',
          mode: 'ro',
          authRef: 'ref-static',
        },
        {
          ssrfGuard: createLoopbackTestSsrfGuard(staticHttpUrl),
          resolveAuth: resolveToken,
        }
      ),
      'rest-api': createDynamicDriver(
        {
          id: 'parity-pack',
          packId: 'parity-pack',
          backend: 'dynamic',
          transport: 'rest-api',
          uri: restUrl,
          trust: 'team',
          mode: 'rw',
          authRef: 'ref-api',
        },
        {
          ssrfGuard: createLoopbackTestSsrfGuard(restUrl),
          resolveAuth: resolveToken,
        }
      ),
      'git-local': createGitDriver({
        id: 'parity-pack',
        backend: 'git',
        transport: 'git-local',
        uri: bareDir,
        trust: 'team',
        mode: 'ro',
      }),
      'git-remote': createGitDriver(
        {
          id: 'parity-pack',
          backend: 'git',
          transport: 'git-remote',
          uri: `${gitHttpUrl}/parity-pack.git`,
          trust: 'team',
          mode: 'ro',
          authRef: 'ref-git',
        },
        {
          kbHome,
          ssrfGuard: createLoopbackTestSsrfGuard(gitHttpUrl),
          resolveAuth: resolveToken,
        }
      ),
    };
  });

  after(async () => {
    await closeServer(staticHttpServer);
    await closeServer(gitHttpServer);
    await closeServer(restServer);
    if (tmpRoot && fs.existsSync(tmpRoot)) {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('all 5 transports return identical manifests, indexes, queries, and metadata-only vs includeBody reads', async () => {
    // Sync all drivers first
    for (const [name, driver] of Object.entries(drivers)) {
      const syncRes = await driver.sync();
      assert.equal(syncRes.ok, true, `${name} sync failed`);
    }

    assert.equal(staticAuthSeen, true, 'static-http must send resolved Bearer auth');
    assert.equal(gitAuthSeen, true, 'git-remote must authenticate via origin-pinned GIT_ASKPASS');

    // Verify git-remote mirror resides strictly inside <kbHome>/cache/mirrors/<sha256>
    const expectedMirror = resolveMirrorPath(
      `parity-pack:${gitHttpUrl}/parity-pack.git`,
      { home: kbHome }
    );
    assert.equal(drivers['git-remote'].mirrorDir, expectedMirror);
    assert.equal(fs.existsSync(path.join(expectedMirror, 'HEAD')), true);

    // 1. Manifest parity
    const baselineManifest = await drivers['static-fs'].getManifest();
    for (const [name, driver] of Object.entries(drivers)) {
      const m = await driver.getManifest();
      assert.deepStrictEqual(m, baselineManifest, `${name} manifest diverged`);
    }

    // 2. All 6 index kinds parity
    for (const kind of INDEX_KINDS) {
      const baselineIdx = await drivers['static-fs'].getIndex(kind);
      for (const [name, driver] of Object.entries(drivers)) {
        const idx = await driver.getIndex(kind);
        assert.deepStrictEqual(idx, baselineIdx, `${name} index/${kind} diverged`);
      }
    }

    // 3. Default query (metadata-only — zero bodyMd)
    const baselineQuery = await drivers['static-fs'].query();
    assert.equal(baselineQuery.total, 3);
    for (const entry of baselineQuery.entries) {
      assert.equal(Object.prototype.hasOwnProperty.call(entry, 'bodyMd'), false);
    }
    for (const [name, driver] of Object.entries(drivers)) {
      const q = await driver.query();
      assert.deepStrictEqual(q, baselineQuery, `${name} default query diverged`);
    }

    // 4. Filtered + paginated query parity
    const filterOpts = { category: 'architecture', text: 'alpha', limit: 1, offset: 0 };
    const baselineFiltered = await drivers['static-fs'].query(filterOpts);
    assert.equal(baselineFiltered.total, 1);
    assert.equal(baselineFiltered.entries[0].id, 'parity-pack/alpha');
    for (const [name, driver] of Object.entries(drivers)) {
      const q = await driver.query(filterOpts);
      assert.deepStrictEqual(q, baselineFiltered, `${name} filtered query diverged`);
    }

    // 5. Query with includeBody: true parity
    const baselineQueryWithBody = await drivers['static-fs'].query({ includeBody: true, sortBy: 'id' });
    assert.ok(baselineQueryWithBody.entries[0].bodyMd.includes('# Alpha Guide'));
    for (const [name, driver] of Object.entries(drivers)) {
      const q = await driver.query({ includeBody: true, sortBy: 'id' });
      assert.deepStrictEqual(q, baselineQueryWithBody, `${name} includeBody query diverged`);
    }

    // 6. readEntry metadata-only default vs includeBody: true parity
    const baselineReadMeta = await drivers['static-fs'].readEntry('parity-pack/alpha');
    assert.equal(Object.prototype.hasOwnProperty.call(baselineReadMeta, 'bodyMd'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(baselineReadMeta.meta, 'bodyMd'), false);

    const baselineReadFull = await drivers['static-fs'].readEntry('parity-pack/alpha', {
      includeBody: true,
    });
    assert.equal(
      baselineReadFull.bodyMd,
      '# Alpha Guide\n\nAlpha body prose with zero duplication in index.\n'
    );

    for (const [name, driver] of Object.entries(drivers)) {
      const metaRec = await driver.readEntry('parity-pack/alpha');
      assert.equal(Object.prototype.hasOwnProperty.call(metaRec, 'bodyMd'), false);
      assert.deepStrictEqual(metaRec, baselineReadMeta, `${name} readEntry(meta) diverged`);

      const fullRec = await driver.readEntry('parity-pack/alpha', { includeBody: true });
      assert.deepStrictEqual(fullRec, baselineReadFull, `${name} readEntry(includeBody) diverged`);

      const missing = await driver.readEntry('parity-pack/does-not-exist');
      assert.equal(missing, null, `${name} missing entry should return null`);
    }
  });
});

describe('SEC-P1-02 & SEC-P1-03: Static & Git Driver Security Hardening', () => {
  it('static-fs rejects symlinked root (including trailing slash), symlinked files, and write ops', async () => {
    const tmp = makeTempDir('kb-static-sec-');
    try {
      const realPack = path.join(tmp, 'real-pack');
      fs.mkdirSync(realPack, { recursive: true });
      createFixturePack(realPack);

      const symRoot = path.join(tmp, 'sym-pack');
      fs.symlinkSync(realPack, symRoot);

      // Symlinked root with trailing slash MUST be rejected
      const symDriver = createStaticDriver({
        backend: 'static',
        transport: 'static-fs',
        uri: `${symRoot}${path.sep}`,
        trust: 'local',
        mode: 'ro',
      });
      await assert.rejects(() => symDriver.getManifest(), { code: 'KB_SYMLINK_REJECTED' });

      // Symlinked entry inside pack MUST be rejected on includeBody read
      const outsideSecret = path.join(tmp, 'outside.md');
      fs.writeFileSync(outsideSecret, 'secret', 'utf8');
      fs.unlinkSync(path.join(realPack, 'guides', 'beta.md'));
      fs.symlinkSync(outsideSecret, path.join(realPack, 'guides', 'beta.md'));

      const realDriver = createStaticDriver({
        backend: 'static',
        transport: 'static-fs',
        uri: realPack,
        trust: 'local',
        mode: 'ro',
      });
      await assert.rejects(
        () => realDriver.readEntry('parity-pack/beta', { includeBody: true }),
        { code: 'KB_SYMLINK_REJECTED' }
      );

      // Static driver is strictly read-only
      await assert.rejects(() => realDriver.save(), { code: 'KB_DRIVER_READ_ONLY' });
      await assert.rejects(() => realDriver.remove(), { code: 'KB_DRIVER_READ_ONLY' });
      await assert.rejects(() => realDriver.saveEntry(), { code: 'KB_DRIVER_READ_ONLY' });
      await assert.rejects(() => realDriver.removeEntry(), { code: 'KB_DRIVER_READ_ONLY' });
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('static-http enforces KbSsrfGuard (blocks loopback, metadata, redirects, cross-origin auth)', async () => {
    // Default SSRF guard blocks loopback & metadata & plain http
    const loopbackDriver = createStaticDriver({
      backend: 'static',
      transport: 'static-http',
      uri: 'https://127.0.0.1/pack',
      trust: 'team',
      mode: 'ro',
    });
    await assert.rejects(() => loopbackDriver.getManifest(), { code: 'KB_SSRF_BLOCKED_IP' });

    const metadataDriver = createStaticDriver({
      backend: 'static',
      transport: 'static-http',
      uri: 'https://169.254.169.254/latest/meta-data',
      trust: 'team',
      mode: 'ro',
    });
    await assert.rejects(() => metadataDriver.getManifest(), { code: 'KB_SSRF_BLOCKED_IP' });

    // Redirect blocked by default (maxRedirects: 0) & auth never sent cross-origin
    const seenAuthHeaders = [];
    const redirectDriver = createStaticDriver(
      {
        backend: 'static',
        transport: 'static-http',
        uri: 'https://packs.example.com/demo',
        trust: 'team',
        mode: 'ro',
        authRef: 'my-static-key',
      },
      {
        lookup: async () => [{ address: '93.184.216.34', family: 4 }],
        resolveAuth: async () => 'origin-pinned-secret',
        fetch: async (url, init) => {
          seenAuthHeaders.push({ url, auth: init.headers?.Authorization ?? null });
          return new Response(null, {
            status: 302,
            headers: { Location: 'https://evil.example.net/pack.jsonl' },
          });
        },
      }
    );

    await assert.rejects(() => redirectDriver.getManifest(), { code: 'KB_SSRF_REDIRECT_BLOCKED' });
    assert.equal(seenAuthHeaders.length, 1);
    assert.equal(seenAuthHeaders[0].url, 'https://packs.example.com/demo/pack.jsonl');
    assert.equal(seenAuthHeaders[0].auth, 'Bearer origin-pinned-secret');
  });

  it('git-remote rejects file://, userinfo, private IPs, and enforces 2-step dryRunToken on remote mutations', async () => {
    const tmp = makeTempDir('kb-git-sec-');
    try {
      // file:// rejected on git-remote
      assert.throws(
        () =>
          createGitDriver({
            backend: 'git',
            transport: 'git-remote',
            uri: 'file:///tmp/evil.git',
            trust: 'team',
            mode: 'ro',
          }),
        { code: 'KB_GIT_FILE_PROTOCOL_FORBIDDEN' }
      );

      // user:pass@ rejected on git-remote
      assert.throws(
        () =>
          createGitDriver({
            backend: 'git',
            transport: 'git-remote',
            uri: 'https://alice:secret@git.example.com/org/pack.git',
            trust: 'team',
            mode: 'ro',
          }),
        { code: 'KB_SSRF_USERINFO' }
      );

      // Private IP rejected by KbSsrfGuard on sync
      const privateRemote = createGitDriver(
        {
          backend: 'git',
          transport: 'git-remote',
          uri: 'https://10.0.0.12/org/pack.git',
          trust: 'team',
          mode: 'ro',
        },
        { kbHome: tmp }
      );
      await assert.rejects(() => privateRemote.sync(), { code: 'KB_SSRF_BLOCKED_IP' });

      // Seed a bare repo and mount as rw git-remote to verify 2-step dryRunToken wall
      const packDir = path.join(tmp, 'pack');
      const bareDir = path.join(tmp, 'bare.git');
      fs.mkdirSync(packDir, { recursive: true });
      createFixturePack(packDir);
      await pushPackToBareRepo(packDir, bareDir);

      // Place synced bare repo directly at its mirror path for offline mutation wall verification
      const remoteUri = 'https://git.example.com/org/rw-pack.git';
      const mirrorPath = resolveMirrorPath(`rw-pack:${remoteUri}`, { home: tmp });
      fs.mkdirSync(path.dirname(mirrorPath), { recursive: true });
      fs.cpSync(bareDir, mirrorPath, { recursive: true });

      const rwRemote = createGitDriver(
        {
          id: 'rw-pack',
          backend: 'git',
          transport: 'git-remote',
          uri: remoteUri,
          trust: 'team',
          mode: 'rw',
        },
        {
          kbHome: tmp,
          lookup: async () => [{ address: '93.184.216.34', family: 4 }],
        }
      );

      const newEntry = {
        meta: {
          id: 'parity-pack/new-remote',
          title: 'New Remote Entry',
          category: 'guides',
          tags: ['remote'],
          phrases: ['new remote entry'],
          updatedAt: '2026-12-30T11:00:00Z',
        },
        bodyMd: '# Remote\n\nBody text.\n',
      };

      // Step 0: Commit without dryRunToken fails closed
      await assert.rejects(() => rwRemote.saveEntry(newEntry, { branch: 'kb/add-remote' }), {
        code: 'KB_TOKEN_MISSING',
      });

      // Step 1: Dry-run mints single-use token
      const preview = await rwRemote.saveEntry(newEntry, {
        dryRun: true,
        branch: 'kb/add-remote',
      });
      assert.equal(preview.dryRun, true);
      assert.equal(typeof preview.dryRunToken, 'string');

      // Step 2: Altered arguments with same token fails closed
      await assert.rejects(
        () =>
          rwRemote.saveEntry(
            { ...newEntry, bodyMd: '# Tampered!\n' },
            { dryRunToken: preview.dryRunToken, branch: 'kb/add-remote' }
          ),
        { code: 'KB_TOKEN_MISMATCH' }
      );

      // Step 3: Direct push to protected main branch rejected even with valid token
      const mainPreview = await rwRemote.saveEntry(newEntry, { dryRun: true, branch: 'main' });
      await assert.rejects(
        () => rwRemote.saveEntry(newEntry, { dryRunToken: mainPreview.dryRunToken, branch: 'main' }),
        { code: 'KB_PROTECTED_BRANCH_REJECTED' }
      );

      // Step 4: Remote removeEntry enforces 2-step dryRunToken & trust non-escalation
      await assert.rejects(
        () =>
          rwRemote.removeEntry('parity-pack/alpha', {
            dryRun: true,
            targetTrust: 'official',
          }),
        { code: 'KB_TOMBSTONE_UNAUTHORIZED' }
      );
      await assert.rejects(() => rwRemote.removeEntry('parity-pack/alpha', { reason: 'retire' }), {
        code: 'KB_TOKEN_MISSING',
      });
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('git-local bare repo supports rw saveEntry/removeEntry and rejects unsafe hooks & tree symlinks', async () => {
    const tmp = makeTempDir('kb-git-local-rw-');
    try {
      const packDir = path.join(tmp, 'pack');
      const bareDir = path.join(tmp, 'bare.git');
      fs.mkdirSync(packDir, { recursive: true });
      createFixturePack(packDir);
      await pushPackToBareRepo(packDir, bareDir);

      const localDriver = createGitDriver({
        id: 'parity-pack',
        backend: 'git',
        transport: 'git-local',
        uri: bareDir,
        trust: 'team',
        mode: 'rw',
      });

      const saved = await localDriver.saveEntry({
        meta: {
          id: 'parity-pack/delta',
          title: 'Delta Local Entry',
          category: 'guides',
          tags: ['local'],
          phrases: ['delta local'],
          updatedAt: '2026-12-30T12:00:00Z',
        },
        bodyMd: '# Delta\n\nCommitted to local bare repo.\n',
      });
      assert.equal(saved.ok, true);

      // Reserved metadata paths are rejected before any write to the work tree
      const reservedPaths = [
        '.git/config',
        ['.git', 'modules'].join(''),
        'pack.jsonl',
        'repos.jsonl',
        'tombstones.jsonl',
        'index/entries.jsonl',
      ];
      for (const reservedPath of reservedPaths) {
        await assert.rejects(
          () =>
            localDriver.saveEntry({
              meta: {
                id: 'parity-pack/reserved',
                path: reservedPath,
                title: 'Reserved Path',
                category: 'guides',
                tags: [],
                phrases: [],
                updatedAt: '2026-12-30T12:00:00Z',
              },
              bodyMd: '# Reserved\n',
            }),
          { code: 'KB_GIT_RESERVED_PATH' }
        );
      }

      const readBack = await localDriver.readEntry('parity-pack/delta', { includeBody: true });
      assert.equal(readBack.bodyMd, '# Delta\n\nCommitted to local bare repo.\n');

      // Remove entry -> tombstoned
      const removed = await localDriver.removeEntry('parity-pack/delta', { reason: 'cleanup' });
      assert.equal(removed.ok, true);
      assert.equal(await localDriver.readEntry('parity-pack/delta'), null);

      // Active hook inside bare repo MUST be rejected
      const badHook = path.join(bareDir, 'hooks', 'post-receive');
      fs.writeFileSync(badHook, '#!/bin/sh\necho evil\n', 'utf8');
      await assert.rejects(() => localDriver.getManifest(), { code: 'KB_GIT_HOOKS_FORBIDDEN' });
      fs.unlinkSync(badHook);

      // Symlink blob (mode 120000) committed inside a bare Git tree MUST be rejected
      const symBare = path.join(tmp, 'sym-tree.git');
      await initLocalBareRepo(symBare);
      const symWork = path.join(tmp, 'sym-work');
      fs.cpSync(packDir, symWork, { recursive: true });
      fs.unlinkSync(path.join(symWork, 'guides', 'beta.md'));
      fs.symlinkSync('alpha.md', path.join(symWork, 'guides', 'beta.md'));
      execFileSync('git', ['init', '-b', 'main'], { cwd: symWork, stdio: 'ignore' });
      execFileSync('git', ['add', '--all'], { cwd: symWork, stdio: 'ignore' });
      execFileSync(
        'git',
        ['-c', 'user.name=KB Test', '-c', 'user.email=test@example.invalid', 'commit', '-m', 'symlink'],
        { cwd: symWork, stdio: 'ignore' }
      );
      execFileSync('git', ['push', symBare, 'HEAD:refs/heads/main'], {
        cwd: symWork,
        stdio: 'ignore',
      });
      execFileSync('git', ['symbolic-ref', 'HEAD', 'refs/heads/main'], {
        cwd: symBare,
        stdio: 'ignore',
      });
      const symTreeDriver = createGitDriver({
        id: 'parity-pack',
        backend: 'git',
        transport: 'git-local',
        uri: symBare,
        trust: 'team',
        mode: 'ro',
      });
      await assert.rejects(
        () => symTreeDriver.readEntry('parity-pack/beta', { includeBody: true }),
        { code: 'KB_SYMLINK_REJECTED' }
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('PA-060: git driver pins updatedAt and deletedAt timestamps across dry-run and confirm', async () => {
    const tmp = makeTempDir('kb-git-pin-ts-');
    try {
      const packDir = path.join(tmp, 'pack');
      const bareDir = path.join(tmp, 'bare.git');
      fs.mkdirSync(packDir, { recursive: true });
      createFixturePack(packDir);
      await pushPackToBareRepo(packDir, bareDir);

      const driver = createGitDriver(
        {
          id: 'parity-pack',
          backend: 'git',
          transport: 'git-local',
          uri: bareDir,
          trust: 'team',
          mode: 'rw',
        },
        { requireDryRunOnLocal: true }
      );

      // Save without explicit meta.updatedAt: dry-run pins timestamp, confirm reuses it
      const saveInput = {
        meta: {
          id: 'parity-pack/pinned-ts',
          title: 'Pinned Timestamp Entry',
          category: 'guides',
          tags: ['pin'],
          phrases: ['pinned timestamp'],
        },
        bodyMd: '# Pinned\n\nDeterministic timestamp across dry-run and confirm.\n',
      };
      const saveDry = await driver.saveEntry(saveInput, { dryRun: true });
      assert.equal(saveDry.dryRun, true);
      assert.equal(typeof saveDry.preview.updatedAt, 'string');

      await new Promise((resolve) => setTimeout(resolve, 15));

      const saveConfirm = await driver.saveEntry(saveInput, { dryRunToken: saveDry.dryRunToken });
      assert.equal(saveConfirm.ok, true);

      const savedEntry = await driver.readEntry('parity-pack/pinned-ts');
      assert.equal(savedEntry.meta.updatedAt, saveDry.preview.updatedAt);
      const manifestAfterSave = await driver.getManifest();
      assert.equal(manifestAfterSave.updatedAt, saveDry.preview.updatedAt);

      // Remove without explicit deletedAt: dry-run pins timestamp, confirm reuses it
      const removeDry = await driver.removeEntry('parity-pack/pinned-ts', {
        dryRun: true,
        reason: 'cleanup',
      });
      assert.equal(removeDry.dryRun, true);
      assert.equal(typeof removeDry.preview.deletedAt, 'string');

      await new Promise((resolve) => setTimeout(resolve, 15));

      const removeConfirm = await driver.removeEntry('parity-pack/pinned-ts', {
        dryRunToken: removeDry.dryRunToken,
        reason: 'cleanup',
      });
      assert.equal(removeConfirm.ok, true);
      assert.equal(removeConfirm.tombstone.deletedAt, removeDry.preview.deletedAt);
      const manifestAfterRemove = await driver.getManifest();
      assert.equal(manifestAfterRemove.updatedAt, removeDry.preview.deletedAt);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
