import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  endpointsFilePath,
  listBatteries,
  pinSource,
  readEndpoints,
  readSources,
  removeEndpoint,
  removeSource,
  sourcesFilePath,
  toggleSource,
  upsertEndpoint,
  upsertSource,
  writeEndpoints,
  writeSources,
} from '../../src/config/registries.mjs';

function makeTempHome() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'kb-reg-test-'));
}

function sampleSource(overrides = {}) {
  return {
    id: 'core-pack',
    backend: 'git',
    transport: 'git-remote',
    uri: 'https://git.example.com/org/core-pack.git',
    trust: 'team',
    mode: 'ro',
    enabled: true,
    pinnedRef: null,
    authRef: 'keychain:kb/core-pack',
    tags: ['docs', 'alpha-battery'],
    ...overrides,
  };
}

function sampleEndpoint(overrides = {}) {
  return {
    id: 'alpha-mcp',
    url: 'https://api.example.com/mcp/alpha',
    battery: 'alpha-battery',
    profile: 'default',
    enabled: true,
    authRef: 'keychain:kb/alpha-mcp',
    timeoutMs: 5000,
    ...overrides,
  };
}

describe('TC-P1-07: Dynamic config registries (~/.kb/{sources,endpoints}.jsonl)', () => {
  it('returns empty arrays when registry files are missing or empty', () => {
    const home = makeTempHome();
    try {
      assert.deepEqual(readSources({ home }), []);
      assert.deepEqual(readEndpoints({ home }), []);

      fs.writeFileSync(sourcesFilePath({ home }), '', 'utf8');
      fs.writeFileSync(endpointsFilePath({ home }), '', 'utf8');
      assert.deepEqual(readSources({ home }), []);
      assert.deepEqual(readEndpoints({ home }), []);
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  it('supports multi-entry source CRUD, toggle, pin, unpin, and remove with atomic 0600 LF-only writes', () => {
    const home = makeTempHome();
    try {
      const s1 = sampleSource({ id: 'pack-a', uri: 'https://git.example.com/org/a.git' });
      const s2 = sampleSource({
        id: 'pack-b',
        backend: 'static',
        transport: 'static-http',
        uri: 'https://cdn.example.com/packs/b',
        trust: 'official',
        authRef: null,
      });

      const r1 = upsertSource(s1, { home });
      assert.equal(r1.created, true);
      assert.equal(r1.sources.length, 1);

      const r2 = upsertSource(s2, { home });
      assert.equal(r2.created, true);
      assert.equal(r2.sources.length, 2);

      // Update in place preserving order
      const r1Updated = upsertSource({ ...s1, trust: 'official' }, { home });
      assert.equal(r1Updated.created, false);
      assert.deepEqual(
        r1Updated.sources.map((s) => s.id),
        ['pack-a', 'pack-b']
      );
      assert.equal(r1Updated.sources[0].trust, 'official');

      // Toggle disabled -> enabled
      const toggled = toggleSource('pack-a', false, { home });
      assert.equal(toggled.source.enabled, false);
      assert.equal(readSources({ home })[0].enabled, false);

      // Pin ref and then unpin to null
      const pinned = pinSource('pack-a', 'v1.2.3', { home });
      assert.equal(pinned.source.pinnedRef, 'v1.2.3');
      const unpinned = pinSource('pack-a', null, { home });
      assert.equal(unpinned.source.pinnedRef, null);

      // Verify file hygiene: LF-only, no BOM, 0600 permissions, no leftover .tmp files
      const srcPath = sourcesFilePath({ home });
      const rawBuf = fs.readFileSync(srcPath);
      assert.equal(rawBuf[0] === 0xef && rawBuf[1] === 0xbb && rawBuf[2] === 0xbf, false);
      const rawText = rawBuf.toString('utf8');
      assert.equal(rawText.includes('\r'), false);
      assert.equal(rawText.endsWith('\n'), true);
      if (process.platform !== 'win32') {
        const mode = fs.statSync(srcPath).mode & 0o777;
        assert.equal(mode, 0o600);
      }
      const leftoverTmp = fs.readdirSync(home).filter((f) => f.endsWith('.tmp'));
      assert.deepEqual(leftoverTmp, []);

      // Remove existing and non-existing
      const removed = removeSource('pack-a', { home });
      assert.equal(removed.removed, true);
      assert.equal(removed.source.id, 'pack-a');
      assert.equal(readSources({ home }).length, 1);

      const missing = removeSource('nonexistent', { home });
      assert.equal(missing.removed, false);
      assert.equal(missing.source, null);

      assert.throws(() => toggleSource('missing-id', true, { home }), { code: 'KB_SOURCE_NOT_FOUND' });
      assert.throws(() => pinSource('missing-id', 'main', { home }), { code: 'KB_SOURCE_NOT_FOUND' });
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  it('rejects plaintext secret fields and inline secrets in authRef on both sources and endpoints', () => {
    const home = makeTempHome();
    try {
      const secretFields = ['token', 'password', 'secret', 'apiKey', 'authorization', 'clientSecret'];
      for (const field of secretFields) {
        assert.throws(
          () => upsertSource(sampleSource({ [field]: 'plaintext-value' }), { home }),
          { code: 'KB_SECRET_FIELD_REJECTED' }
        );
        assert.throws(
          () => upsertEndpoint(sampleEndpoint({ [field]: 'plaintext-value' }), { home }),
          { code: 'KB_SECRET_FIELD_REJECTED' }
        );
      }

      // Reject raw bearer header or JWT-like value stuffed inside authRef
      assert.throws(
        () => upsertSource(sampleSource({ authRef: 'Bearer raw-secret-token' }), { home }),
        { code: 'KB_SECRET_FIELD_REJECTED' }
      );
      const syntheticJwt =
        ['ey', 'J'].join('') + 'hbGciOiJIUzI1NiJ9.' +
        ['ey', 'J'].join('') + 'zdWIiOiJ1c2VyIn0.signaturevalue123';
      assert.throws(
        () => upsertEndpoint(sampleEndpoint({ authRef: syntheticJwt }), { home }),
        { code: 'KB_SECRET_FIELD_REJECTED' }
      );

      // Opaque authRef is accepted
      const ok = upsertSource(sampleSource({ authRef: 'keychain:kb/service/prod' }), { home });
      assert.equal(ok.source.authRef, 'keychain:kb/service/prod');
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  it('rejects URL userinfo (user:pass@ and user@) in source URIs and endpoint URLs', () => {
    const home = makeTempHome();
    try {
      assert.throws(
        () => upsertSource(sampleSource({ uri: 'https://alice:s3cr3t@git.example.com/org/repo.git' }), { home }),
        { code: 'KB_URL_USERINFO_REJECTED' }
      );
      assert.throws(
        () => upsertSource(sampleSource({ uri: 'https://alice@git.example.com/org/repo.git' }), { home }),
        { code: 'KB_URL_USERINFO_REJECTED' }
      );
      assert.throws(
        () => upsertSource(sampleSource({ uri: 'alice:pass@git.example.com:org/repo.git' }), { home }),
        { code: 'KB_URL_USERINFO_REJECTED' }
      );
      assert.throws(
        () => upsertEndpoint(sampleEndpoint({ url: 'https://bob:pw@api.example.com/mcp' }), { home }),
        { code: 'KB_URL_USERINFO_REJECTED' }
      );

      // Standard SSH git@host:org/repo.git without password is allowed for git-remote
      const sshOk = upsertSource(
        sampleSource({ id: 'ssh-pack', uri: 'git@git.example.com:org/repo.git' }),
        { home }
      );
      assert.equal(sshOk.source.uri, 'git@git.example.com:org/repo.git');

      // Single-slash URI userinfo bypasses MUST be rejected on both sources and endpoints
      assert.throws(
        () => upsertEndpoint(sampleEndpoint({ url: 'https:/alice:s3cr3t@api.example.com/mcp' }), { home }),
        { code: 'KB_URL_USERINFO_REJECTED' }
      );
      assert.throws(
        () => upsertSource(sampleSource({ uri: 'https:/alice:s3cr3t@git.example.com/org/repo.git' }), { home }),
        { code: 'KB_URL_USERINFO_REJECTED' }
      );
      assert.throws(
        () => upsertSource(sampleSource({ uri: 'http:/alice@git.example.com/org/repo.git' }), { home }),
        { code: 'KB_URL_USERINFO_REJECTED' }
      );
      assert.throws(
        () => upsertSource(sampleSource({ uri: 'ssh:/alice:s3cr3t@git.example.com/org/repo.git' }), { home }),
        { code: 'KB_URL_USERINFO_REJECTED' }
      );

      // originAllowlist entries MUST also be validated for URL userinfo
      assert.throws(
        () =>
          upsertSource(
            sampleSource({
              id: 'allowlist-bad-1',
              originAllowlist: ['https://kb.example.com', 'https://alice:s3cr3t@cdn.example.com'],
            }),
            { home }
          ),
        { code: 'KB_URL_USERINFO_REJECTED' }
      );
      assert.throws(
        () =>
          upsertSource(
            sampleSource({
              id: 'allowlist-bad-2',
              originAllowlist: ['https:/alice:s3cr3t@cdn.example.com'],
            }),
            { home }
          ),
        { code: 'KB_URL_USERINFO_REJECTED' }
      );
      const allowlistOk = upsertSource(
        sampleSource({
          id: 'allowlist-ok',
          originAllowlist: ['https://git.example.com', 'https://cdn.example.com'],
        }),
        { home }
      );
      assert.deepEqual(allowlistOk.source.originAllowlist, [
        'https://git.example.com',
        'https://cdn.example.com',
      ]);

      // Reject leading/trailing whitespace, ASCII control chars (incl. \t), and <transport>:: prefixes
      for (const badUri of [
        ' https://alice:s3cr3t@git.example.com/org/repo.git',
        'https://git.example.com/org/repo.git ',
        'https://alice:s3cr3t\t@git.example.com/org/repo.git',
        'https:\t//alice:s3cr3t@git.example.com/org/repo.git',
        'https://git.example.com/org/\x1frepo.git',
        'http::http:///alice:s3cr3t@git.example.com/org/repo.git',
        'ext::sh -c pwn',
        'git::https://git.example.com/org/repo.git',
      ]) {
        assert.throws(
          () => upsertSource(sampleSource({ id: 'bad-uri', uri: badUri }), { home }),
          { code: 'KB_REGISTRY_INVALID_URI' },
          `Expected source.uri to be rejected: ${JSON.stringify(badUri)}`
        );
      }

      for (const badEpUrl of [
        ' https://alice:s3cr3t@api.example.com/mcp',
        'https://api.example.com/mcp ',
        'https://alice:s3cr3t\t@api.example.com/mcp',
        'https:\t//alice:s3cr3t@api.example.com/mcp',
        'https://api.example.com/mcp\x7f',
        'http::https://api.example.com/mcp',
      ]) {
        assert.throws(
          () => upsertEndpoint(sampleEndpoint({ id: 'bad-ep', url: badEpUrl }), { home }),
          { code: 'KB_REGISTRY_INVALID_URI' },
          `Expected endpoint.url to be rejected: ${JSON.stringify(badEpUrl)}`
        );
      }

      // Reject triple-slash and mixed-slash userinfo bypasses on both sources and endpoints
      for (const tripleSlashSource of [
        'ssh:///alice:s3cr3t@git.example.com/org/repo.git',
        'git:///alice:s3cr3t@git.example.com/org/repo.git',
        'https:///alice:s3cr3t@git.example.com/org/repo.git',
        'https:/\\alice:s3cr3t@git.example.com/org/repo.git',
      ]) {
        assert.throws(
          () => upsertSource(sampleSource({ id: 'triple-src', uri: tripleSlashSource }), { home }),
          { code: 'KB_URL_USERINFO_REJECTED' },
          `Expected triple-slash source.uri userinfo to be rejected: ${tripleSlashSource}`
        );
      }

      for (const tripleSlashEp of [
        'https:///alice:s3cr3t@api.example.com/mcp',
        'http:///alice@api.example.com/mcp',
        'https:/\\alice:s3cr3t@api.example.com/mcp',
      ]) {
        assert.throws(
          () => upsertEndpoint(sampleEndpoint({ id: 'triple-ep', url: tripleSlashEp }), { home }),
          { code: 'KB_URL_USERINFO_REJECTED' },
          `Expected triple-slash endpoint.url userinfo to be rejected: ${tripleSlashEp}`
        );
      }
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  it('enforces unique IDs and supports multi-endpoint CRUD and battery grouping', () => {
    const home = makeTempHome();
    try {
      assert.throws(
        () => writeSources([sampleSource({ id: 'dup-id' }), sampleSource({ id: 'dup-id' })], { home }),
        { code: 'KB_DUPLICATE_ID' }
      );
      assert.throws(
        () => writeEndpoints([sampleEndpoint({ id: 'dup-ep' }), sampleEndpoint({ id: 'dup-ep' })], { home }),
        { code: 'KB_DUPLICATE_ID' }
      );

      writeSources(
        [
          sampleSource({ id: 'src-alpha', tags: ['alpha-battery', 'docs'] }),
          sampleSource({ id: 'src-beta', tags: ['battery:beta-battery'] }),
          sampleSource({ id: 'src-gamma', tags: ['battery:gamma-only'], enabled: true }),
        ],
        { home }
      );

      upsertEndpoint(sampleEndpoint({ id: 'ep-alpha-1', battery: 'alpha-battery', profile: 'default' }), { home });
      upsertEndpoint(
        sampleEndpoint({
          id: 'ep-alpha-2',
          url: 'https://api2.example.com/mcp/alpha',
          battery: 'alpha-battery',
          profile: 'admin',
          enabled: false,
        }),
        { home }
      );
      upsertEndpoint(
        sampleEndpoint({
          id: 'ep-beta-1',
          url: 'https://api.example.com/mcp/beta',
          battery: 'beta-battery',
          profile: 'default',
          enabled: false,
        }),
        { home }
      );

      const batteries = listBatteries({ home });
      assert.deepEqual(
        batteries.map((b) => b.battery),
        ['alpha-battery', 'beta-battery', 'gamma-only']
      );

      const alpha = batteries.find((b) => b.battery === 'alpha-battery');
      assert.equal(alpha.enabled, true);
      assert.deepEqual(alpha.profiles, ['admin', 'default']);
      assert.equal(alpha.endpoints.length, 2);
      assert.deepEqual(
        alpha.sources.map((s) => s.id),
        ['src-alpha']
      );

      const beta = batteries.find((b) => b.battery === 'beta-battery');
      assert.equal(beta.enabled, false);
      assert.deepEqual(
        beta.sources.map((s) => s.id),
        ['src-beta']
      );

      // Filter by profile and enabledOnly
      const defaultEnabled = listBatteries({ home, profile: 'default', enabledOnly: true });
      assert.deepEqual(
        defaultEnabled.map((b) => b.battery),
        ['alpha-battery']
      );
      const allEnabled = listBatteries({ home, enabledOnly: true });
      assert.deepEqual(
        allEnabled.map((b) => b.battery),
        ['alpha-battery', 'gamma-only']
      );

      // Remove endpoint
      const rem = removeEndpoint('ep-beta-1', { home });
      assert.equal(rem.removed, true);
      assert.equal(readEndpoints({ home }).length, 2);
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });
});
