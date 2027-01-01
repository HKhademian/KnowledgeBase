import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import zlib from 'node:zlib';

import {
  checkCollisions,
  findCompressedSourceBlobs,
  isAllowedCompressedArtifact,
} from '../../scripts/check-collisions.mjs';
import { serializeLine1Header } from '../../src/core/header.mjs';
import { serializeJsonl } from '../../src/core/jsonl.mjs';
import { createStaticDriver } from '../../src/drivers/static-driver.mjs';
import { buildPackIndexes } from '../../src/pack/indexer.mjs';
import {
  buildKbPackBundle,
  buildReleaseBundle,
  canonicalManifestPayload,
  verifyKbPackBundle,
} from '../../src/updater/index.mjs';

const ISO_TS = '2026-12-31T09:00:00Z';

async function withTempDir(prefix, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  try {
    return await fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function createLoopbackGuard(allowedOrigin) {
  return {
    async assertUrlAllowed(rawUrl) {
      const parsed = new URL(rawUrl);
      if (parsed.origin !== allowedOrigin) {
        const err = new Error(`Origin denied: ${parsed.origin}`);
        err.code = 'KB_SSRF_ORIGIN_DENIED';
        throw err;
      }
      return { url: parsed.toString(), origin: parsed.origin, hostname: parsed.hostname, resolvedIps: ['127.0.0.1'] };
    },
    async safeFetch(rawUrl, init = {}) {
      const check = await this.assertUrlAllowed(rawUrl);
      return fetch(check.url, { ...init, redirect: 'manual' });
    },
  };
}

test('PA-078: opt-in derived index/*.jsonl.gz emission and static-http Content-Encoding br|gzip consumption', async () => {
  await withTempDir('kb-e2-gz-', async (packDir) => {
    fs.writeFileSync(
      path.join(packDir, 'pack.jsonl'),
      serializeJsonl([
        {
          schemaVersion: 1,
          packId: 'gz-pack',
          title: 'Compressed Index Pack',
          version: '1.0.0',
          trust: 'official',
          entryCount: 1,
          updatedAt: ISO_TS,
        },
      ]),
      'utf8'
    );
    fs.writeFileSync(
      path.join(packDir, 'guide.md'),
      serializeLine1Header(
        {
          id: 'gz-pack/guide',
          title: 'Compression Guide',
          category: 'guide',
          tags: ['transport'],
          phrases: ['compressed index'],
          updatedAt: ISO_TS,
        },
        '## Summary\n\nPlaintext Markdown in Git with derived gzip indexes.\n',
        { packId: 'gz-pack' }
      ),
      'utf8'
    );

    // Default build does NOT emit .jsonl.gz files
    buildPackIndexes(packDir);
    assert.equal(fs.existsSync(path.join(packDir, 'index', 'entries.jsonl.gz')), false);

    // Opt-in emitCompressedIndex emits .jsonl.gz matching uncompressed JSONL
    const built = buildPackIndexes(packDir, { emitCompressedIndex: true });
    assert.ok(built.compressedFiles?.entries);
    const gzEntries = fs.readFileSync(path.join(packDir, 'index', 'entries.jsonl.gz'));
    const rawEntries = fs.readFileSync(path.join(packDir, 'index', 'entries.jsonl'));
    assert.equal(zlib.gunzipSync(gzEntries).equals(rawEntries), true);

    // Serve only .jsonl.gz fallback + br/gzip Content-Encoding over HTTP
    const server = http.createServer((req, res) => {
      const rel = decodeURIComponent((req.url ?? '/').replace(/^\/+/, ''));
      if (rel === 'pack.jsonl') {
        const br = zlib.brotliCompressSync(fs.readFileSync(path.join(packDir, 'pack.jsonl')));
        res.writeHead(200, { 'Content-Encoding': 'br', 'Content-Length': String(br.byteLength) });
        res.end(br);
        return;
      }
      if (rel === 'index/entries.jsonl') {
        // Force fallback to .jsonl.gz
        res.writeHead(404);
        res.end();
        return;
      }
      const abs = path.join(packDir, ...rel.split('/'));
      if (!fs.existsSync(abs)) {
        res.writeHead(404);
        res.end();
        return;
      }
      const body = fs.readFileSync(abs);
      if (rel.endsWith('.jsonl')) {
        const gz = zlib.gzipSync(body);
        res.writeHead(200, { 'Content-Encoding': 'gzip', 'Content-Length': String(gz.byteLength) });
        res.end(gz);
        return;
      }
      res.writeHead(200, { 'Content-Length': String(body.byteLength) });
      res.end(body);
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const url = `http://127.0.0.1:${server.address().port}`;
    try {
      const driver = createStaticDriver(
        {
          id: 'gz-http',
          backend: 'static',
          transport: 'static-http',
          uri: url,
          trust: 'official',
          mode: 'ro',
        },
        { allowHttp: true, ssrfGuard: createLoopbackGuard(url) }
      );
      const manifest = await driver.getManifest();
      assert.equal(manifest.packId, 'gz-pack');
      const entries = await driver.getIndex('entries');
      assert.equal(entries.length, 1);
      assert.equal(entries[0].id, 'gz-pack/guide');
      const tags = await driver.getIndex('tags');
      assert.equal(tags.length, 1);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });
});

test('PA-078: pure-Node .kbpack container matches release-bundle canonical sha256 and verifies Ed25519 signature', async () => {
  await withTempDir('kb-kbpack-', (dir) => {
    const files = [
      { path: 'bin/kb.mjs', content: `export const msg = '${'hello world '.repeat(200)}';\n` },
      { path: 'pack.jsonl', content: '{"schemaVersion":1}\n' },
    ];
    const relBundle = buildReleaseBundle({
      version: '1.2.3',
      expiresAt: '2027-06-01T00:00:00Z',
      files,
    });
    const outPath = path.join(dir, 'releases', 'kb-1.2.3.kbpack');
    const kbpack = buildKbPackBundle({
      version: '1.2.3',
      expiresAt: '2027-06-01T00:00:00Z',
      files,
      outPath,
    });

    assert.equal(kbpack.sha256, relBundle.sha256, 'must reuse canonical serializeReleaseBundle sha256');
    assert.ok(kbpack.compressedBytes < kbpack.uncompressedBytes);
    assert.equal(fs.existsSync(outPath), true);

    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' });
    const sig = crypto
      .sign(null, canonicalManifestPayload(kbpack.manifest), privateKey)
      .toString('base64');

    const verified = verifyKbPackBundle(outPath, {
      expectedSha256: relBundle.sha256,
      signature: sig,
      pubkeys: [pubPem],
    });
    assert.equal(verified.ok, true);
    assert.equal(verified.sha256, relBundle.sha256);

    // Tampered expectedSha256 rejected
    assert.throws(
      () => verifyKbPackBundle(outPath, { expectedSha256: '0'.repeat(64) }),
      (err) => err.code === 'KB_UPDATER_SHA256_MISMATCH'
    );

    // Tampered signature rejected
    const badSig = Buffer.alloc(64, 0xaa).toString('base64');
    assert.throws(
      () => verifyKbPackBundle(outPath, { signature: badSig, pubkeys: [pubPem] }),
      (err) => err.code === 'KB_UPDATER_BAD_SIGNATURE'
    );

    // Corrupt magic rejected
    assert.throws(
      () => verifyKbPackBundle(Buffer.from('NOTAKBPACK1234567890')),
      (err) => err.code === 'KB_UPDATER_INVALID_BUNDLE'
    );

    // Traversal path rejected
    assert.throws(
      () => buildKbPackBundle({ version: '1.2.3', files: [{ path: '../evil.js', content: 'x' }] }),
      (err) => err.code === 'KB_UPDATER_UNSAFE_PATH' || err.code === 'KB_UPDATER_INVALID_BUNDLE'
    );
  });
});

test('PA-078: check-collisions rejects tracked .zip/.gz source blobs and allowlists .kbpack and derived *.jsonl.gz', async () => {
  assert.equal(isAllowedCompressedArtifact('releases/kb-1.0.0.kbpack'), true);
  assert.equal(isAllowedCompressedArtifact('dist/kb-1.0.0.kbpack'), true);
  assert.equal(isAllowedCompressedArtifact('index/entries.jsonl.gz'), true);
  assert.equal(isAllowedCompressedArtifact('dist/index/entries.jsonl.gz'), true);
  assert.equal(isAllowedCompressedArtifact('docs/guide.md.gz'), false);
  assert.equal(isAllowedCompressedArtifact('src/archive.zip'), false);

  const findings = findCompressedSourceBlobs([
    'releases/kb-1.0.0.kbpack',
    'dist/kb-1.0.0.kbpack',
    'index/entries.jsonl.gz',
    'docs/guide.md.gz',
    'src/archive.zip',
  ]);
  assert.deepEqual(findings, [
    { code: 'KB_COMPRESSED_SOURCE_FORBIDDEN', path: 'docs/guide.md.gz' },
    { code: 'KB_COMPRESSED_SOURCE_FORBIDDEN', path: 'src/archive.zip' },
  ]);

  await withTempDir('kb-git-compressed-guard-', (repo) => {
    execFileSync('git', ['init', '-b', 'main'], { cwd: repo, stdio: 'ignore' });
    fs.mkdirSync(path.join(repo, 'releases'), { recursive: true });
    fs.mkdirSync(path.join(repo, 'dist'), { recursive: true });
    fs.mkdirSync(path.join(repo, 'index'), { recursive: true });
    fs.mkdirSync(path.join(repo, 'docs'), { recursive: true });

    fs.writeFileSync(path.join(repo, 'releases', 'app.kbpack'), 'ok');
    fs.writeFileSync(path.join(repo, 'dist', 'app.kbpack'), 'ok');
    fs.writeFileSync(path.join(repo, 'index', 'entries.jsonl.gz'), zlib.gzipSync(Buffer.from('')));
    execFileSync('git', ['add', '--all'], { cwd: repo, stdio: 'ignore' });

    const allowedRes = checkCollisions(repo);
    assert.equal(allowedRes.ok, true);
    assert.equal(allowedRes.compressedSourceBlobs.length, 0);

    // Tracked .zip and .gz source blobs must fail with KB_COMPRESSED_SOURCE_FORBIDDEN
    fs.writeFileSync(path.join(repo, 'docs', 'blob.zip'), 'bad');
    fs.writeFileSync(path.join(repo, 'docs', 'note.md.gz'), 'bad');
    execFileSync('git', ['add', '--all'], { cwd: repo, stdio: 'ignore' });

    const rejectedRes = checkCollisions(repo);
    assert.equal(rejectedRes.ok, false);
    assert.deepEqual(rejectedRes.compressedSourceBlobs, [
      { code: 'KB_COMPRESSED_SOURCE_FORBIDDEN', path: 'docs/blob.zip' },
      { code: 'KB_COMPRESSED_SOURCE_FORBIDDEN', path: 'docs/note.md.gz' },
    ]);
  });
});
