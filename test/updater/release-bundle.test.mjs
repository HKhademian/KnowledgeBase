import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import {
  assertSafeBundleEntryPath,
  buildReleaseBundle,
  computeBundleSha256,
  serializeReleaseBundle,
} from '../../src/updater/release-bundle.mjs';
import {
  applySignedUpdate,
  canonicalManifestPayload,
  verifyReleaseManifest,
} from '../../src/updater/index.mjs';
import { runBuildRelease } from '../../scripts/release/build-release.mjs';

const NOW_ISO = '2026-06-01T12:00:00Z';
const EXPIRES_ISO = '2030-01-01T00:00:00Z';

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-release-bundle-test-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('PA-073 deterministic release bundle builder', () => {
  it('re-exports canonical serializer, bundle sha256, and path validator for downstream reuse', () => {
    assert.equal(typeof serializeReleaseBundle, 'function');
    assert.equal(typeof computeBundleSha256, 'function');
    assert.equal(typeof assertSafeBundleEntryPath, 'function');
    assert.equal(assertSafeBundleEntryPath('bin/kb.mjs'), 'bin/kb.mjs');
    assert.throws(() => assertSafeBundleEntryPath('../escape.mjs'), {
      code: 'KB_UPDATER_UNSAFE_PATH',
    });
  });

  it('produces byte-identical deterministic bundles and sorted files[] digests regardless of input order', () => {
    const a = buildReleaseBundle({
      version: '1.2.3',
      expiresAt: EXPIRES_ISO,
      publishedAt: NOW_ISO,
      channel: 'stable',
      files: {
        'share/zeta.txt': 'zeta\n',
        'bin/kb.mjs': 'console.log("kb");\n',
        'lib/alpha.mjs': 'export const a = 1;\n',
      },
    });

    const b = buildReleaseBundle({
      version: '1.2.3',
      expiresAt: EXPIRES_ISO,
      publishedAt: NOW_ISO,
      channel: 'stable',
      files: [
        { path: 'lib/alpha.mjs', content: Buffer.from('export const a = 1;\n', 'utf8') },
        { path: 'bin/kb.mjs', content: 'console.log("kb");\n' },
        { path: 'share/zeta.txt', content: 'zeta\n' },
      ],
    });

    assert.equal(Buffer.compare(a.bundle, b.bundle), 0);
    assert.equal(a.sha256, b.sha256);
    assert.equal(a.sha256, computeBundleSha256(a.bundle));
    assert.equal(
      Buffer.compare(canonicalManifestPayload(a.manifest), canonicalManifestPayload(b.manifest)),
      0
    );
    assert.deepEqual(
      a.manifest.files.map((f) => f.path),
      ['bin/kb.mjs', 'lib/alpha.mjs', 'share/zeta.txt']
    );
    for (const entry of a.manifest.files) {
      assert.match(entry.sha256, /^[0-9a-f]{64}$/);
      assert.ok(Number.isInteger(entry.size) && entry.size > 0);
    }
  });

  it('produces a manifest that passes verifyReleaseManifest and applySignedUpdate end-to-end', () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' });

    const built = buildReleaseBundle({
      version: '2.0.0',
      expiresAt: EXPIRES_ISO,
      publishedAt: NOW_ISO,
      channel: 'stable',
      files: {
        'bin/kb.mjs': '// kb 2.0.0\n',
        'share/manifest-note.txt': 'ok\n',
      },
    });

    const sig = crypto
      .sign(null, canonicalManifestPayload(built.manifest), privateKey)
      .toString('base64');

    const verified = verifyReleaseManifest(built.manifest, sig, {
      trustedPubkeys: [pubPem],
      now: NOW_ISO,
    });
    assert.equal(verified.ok, true);
    assert.equal(verified.version, '2.0.0');
    assert.equal(verified.sha256, built.sha256);

    withTempDir((kbHome) => {
      const applied = applySignedUpdate(built.manifest, sig, built.bundle, {
        trustedPubkeys: [pubPem],
        now: NOW_ISO,
        home: kbHome,
      });
      assert.equal(applied.ok, true);
      assert.equal(applied.version, '2.0.0');
    });
  });

  it('rejects case-collision paths (toLowerCase() collision) with KB_UPDATER_PATH_COLLISION', () => {
    assert.throws(
      () =>
        buildReleaseBundle({
          version: '1.0.0',
          expiresAt: EXPIRES_ISO,
          files: {
            'bin/KB.mjs': 'upper\n',
            'bin/kb.mjs': 'lower\n',
          },
        }),
      (err) => err.code === 'KB_UPDATER_PATH_COLLISION'
    );
  });

  it('rejects symlink descriptors and on-disk symlinks inside sourceDir', () => {
    assert.throws(
      () =>
        buildReleaseBundle({
          version: '1.0.0',
          expiresAt: EXPIRES_ISO,
          files: [{ path: 'bin/link', type: 'symlink', symlink: '/etc/passwd', content: '' }],
        }),
      (err) => err.code === 'KB_UPDATER_SYMLINK_FORBIDDEN'
    );

    withTempDir((tmp) => {
      const srcDir = path.join(tmp, 'src');
      fs.mkdirSync(srcDir, { recursive: true });
      fs.writeFileSync(path.join(srcDir, 'real.txt'), 'hello\n', 'utf8');
      fs.symlinkSync(path.join(srcDir, 'real.txt'), path.join(srcDir, 'bad-symlink.txt'));

      assert.throws(
        () =>
          buildReleaseBundle({
            version: '1.0.0',
            expiresAt: EXPIRES_ISO,
            sourceDir: srcDir,
          }),
        (err) => err.code === 'KB_UPDATER_SYMLINK_FORBIDDEN'
      );
    });
  });

  it('rejects path traversal and invalid metadata with KB_UPDATER_UNSAFE_PATH / KB_RELEASE_BUNDLE_INVALID', () => {
    assert.throws(
      () =>
        buildReleaseBundle({
          version: '1.0.0',
          expiresAt: EXPIRES_ISO,
          files: { '../outside.txt': 'nope' },
        }),
      (err) => err.code === 'KB_UPDATER_UNSAFE_PATH'
    );

    assert.throws(
      () =>
        buildReleaseBundle({
          version: 'not-semver',
          expiresAt: EXPIRES_ISO,
          files: { 'a.txt': 'x' },
        }),
      (err) => err.code === 'KB_RELEASE_BUNDLE_INVALID'
    );

    assert.throws(
      () =>
        buildReleaseBundle({
          version: '1.0.0',
          expiresAt: 'invalid-date',
          files: { 'a.txt': 'x' },
        }),
      (err) => err.code === 'KB_RELEASE_BUNDLE_INVALID'
    );
  });

  it('writes deterministic bundle, manifest, and sha256 files via build-release CLI helper', () => {
    withTempDir((tmp) => {
      const srcDir = path.join(tmp, 'pkg');
      const outDir = path.join(tmp, 'out');
      fs.mkdirSync(path.join(srcDir, 'bin'), { recursive: true });
      fs.writeFileSync(path.join(srcDir, 'bin', 'kb.mjs'), '// cli\n', 'utf8');

      const out = runBuildRelease({
        sourceDir: srcDir,
        outDir,
        version: '1.4.0',
        expiresAt: EXPIRES_ISO,
        publishedAt: NOW_ISO,
        channel: 'stable',
      });

      assert.equal(out.ok, true);
      assert.equal(fs.existsSync(out.bundlePath), true);
      assert.equal(fs.existsSync(out.manifestPath), true);
      assert.equal(fs.existsSync(out.sha256Path), true);
      const writtenBundle = fs.readFileSync(out.bundlePath);
      assert.equal(computeBundleSha256(writtenBundle), out.sha256);
      assert.equal(out.buildInfo.version, '1.4.0');
      assert.equal(out.buildInfo.builtAt, NOW_ISO);
      assert.equal(
        out.manifest.files.some((f) => f.path === 'build-info.json'),
        true
      );
      const parsedBundle = JSON.parse(writtenBundle.toString('utf8'));
      const buildInfoEntry = parsedBundle.files.find((e) => e.path === 'build-info.json');
      assert.ok(buildInfoEntry);
      const buildInfoText = Buffer.from(buildInfoEntry.contentBase64, 'base64').toString('utf8');
      assert.equal(buildInfoText.endsWith('\n'), true);
      assert.equal(buildInfoText.includes('\r\n'), false);
      const parsedInfo = JSON.parse(buildInfoText);
      assert.equal(parsedInfo.version, '1.4.0');
      assert.equal(parsedInfo.builtAt, NOW_ISO);
    });
  });

  it('emits build-info.json with GITHUB_SHA when present and omits commit cleanly when absent', () => {
    withTempDir((tmp) => {
      const srcDir = path.join(tmp, 'pkg');
      const outDir = path.join(tmp, 'out');
      fs.mkdirSync(path.join(srcDir, 'bin'), { recursive: true });
      fs.writeFileSync(path.join(srcDir, 'bin', 'kb.mjs'), '// cli\n', 'utf8');

      const fakeSha = '0123456789abcdef0123456789abcdef01234567';
      const prevSha = process.env.GITHUB_SHA;
      process.env.GITHUB_SHA = fakeSha;
      let withSha;
      let withoutSha;
      try {
        withSha = runBuildRelease({
          sourceDir: srcDir,
          outDir: path.join(outDir, 'with-sha'),
          version: '1.5.0',
          expiresAt: EXPIRES_ISO,
          publishedAt: NOW_ISO,
          channel: 'stable',
        });
        delete process.env.GITHUB_SHA;
        withoutSha = runBuildRelease({
          sourceDir: srcDir,
          outDir: path.join(outDir, 'without-sha'),
          version: '1.5.0',
          expiresAt: EXPIRES_ISO,
          publishedAt: NOW_ISO,
          channel: 'stable',
        });
      } finally {
        if (prevSha === undefined) delete process.env.GITHUB_SHA;
        else process.env.GITHUB_SHA = prevSha;
      }

      assert.deepEqual(withSha.buildInfo, {
        version: '1.5.0',
        commit: fakeSha,
        shortCommit: '0123456',
        builtAt: NOW_ISO,
      });
      assert.deepEqual(withoutSha.buildInfo, {
        version: '1.5.0',
        builtAt: NOW_ISO,
      });
    });
  });
});
