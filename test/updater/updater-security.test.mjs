import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import {
  activateReleasePointer,
  applySignedUpdate,
  canonicalManifestPayload,
  compareSemver,
  computeBundleSha256,
  PINNED_RELEASE_PUBKEYS,
  readReleasePointer,
  serializeReleaseBundle,
  verifyReleaseManifest,
} from '../../src/updater/index.mjs';

const NOW_ISO = '2026-06-01T12:00:00Z';
const FUTURE_EXPIRES_ISO = '2030-01-01T00:00:00Z';

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

async function withTempHome(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-updater-test-'));
  try {
    return await fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function generateKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicKey,
    privateKey,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
  };
}

function signManifest(manifest, privateKey) {
  return crypto.sign(null, canonicalManifestPayload(manifest), privateKey).toString('base64');
}

function digestEntries(filesMap) {
  return Object.entries(filesMap)
    .map(([entryPath, content]) => {
      const buf = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8');
      return { path: entryPath, sha256: sha256Hex(buf), size: buf.length };
    })
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

function buildSignedRelease({
  version,
  files = { 'bin/kb.mjs': '// release entry\n', 'share/readme.txt': 'readme\n' },
  extras = {},
  privateKey,
  expiresAt = FUTURE_EXPIRES_ISO,
  includeFileList = true,
}) {
  const bundle = serializeReleaseBundle(files);
  const sha256 = sha256Hex(bundle);
  const manifest = {
    schemaVersion: 1,
    version,
    sha256,
    expiresAt,
    publishedAt: '2026-01-01T00:00:00Z',
    channel: 'stable',
    ...extras,
  };
  if (includeFileList) {
    manifest.files = digestEntries(files);
  }
  const signature = signManifest(manifest, privateKey);
  return { manifest, signature, bundle, sha256 };
}

function buildSignedRawBundle({ version, bundleBuffer, privateKey, expiresAt = FUTURE_EXPIRES_ISO }) {
  const manifest = {
    schemaVersion: 1,
    version,
    sha256: sha256Hex(bundleBuffer),
    expiresAt,
    publishedAt: '2026-01-01T00:00:00Z',
    channel: 'stable',
  };
  const signature = signManifest(manifest, privateKey);
  return { manifest, signature, bundle: bundleBuffer, sha256: manifest.sha256 };
}

function seedActiveRelease(kbHome, version) {
  const releaseDir = path.join(kbHome, 'releases', version);
  fs.mkdirSync(releaseDir, { recursive: true });
  fs.writeFileSync(path.join(releaseDir, 'kb.mjs'), `// active ${version}\n`, 'utf8');
  return activateReleasePointer(
    {
      schemaVersion: 1,
      version,
      releaseDir,
      sha256: 'a'.repeat(64),
      activatedAt: NOW_ISO,
    },
    { home: kbHome }
  );
}

function writeTarHeader({ name, mode = 0o644, size = 0, type = '0', linkname = '' }) {
  const header = Buffer.alloc(512, 0);
  header.write(name, 0, 100, 'utf8');
  header.write(`${mode.toString(8).padStart(7, '0')}\0`, 100, 8, 'ascii');
  header.write(`${size.toString(8).padStart(11, '0')}\0`, 124, 12, 'ascii');
  header.write(type, 156, 1, 'ascii');
  if (linkname) {
    header.write(linkname, 157, 100, 'utf8');
  }
  header.write('ustar\0', 257, 6, 'ascii');
  header.fill(0x20, 148, 156);
  let sum = 0;
  for (let i = 0; i < 512; i += 1) sum += header[i];
  header.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');
  return header;
}

function makeTarArchive(entries) {
  const blocks = [];
  for (const entry of entries) {
    const data = Buffer.from(entry.content ?? '', 'utf8');
    blocks.push(writeTarHeader({ ...entry, size: data.length }));
    if (data.length > 0) {
      const padded = Buffer.alloc(Math.ceil(data.length / 512) * 512, 0);
      data.copy(padded);
      blocks.push(padded);
    }
  }
  blocks.push(Buffer.alloc(1024, 0));
  return Buffer.concat(blocks);
}

function assertNoReleaseArtifacts(kbHome, version) {
  assert.equal(fs.existsSync(path.join(kbHome, 'releases', version)), false);
  const releasesDir = path.join(kbHome, 'releases');
  if (fs.existsSync(releasesDir)) {
    const leftovers = fs.readdirSync(releasesDir).filter((n) => n.startsWith('.staging-'));
    assert.deepEqual(leftovers, []);
  }
  assert.equal(fs.existsSync(path.join(kbHome, 'releases', 'escape.txt')), false);
  assert.equal(fs.existsSync(path.join(kbHome, 'escape.txt')), false);
}

describe('PU-08 SEC-P1-05 / TC-P1-09: Ed25519 signed non-symlink updater', () => {
  it('verifies a detached Ed25519 signature and activates releases/1.1.0 via a non-symlink regular pointer', async () => {
    const { publicKeyPem, privateKey } = generateKeyPair();
    await withTempHome(async (kbHome) => {
      seedActiveRelease(kbHome, '1.0.0');
      const files = {
        'bin/kb.mjs': '#!/usr/bin/env node\nconsole.log("release 1.1.0");\n',
        'share/readme.txt': 'release notes for 1.1.0\n',
      };
      const rel = buildSignedRelease({ version: '1.1.0', files, privateKey });

      const verified = verifyReleaseManifest(rel.manifest, rel.signature, {
        trustedPubkeys: [publicKeyPem],
        currentVersion: '1.0.0',
        now: NOW_ISO,
      });
      assert.equal(verified.ok, true);
      assert.equal(verified.version, '1.1.0');
      assert.equal(verified.matchedKeyIndex, 0);
      assert.equal(verified.expiresAt, FUTURE_EXPIRES_ISO);

      const result = applySignedUpdate(rel.manifest, rel.signature, rel.bundle, {
        home: kbHome,
        trustedPubkeys: [publicKeyPem],
        now: NOW_ISO,
      });
      assert.equal(result.ok, true);
      assert.equal(result.version, '1.1.0');
      assert.equal(result.previousVersion, '1.0.0');
      assert.equal(result.fileCount, 2);
      assert.equal(result.releaseDir, path.resolve(kbHome, 'releases', '1.1.0'));

      const pointerPath = path.join(kbHome, 'current-release.json');
      const pointerStat = fs.lstatSync(pointerPath);
      assert.equal(pointerStat.isSymbolicLink(), false);
      assert.equal(pointerStat.isFile(), true);
      if (process.platform !== 'win32') {
        assert.equal(pointerStat.mode & 0o777, 0o600);
      }

      const pointer = readReleasePointer({ home: kbHome, verifyReleaseDir: true });
      assert.equal(pointer.version, '1.1.0');
      assert.equal(pointer.previousVersion, '1.0.0');
      assert.equal(pointer.releaseDir, path.resolve(kbHome, 'releases', '1.1.0'));
      assert.equal(pointer.signature, rel.signature);
      assert.equal(pointer.activatedAt, new Date(NOW_ISO).toISOString());
      assert.equal(pointer.sha256, rel.sha256);

      const releaseDir = path.join(kbHome, 'releases', '1.1.0');
      assert.equal(fs.lstatSync(releaseDir).isSymbolicLink(), false);
      assert.equal(
        fs.readFileSync(path.join(releaseDir, 'bin', 'kb.mjs'), 'utf8'),
        files['bin/kb.mjs']
      );
      assert.equal(
        fs.readFileSync(path.join(releaseDir, 'share', 'readme.txt'), 'utf8'),
        files['share/readme.txt']
      );

      const tmpLeftovers = fs
        .readdirSync(kbHome)
        .filter((name) => name.startsWith('.current-release.json.'));
      assert.deepEqual(tmpLeftovers, []);
      assert.deepEqual(
        fs.readdirSync(path.join(kbHome, 'releases')).filter((n) => n.startsWith('.staging-')),
        []
      );
    });
  });

  it('accepts a signed forward-revert 1.1.0 -> 1.1.1 and rejects equal or lower forward-revert versions', async () => {
    const { publicKeyPem, privateKey } = generateKeyPair();
    assert.equal(compareSemver('1.1.1', '1.1.0'), 1);
    assert.equal(compareSemver('1.1.0', '1.1.1'), -1);
    assert.equal(compareSemver('1.1.0', '1.1.0'), 0);

    await withTempHome(async (kbHome) => {
      seedActiveRelease(kbHome, '1.1.0');
      const revert = buildSignedRelease({
        version: '1.1.1',
        privateKey,
        extras: { forwardRevert: true, revertsTo: '1.1.0' },
      });
      const result = applySignedUpdate(revert.manifest, revert.signature, revert.bundle, {
        home: kbHome,
        trustedPubkeys: [publicKeyPem],
        now: NOW_ISO,
      });
      assert.equal(result.ok, true);
      assert.equal(result.version, '1.1.1');
      assert.equal(result.previousVersion, '1.1.0');
      const pointer = readReleasePointer({ home: kbHome, verifyReleaseDir: true });
      assert.equal(pointer.version, '1.1.1');
      assert.equal(pointer.previousVersion, '1.1.0');
    });

    await withTempHome(async (kbHome) => {
      seedActiveRelease(kbHome, '1.1.0');
      const equalForward = buildSignedRelease({
        version: '1.1.0',
        privateKey,
        extras: { forwardRevert: true, revertsTo: '1.0.0' },
      });
      await assert.rejects(
        () =>
          Promise.resolve().then(() =>
            applySignedUpdate(equalForward.manifest, equalForward.signature, equalForward.bundle, {
              home: kbHome,
              trustedPubkeys: [publicKeyPem],
              now: NOW_ISO,
            })
          ),
        { code: 'KB_UPDATER_DOWNGRADE_REJECTED' }
      );

      const lowerForward = buildSignedRelease({
        version: '1.0.9',
        privateKey,
        extras: { forwardRevert: true, revertsTo: '1.0.0' },
      });
      await assert.rejects(
        () =>
          Promise.resolve().then(() =>
            applySignedUpdate(lowerForward.manifest, lowerForward.signature, lowerForward.bundle, {
              home: kbHome,
              trustedPubkeys: [publicKeyPem],
              now: NOW_ISO,
            })
          ),
        { code: 'KB_UPDATER_DOWNGRADE_REJECTED' }
      );

      const pointer = readReleasePointer({ home: kbHome, verifyReleaseDir: true });
      assert.equal(pointer.version, '1.1.0');
      assertNoReleaseArtifacts(kbHome, '1.0.9');
    });
  });

  it('rejects forged signatures, untrusted keys, empty pubkeys, and non-Ed25519 keys before extraction', async () => {
    const trusted = generateKeyPair();
    const attacker = generateKeyPair();
    const ecPair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const ecPublicPem = ecPair.publicKey.export({ type: 'spki', format: 'pem' });

    assert.equal(Array.isArray(PINNED_RELEASE_PUBKEYS), true);
    assert.ok(PINNED_RELEASE_PUBKEYS.length >= 1);

    await withTempHome(async (kbHome) => {
      seedActiveRelease(kbHome, '1.0.0');
      const forgedRel = buildSignedRelease({
        version: '1.1.0',
        files: { '../escape.txt': 'evil\n' },
        includeFileList: false,
        privateKey: attacker.privateKey,
      });

      // Untrusted key + malicious bundle path must fail at signature verification first
      await assert.rejects(
        () =>
          Promise.resolve().then(() =>
            applySignedUpdate(forgedRel.manifest, forgedRel.signature, forgedRel.bundle, {
              home: kbHome,
              trustedPubkeys: [trusted.publicKeyPem],
              now: NOW_ISO,
            })
          ),
        { code: 'KB_UPDATER_BAD_SIGNATURE' }
      );

      // Tampered manifest after signing invalidates the detached signature
      const goodRel = buildSignedRelease({ version: '1.1.0', privateKey: trusted.privateKey });
      const tamperedManifest = { ...goodRel.manifest, notes: 'tampered after signing' };
      await assert.rejects(
        () =>
          Promise.resolve().then(() =>
            applySignedUpdate(tamperedManifest, goodRel.signature, goodRel.bundle, {
              home: kbHome,
              trustedPubkeys: [trusted.publicKeyPem],
              now: NOW_ISO,
            })
          ),
        { code: 'KB_UPDATER_BAD_SIGNATURE' }
      );

      // Malformed signature encoding
      await assert.rejects(
        () =>
          Promise.resolve().then(() =>
            verifyReleaseManifest(goodRel.manifest, 'not-a-valid-signature', {
              trustedPubkeys: [trusted.publicKeyPem],
              now: NOW_ISO,
            })
          ),
        { code: 'KB_UPDATER_BAD_SIGNATURE' }
      );

      // Empty or invalid trusted pubkey lists fail closed
      await assert.rejects(
        () =>
          Promise.resolve().then(() =>
            verifyReleaseManifest(goodRel.manifest, goodRel.signature, {
              trustedPubkeys: [],
              now: NOW_ISO,
            })
          ),
        { code: 'KB_UPDATER_NO_PUBKEYS' }
      );
      await assert.rejects(
        () =>
          Promise.resolve().then(() =>
            verifyReleaseManifest(goodRel.manifest, goodRel.signature, {
              trustedPubkeys: [''],
              now: NOW_ISO,
            })
          ),
        { code: 'KB_UPDATER_INVALID_PUBKEY' }
      );
      await assert.rejects(
        () =>
          Promise.resolve().then(() =>
            verifyReleaseManifest(goodRel.manifest, goodRel.signature, {
              trustedPubkeys: [null],
              now: NOW_ISO,
            })
          ),
        { code: 'KB_UPDATER_INVALID_PUBKEY' }
      );
      await assert.rejects(
        () =>
          Promise.resolve().then(() =>
            verifyReleaseManifest(goodRel.manifest, goodRel.signature, {
              trustedPubkeys: [ecPublicPem],
              now: NOW_ISO,
            })
          ),
        { code: 'KB_UPDATER_INVALID_PUBKEY' }
      );

      // Default pinned pubkeys reject an ephemeral keypair signature
      await assert.rejects(
        () =>
          Promise.resolve().then(() =>
            verifyReleaseManifest(goodRel.manifest, goodRel.signature, {
              now: NOW_ISO,
            })
          ),
        { code: 'KB_UPDATER_BAD_SIGNATURE' }
      );

      assertNoReleaseArtifacts(kbHome, '1.1.0');
      const pointer = readReleasePointer({ home: kbHome, verifyReleaseDir: true });
      assert.equal(pointer.version, '1.0.0');
    });
  });

  it('rejects downgrade 1.1.0 -> 1.0.0 and equal-version re-application 1.1.0 -> 1.1.0', async () => {
    const { publicKeyPem, privateKey } = generateKeyPair();
    await withTempHome(async (kbHome) => {
      seedActiveRelease(kbHome, '1.1.0');
      const downgrade = buildSignedRelease({ version: '1.0.0', privateKey });
      await assert.rejects(
        () =>
          Promise.resolve().then(() =>
            applySignedUpdate(downgrade.manifest, downgrade.signature, downgrade.bundle, {
              home: kbHome,
              trustedPubkeys: [publicKeyPem],
              now: NOW_ISO,
            })
          ),
        { code: 'KB_UPDATER_DOWNGRADE_REJECTED' }
      );

      const equal = buildSignedRelease({ version: '1.1.0', privateKey });
      await assert.rejects(
        () =>
          Promise.resolve().then(() =>
            applySignedUpdate(equal.manifest, equal.signature, equal.bundle, {
              home: kbHome,
              trustedPubkeys: [publicKeyPem],
              now: NOW_ISO,
            })
          ),
        { code: 'KB_UPDATER_SAME_VERSION_REJECTED' }
      );

      assertNoReleaseArtifacts(kbHome, '1.0.0');
      const pointer = readReleasePointer({ home: kbHome, verifyReleaseDir: true });
      assert.equal(pointer.version, '1.1.0');
    });
  });

  it('rejects expired manifests (now > expiresAt) and allows the exact expiry boundary', async () => {
    const { publicKeyPem, privateKey } = generateKeyPair();
    await withTempHome(async (kbHome) => {
      seedActiveRelease(kbHome, '1.0.0');
      const expired = buildSignedRelease({
        version: '1.1.0',
        privateKey,
        expiresAt: '2026-01-01T00:00:00Z',
      });
      await assert.rejects(
        () =>
          Promise.resolve().then(() =>
            applySignedUpdate(expired.manifest, expired.signature, expired.bundle, {
              home: kbHome,
              trustedPubkeys: [publicKeyPem],
              now: '2026-06-01T12:00:00Z',
            })
          ),
        { code: 'KB_UPDATER_MANIFEST_EXPIRED' }
      );

      const malformedExpiry = buildSignedRelease({
        version: '1.1.0',
        privateKey,
        expiresAt: 'not-a-real-timestamp',
      });
      await assert.rejects(
        () =>
          Promise.resolve().then(() =>
            verifyReleaseManifest(malformedExpiry.manifest, malformedExpiry.signature, {
              trustedPubkeys: [publicKeyPem],
              now: NOW_ISO,
            })
          ),
        { code: 'KB_UPDATER_INVALID_EXPIRY' }
      );

      assertNoReleaseArtifacts(kbHome, '1.1.0');
      const pointer = readReleasePointer({ home: kbHome, verifyReleaseDir: true });
      assert.equal(pointer.version, '1.0.0');
    });

    await withTempHome(async (kbHome) => {
      seedActiveRelease(kbHome, '1.0.0');
      const boundary = buildSignedRelease({
        version: '1.1.0',
        privateKey,
        expiresAt: NOW_ISO,
      });
      const result = applySignedUpdate(boundary.manifest, boundary.signature, boundary.bundle, {
        home: kbHome,
        trustedPubkeys: [publicKeyPem],
        now: NOW_ISO,
      });
      assert.equal(result.ok, true);
      assert.equal(result.version, '1.1.0');
    });
  });

  it('rejects whole-bundle and per-file SHA-256 mismatches before extraction', async () => {
    const { publicKeyPem, privateKey } = generateKeyPair();
    await withTempHome(async (kbHome) => {
      seedActiveRelease(kbHome, '1.0.0');
      const rel = buildSignedRelease({ version: '1.1.0', privateKey });
      const tamperedBundle = Buffer.from(
        serializeReleaseBundle({ 'bin/kb.mjs': '// tampered bundle\n' })
      );
      assert.notEqual(computeBundleSha256(tamperedBundle), rel.sha256);
      await assert.rejects(
        () =>
          Promise.resolve().then(() =>
            applySignedUpdate(rel.manifest, rel.signature, tamperedBundle, {
              home: kbHome,
              trustedPubkeys: [publicKeyPem],
              now: NOW_ISO,
            })
          ),
        { code: 'KB_UPDATER_SHA256_MISMATCH' }
      );

      const files = { 'bin/kb.mjs': '// per-file digest check\n' };
      const bundle = serializeReleaseBundle(files);
      const perFileMismatchManifest = {
        schemaVersion: 1,
        version: '1.1.0',
        sha256: sha256Hex(bundle),
        expiresAt: FUTURE_EXPIRES_ISO,
        publishedAt: '2026-01-01T00:00:00Z',
        channel: 'stable',
        files: [
          {
            path: 'bin/kb.mjs',
            sha256: 'b'.repeat(64),
            size: Buffer.byteLength(files['bin/kb.mjs'], 'utf8'),
          },
        ],
      };
      const perFileSignature = signManifest(perFileMismatchManifest, privateKey);
      await assert.rejects(
        () =>
          Promise.resolve().then(() =>
            applySignedUpdate(perFileMismatchManifest, perFileSignature, bundle, {
              home: kbHome,
              trustedPubkeys: [publicKeyPem],
              now: NOW_ISO,
            })
          ),
        { code: 'KB_UPDATER_SHA256_MISMATCH' }
      );

      assertNoReleaseArtifacts(kbHome, '1.1.0');
      const pointer = readReleasePointer({ home: kbHome, verifyReleaseDir: true });
      assert.equal(pointer.version, '1.0.0');
    });
  });

  it('rejects zip-slip, symlink, null-byte, and trailing-slash bundle entries (structured and tar)', async () => {
    const { publicKeyPem, privateKey } = generateKeyPair();

    const structuredCases = [
      {
        label: 'parent traversal entry',
        files: { '../escape.txt': 'evil\n' },
        code: 'KB_UPDATER_UNSAFE_PATH',
      },
      {
        label: 'nested traversal entry',
        files: { 'safe/../../escape.txt': 'evil\n' },
        code: 'KB_UPDATER_UNSAFE_PATH',
      },
      {
        label: 'symlink descriptor entry',
        files: [{ path: 'bin/link', type: 'symlink', linkname: '/etc/passwd' }],
        code: 'KB_UPDATER_SYMLINK_FORBIDDEN',
      },
      {
        label: 'trailing-slash symlink entry',
        files: [{ path: 'bin/link/', type: 'symlink', linkname: '../escape.txt' }],
        code: 'KB_UPDATER_SYMLINK_FORBIDDEN',
      },
      {
        label: 'null-byte entry path',
        files: { 'bad\0path.txt': 'evil\n' },
        code: 'KB_UPDATER_UNSAFE_PATH',
      },
      {
        label: 'trailing-slash entry path',
        files: { 'dir/': 'evil\n' },
        code: 'KB_UPDATER_UNSAFE_PATH',
      },
    ];

    for (const testCase of structuredCases) {
      await withTempHome(async (kbHome) => {
        seedActiveRelease(kbHome, '1.0.0');
        const rel = buildSignedRelease({
          version: '1.1.0',
          files: testCase.files,
          includeFileList: false,
          privateKey,
        });
        await assert.rejects(
          () =>
            Promise.resolve().then(() =>
              applySignedUpdate(rel.manifest, rel.signature, rel.bundle, {
                home: kbHome,
                trustedPubkeys: [publicKeyPem],
                now: NOW_ISO,
              })
            ),
          { code: testCase.code },
          testCase.label
        );
        assertNoReleaseArtifacts(kbHome, '1.1.0');
        const pointer = readReleasePointer({ home: kbHome, verifyReleaseDir: true });
        assert.equal(pointer.version, '1.0.0');
      });
    }

    const tarCases = [
      {
        label: 'tar parent traversal entry',
        archive: makeTarArchive([{ name: '../escape.txt', type: '0', content: 'evil\n' }]),
        code: 'KB_UPDATER_UNSAFE_PATH',
      },
      {
        label: 'tar symlink entry',
        archive: makeTarArchive([{ name: 'bin/link', type: '2', linkname: '/etc/passwd' }]),
        code: 'KB_UPDATER_SYMLINK_FORBIDDEN',
      },
      {
        label: 'tar trailing-slash symlink entry',
        archive: makeTarArchive([{ name: 'bin/link/', type: '2', linkname: '../escape.txt' }]),
        code: 'KB_UPDATER_SYMLINK_FORBIDDEN',
      },
    ];

    for (const testCase of tarCases) {
      await withTempHome(async (kbHome) => {
        seedActiveRelease(kbHome, '1.0.0');
        const rel = buildSignedRawBundle({
          version: '1.1.0',
          bundleBuffer: testCase.archive,
          privateKey,
        });
        await assert.rejects(
          () =>
            Promise.resolve().then(() =>
              applySignedUpdate(rel.manifest, rel.signature, rel.bundle, {
                home: kbHome,
                trustedPubkeys: [publicKeyPem],
                now: NOW_ISO,
              })
            ),
          { code: testCase.code },
          testCase.label
        );
        assertNoReleaseArtifacts(kbHome, '1.1.0');
        const pointer = readReleasePointer({ home: kbHome, verifyReleaseDir: true });
        assert.equal(pointer.version, '1.0.0');
      });
    }
  });

  it('rejects symlink pointer files, symlink releaseDir values (including trailing slash), and symlinks inside release trees', async () => {
    const { publicKeyPem, privateKey } = generateKeyPair();

    // 1. Pointer path replaced by a symlink
    await withTempHome(async (kbHome) => {
      seedActiveRelease(kbHome, '1.0.0');
      const pointerPath = path.join(kbHome, 'current-release.json');
      const realTarget = path.join(kbHome, 'elsewhere-pointer.json');
      fs.copyFileSync(pointerPath, realTarget);
      fs.rmSync(pointerPath);
      fs.symlinkSync(realTarget, pointerPath);

      assert.throws(
        () => readReleasePointer({ home: kbHome, allowMissing: true }),
        { code: 'KB_POINTER_SYMLINK' }
      );

      const nextReleaseDir = path.join(kbHome, 'releases', '1.1.0');
      fs.mkdirSync(nextReleaseDir, { recursive: true });
      assert.throws(
        () =>
          activateReleasePointer(
            {
              schemaVersion: 1,
              version: '1.1.0',
              releaseDir: nextReleaseDir,
              sha256: 'c'.repeat(64),
              activatedAt: NOW_ISO,
            },
            { home: kbHome }
          ),
        { code: 'KB_POINTER_SYMLINK' }
      );

      const rel = buildSignedRelease({ version: '1.1.0', privateKey });
      await assert.rejects(
        () =>
          Promise.resolve().then(() =>
            applySignedUpdate(rel.manifest, rel.signature, rel.bundle, {
              home: kbHome,
              trustedPubkeys: [publicKeyPem],
              now: NOW_ISO,
            })
          ),
        { code: 'KB_POINTER_SYMLINK' }
      );
      fs.rmSync(nextReleaseDir, { recursive: true, force: true });
      fs.rmSync(pointerPath);
      assert.equal(fs.lstatSync(realTarget).isFile(), true);
    });

    // 2. pointer.releaseDir points at a symlink, with and without a trailing slash
    await withTempHome(async (kbHome) => {
      const releasesDir = path.join(kbHome, 'releases');
      fs.mkdirSync(releasesDir, { recursive: true });
      const externalDir = path.join(kbHome, 'outside-release');
      fs.mkdirSync(externalDir, { recursive: true });
      fs.writeFileSync(path.join(externalDir, 'payload.txt'), 'external\n', 'utf8');
      const symlinkReleaseDir = path.join(releasesDir, '1.1.0');
      fs.symlinkSync(externalDir, symlinkReleaseDir);

      const pointerPayload = {
        schemaVersion: 1,
        version: '1.1.0',
        releaseDir: `${symlinkReleaseDir}/`,
        sha256: 'd'.repeat(64),
        activatedAt: NOW_ISO,
      };
      assert.throws(
        () => activateReleasePointer(pointerPayload, { home: kbHome }),
        { code: 'KB_POINTER_SYMLINK' }
      );

      const pointerPath = path.join(kbHome, 'current-release.json');
      fs.writeFileSync(
        pointerPath,
        `${JSON.stringify(pointerPayload)}\n`,
        'utf8'
      );
      assert.throws(
        () => readReleasePointer({ home: kbHome, verifyReleaseDir: true }),
        { code: 'KB_POINTER_SYMLINK' }
      );
      assert.throws(
        () => readReleasePointer({ home: kbHome }),
        { code: 'KB_POINTER_SYMLINK' }
      );

      const rel = buildSignedRelease({ version: '1.1.0', privateKey });
      await assert.rejects(
        () =>
          Promise.resolve().then(() =>
            applySignedUpdate(rel.manifest, rel.signature, rel.bundle, {
              home: kbHome,
              trustedPubkeys: [publicKeyPem],
              now: NOW_ISO,
            })
          ),
        { code: 'KB_POINTER_SYMLINK' }
      );

      assert.equal(fs.lstatSync(pointerPath).isSymbolicLink(), false);
      assert.equal(fs.readFileSync(path.join(externalDir, 'payload.txt'), 'utf8'), 'external\n');
    });

    // 3. Symlink nested inside an otherwise valid versioned release tree
    await withTempHome(async (kbHome) => {
      const releaseDir = path.join(kbHome, 'releases', '1.0.0');
      fs.mkdirSync(releaseDir, { recursive: true });
      const outsideFile = path.join(kbHome, 'outside.txt');
      fs.writeFileSync(outsideFile, 'outside\n', 'utf8');
      fs.writeFileSync(path.join(releaseDir, 'kb.mjs'), '// active 1.0.0\n', 'utf8');
      fs.symlinkSync(outsideFile, path.join(releaseDir, 'link.txt'));

      assert.throws(
        () =>
          activateReleasePointer(
            {
              schemaVersion: 1,
              version: '1.0.0',
              releaseDir,
              sha256: 'e'.repeat(64),
              activatedAt: NOW_ISO,
            },
            { home: kbHome }
          ),
        { code: 'KB_POINTER_SYMLINK' }
      );
      assert.equal(fs.existsSync(path.join(kbHome, 'current-release.json')), false);
    });
  });

  it('rejects unsafe release versions and does not overwrite the currently active release in place', async () => {
    const { publicKeyPem, privateKey } = generateKeyPair();
    await withTempHome(async (kbHome) => {
      seedActiveRelease(kbHome, '1.0.0');
      for (const badVersion of ['../1.1.0', '1.1.0/../../evil', '1.1.0\0evil', '..']) {
        const badManifest = {
          schemaVersion: 1,
          version: badVersion,
          sha256: 'f'.repeat(64),
          expiresAt: FUTURE_EXPIRES_ISO,
          publishedAt: '2026-01-01T00:00:00Z',
          channel: 'stable',
        };
        const signature = signManifest(badManifest, privateKey);
        await assert.rejects(
          () =>
            Promise.resolve().then(() =>
              verifyReleaseManifest(badManifest, signature, {
                trustedPubkeys: [publicKeyPem],
                currentVersion: '0.1.0',
                now: NOW_ISO,
              })
            ),
          { code: 'KB_UPDATER_INVALID_VERSION' }
        );
      }

      // Re-applying 1.1.0 to an existing non-active release directory is also blocked cleanly
      const rel = buildSignedRelease({ version: '1.1.0', privateKey });
      const first = applySignedUpdate(rel.manifest, rel.signature, rel.bundle, {
        home: kbHome,
        trustedPubkeys: [publicKeyPem],
        now: NOW_ISO,
      });
      assert.equal(first.version, '1.1.0');
      const pointerBefore = readReleasePointer({ home: kbHome, verifyReleaseDir: true });
      assert.equal(pointerBefore.version, '1.1.0');

      // 2.0.0 update writes a fresh directory without touching the active 1.1.0 files
      const next = buildSignedRelease({ version: '2.0.0', privateKey });
      const second = applySignedUpdate(next.manifest, next.signature, next.bundle, {
        home: kbHome,
        trustedPubkeys: [publicKeyPem],
        now: NOW_ISO,
      });
      assert.equal(second.version, '2.0.0');
      assert.equal(second.previousVersion, '1.1.0');
      assert.equal(
        fs.readFileSync(
          path.join(kbHome, 'releases', '1.1.0', 'bin', 'kb.mjs'),
          'utf8'
        ),
        '// release entry\n'
      );
      const pointerAfter = readReleasePointer({ home: kbHome, verifyReleaseDir: true });
      assert.equal(pointerAfter.version, '2.0.0');
      assert.equal(pointerAfter.previousVersion, '1.1.0');
    });
  });

  it('uses the strictly higher of the active pointer version and opts.currentVersion as the anti-downgrade floor', async () => {
    const { publicKeyPem, privateKey } = generateKeyPair();

    await withTempHome(async (kbHome) => {
      seedActiveRelease(kbHome, '1.2.0');
      const opts = { home: kbHome, trustedPubkeys: [publicKeyPem], now: NOW_ISO };
      const downgrade = buildSignedRelease({ version: '1.1.0', privateKey });

      // Stateless verification trusts the caller-supplied floor; applySignedUpdate must not
      assert.equal(
        verifyReleaseManifest(downgrade.manifest, downgrade.signature, {
          trustedPubkeys: [publicKeyPem],
          currentVersion: '1.0.0',
          now: NOW_ISO,
        }).ok,
        true
      );
      assert.throws(
        () =>
          applySignedUpdate(downgrade.manifest, downgrade.signature, downgrade.bundle, {
            ...opts,
            currentVersion: '1.0.0',
          }),
        { code: 'KB_UPDATER_DOWNGRADE_REJECTED', message: /from '1\.2\.0' to '1\.1\.0'/ }
      );
      assertNoReleaseArtifacts(kbHome, '1.1.0');
      assert.equal(readReleasePointer({ home: kbHome, verifyReleaseDir: true }).version, '1.2.0');

      // Equal to the active pointer is still a same-version re-application
      const equal = buildSignedRelease({ version: '1.2.0', privateKey });
      assert.throws(
        () =>
          applySignedUpdate(equal.manifest, equal.signature, equal.bundle, {
            ...opts,
            currentVersion: '1.0.0',
          }),
        { code: 'KB_UPDATER_SAME_VERSION_REJECTED' }
      );

      // A forward-revert must be strictly higher than the active pointer, not than the stale opt
      const forwardRevert = buildSignedRelease({
        version: '1.2.0',
        privateKey,
        extras: { forwardRevert: true, revertsTo: '1.1.0' },
      });
      assert.throws(
        () =>
          applySignedUpdate(forwardRevert.manifest, forwardRevert.signature, forwardRevert.bundle, {
            ...opts,
            currentVersion: '1.0.0',
          }),
        { code: 'KB_UPDATER_DOWNGRADE_REJECTED', message: /strictly higher version than current '1\.2\.0'/ }
      );

      // null / undefined opts.currentVersion defer to the active pointer instead of removing the floor
      for (const currentVersion of [null, undefined]) {
        assert.throws(
          () =>
            applySignedUpdate(downgrade.manifest, downgrade.signature, downgrade.bundle, {
              ...opts,
              currentVersion,
            }),
          { code: 'KB_UPDATER_DOWNGRADE_REJECTED', message: /from '1\.2\.0'/ }
        );
      }
      assertNoReleaseArtifacts(kbHome, '1.1.0');

      // A legitimate upgrade records the version that was really installed as previousVersion
      const upgrade = buildSignedRelease({ version: '1.3.0', privateKey });
      const result = applySignedUpdate(upgrade.manifest, upgrade.signature, upgrade.bundle, {
        ...opts,
        currentVersion: '1.0.0',
      });
      assert.equal(result.previousVersion, '1.2.0');
      const pointer = readReleasePointer({ home: kbHome, verifyReleaseDir: true });
      assert.equal(pointer.version, '1.3.0');
      assert.equal(pointer.previousVersion, '1.2.0');
    });

    // The caller-supplied floor still wins when it is the higher of the two
    await withTempHome(async (kbHome) => {
      seedActiveRelease(kbHome, '1.2.0');
      const opts = { home: kbHome, trustedPubkeys: [publicKeyPem], now: NOW_ISO };
      const belowOpt = buildSignedRelease({ version: '1.4.0', privateKey });
      assert.throws(
        () =>
          applySignedUpdate(belowOpt.manifest, belowOpt.signature, belowOpt.bundle, {
            ...opts,
            currentVersion: '1.5.0',
          }),
        { code: 'KB_UPDATER_DOWNGRADE_REJECTED', message: /from '1\.5\.0' to '1\.4\.0'/ }
      );
      assertNoReleaseArtifacts(kbHome, '1.4.0');

      const aboveOpt = buildSignedRelease({ version: '1.6.0', privateKey });
      const result = applySignedUpdate(aboveOpt.manifest, aboveOpt.signature, aboveOpt.bundle, {
        ...opts,
        currentVersion: '1.5.0',
      });
      assert.equal(result.previousVersion, '1.5.0');
    });
  });
});
