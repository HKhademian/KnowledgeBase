import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import {
  PINNED_RELEASE_PUBKEYS,
  canonicalManifestPayload,
  verifyReleaseManifest,
} from '../../src/updater/ed25519-updater.mjs';
import { buildReleaseBundle } from '../../src/updater/release-bundle.mjs';
import {
  assertKeyReferenceOnly,
  signRelease,
} from '../../scripts/release/sign-release.mjs';

const NOW_ISO = '2026-06-01T12:00:00Z';
const FUTURE_EXPIRES_ISO = '2030-01-01T00:00:00Z';
const PAST_EXPIRES_ISO = '2025-01-01T00:00:00Z';

function makeTestEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
    signPayload(payload) {
      return crypto.sign(null, payload, privateKey).toString('base64');
    },
  };
}

function makeFakePemHeader() {
  return ['-----BE', 'GIN PRI', 'VATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAA==\n-----END PRI', 'VATE KEY-----'].join('');
}

describe('PA-074 Ed25519 release signing and provenance attestation', () => {
  it('signs canonicalManifestPayload via external ed25519 KMS/OIDC signer and verifies via verifyReleaseManifest', async () => {
    const kp = makeTestEd25519Keypair();
    const built = buildReleaseBundle({
      version: '2.1.0',
      expiresAt: FUTURE_EXPIRES_ISO,
      publishedAt: NOW_ISO,
      channel: 'stable',
      files: {
        'bin/kb.mjs': '// kb 2.1.0\n',
        'src/index.mjs': 'export const version = "2.1.0";\n',
      },
    });

    let signedPayload = null;
    const result = await signRelease({
      manifest: built.manifest,
      signingKeyRef: 'kms://release-signing/kb-ed25519-prod',
      trustedPubkeys: [kp.publicKeyPem],
      now: NOW_ISO,
      currentVersion: '2.0.0',
      provenance: {
        workflow: 'Release',
        ref: 'refs/tags/v2.1.0',
        commitSha: 'a'.repeat(40),
      },
      signer: async (payload, meta) => {
        signedPayload = payload;
        assert.equal(meta.algorithm, 'ed25519');
        assert.equal(meta.signingKeyRef, 'kms://release-signing/kb-ed25519-prod');
        return kp.signPayload(payload);
      },
    });

    assert.equal(result.ok, true);
    assert.equal(Buffer.compare(signedPayload, canonicalManifestPayload(built.manifest)), 0);
    assert.equal(result.attestation.predicateType, 'https://slsa.dev/provenance/v1');
    assert.equal(result.attestation.verified, true);
    assert.equal(result.attestation.subject[0].digest.sha256, built.sha256);

    const directVerify = verifyReleaseManifest(built.manifest, result.signatureBase64, {
      trustedPubkeys: [kp.publicKeyPem],
      now: NOW_ISO,
      currentVersion: '2.0.0',
    });
    assert.equal(directVerify.ok, true);
  });

  it('rejects raw key material in signingKeyRef, options, and environment with KB_RELEASE_KEY_MATERIAL_REJECTED', async () => {
    const fakePem = makeFakePemHeader();

    assert.throws(() => assertKeyReferenceOnly(fakePem, {}), {
      code: 'KB_RELEASE_KEY_MATERIAL_REJECTED',
    });

    assert.throws(() => assertKeyReferenceOnly('a'.repeat(64), {}), {
      code: 'KB_RELEASE_KEY_MATERIAL_REJECTED',
    });

    assert.throws(
      () =>
        assertKeyReferenceOnly('kms://release/key-1', {
          KB_RELEASE_PRIVATE_KEY: fakePem,
        }),
      { code: 'KB_RELEASE_KEY_MATERIAL_REJECTED' }
    );

    const built = buildReleaseBundle({
      version: '2.2.0',
      expiresAt: FUTURE_EXPIRES_ISO,
      files: { 'bin/kb.mjs': '// test\n' },
    });

    await assert.rejects(
      () =>
        signRelease({
          manifest: built.manifest,
          signingKeyRef: 'oidc://github/release-signer',
          privateKey: fakePem,
        }),
      { code: 'KB_RELEASE_KEY_MATERIAL_REJECTED' }
    );
  });

  it('rejects expired manifests, downgrade attempts, and untrusted pinned key mismatches', async () => {
    const kp = makeTestEd25519Keypair();

    const expiredBuilt = buildReleaseBundle({
      version: '2.3.0',
      expiresAt: PAST_EXPIRES_ISO,
      files: { 'bin/kb.mjs': '// expired\n' },
    });

    await assert.rejects(
      () =>
        signRelease({
          manifest: expiredBuilt.manifest,
          signingKeyRef: 'hsm://slot-0/ed25519-release',
          trustedPubkeys: [kp.publicKeyPem],
          now: NOW_ISO,
          signer: (payload) => kp.signPayload(payload),
        }),
      { code: 'KB_UPDATER_MANIFEST_EXPIRED' }
    );

    const downgradeBuilt = buildReleaseBundle({
      version: '1.9.0',
      expiresAt: FUTURE_EXPIRES_ISO,
      files: { 'bin/kb.mjs': '// downgrade\n' },
    });

    await assert.rejects(
      () =>
        signRelease({
          manifest: downgradeBuilt.manifest,
          signingKeyRef: 'kms://release/key-1',
          trustedPubkeys: [kp.publicKeyPem],
          now: NOW_ISO,
          currentVersion: '2.0.0',
          signer: (payload) => kp.signPayload(payload),
        }),
      { code: 'KB_UPDATER_DOWNGRADE_REJECTED' }
    );

    // Signing with a test key must fail verification against PINNED_RELEASE_PUBKEYS
    assert.ok(PINNED_RELEASE_PUBKEYS.length >= 1);
    await assert.rejects(
      () =>
        signRelease({
          manifest: downgradeBuilt.manifest,
          signingKeyRef: 'kms://release/key-1',
          now: NOW_ISO,
          signer: (payload) => kp.signPayload(payload),
        }),
      { code: 'KB_UPDATER_BAD_SIGNATURE' }
    );
  });

  it('writes detached signature and provenance attestation files with zero key material', async () => {
    const kp = makeTestEd25519Keypair();
    const built = buildReleaseBundle({
      version: '2.4.0',
      expiresAt: FUTURE_EXPIRES_ISO,
      files: { 'bin/kb.mjs': '// ok\n' },
    });

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-sign-release-'));
    try {
      const sigOut = path.join(tmpDir, 'release-2.4.0.sig');
      const attOut = path.join(tmpDir, 'release-2.4.0.attestation.json');
      const res = await signRelease({
        manifest: built.manifest,
        signingKeyRef: 'oidc://sigstore/release-key',
        trustedPubkeys: [kp.publicKeyPem],
        now: NOW_ISO,
        signatureOutPath: sigOut,
        attestationOutPath: attOut,
        signer: (payload) => kp.signPayload(payload),
      });

      assert.equal(res.ok, true);
      const writtenSig = fs.readFileSync(sigOut, 'utf8').trim();
      assert.equal(writtenSig, res.signatureBase64);
      const writtenAtt = JSON.parse(fs.readFileSync(attOut, 'utf8'));
      assert.equal(writtenAtt.signingKeyRef, 'oidc://sigstore/release-key');
      assert.equal(writtenAtt.verified, true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
