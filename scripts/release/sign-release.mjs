#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  PINNED_RELEASE_PUBKEYS,
  canonicalManifestPayload,
  verifyReleaseManifest,
} from '../../src/updater/ed25519-updater.mjs';

const ALLOWED_KEY_REF_RE =
  /^(?:kms|hsm|gcpkms|awskms|azurekms|oidc|vault|sigstore):\/\/[A-Za-z0-9._:/@-]{3,256}$|^pkcs11:[A-Za-z0-9._;=%:/-]{3,256}$/;

// Split fragments avoid embedding raw PEM header literals in source.
const PEM_KEY_MATERIAL_RE = new RegExp(
  [
    '-----',
    'BE',
    'GIN\\s+(?:[A-Z0-9 ]+\\s+)?(?:PRI',
    'VATE|EC\\s+PRI',
    'VATE|OPENSSH\\s+PRI',
    'VATE|RSA\\s+PRI',
    'VATE)\\s+KEY',
  ].join(''),
  'i'
);

const RAW_HEX_KEY_RE = /^(?:0x)?[0-9a-f]{64,128}$/i;
const FORBIDDEN_ENV_KEY_NAMES = Object.freeze([
  'KB_RELEASE_PRIVATE_KEY',
  'KB_RELEASE_SIGNING_KEY_PEM',
  'RELEASE_PRIVATE_KEY',
  'ED25519_PRIVATE_KEY',
]);

export class ReleaseSigningError extends Error {
  constructor(message, { code = 'KB_RELEASE_SIGNING_ERROR', cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'ReleaseSigningError';
    this.code = code;
  }
}

function containsRawKeyMaterial(value) {
  if (typeof value !== 'string') return false;
  if (PEM_KEY_MATERIAL_RE.test(value)) return true;
  const trimmed = value.trim();
  if (trimmed.includes('\n') && /KEY/i.test(trimmed)) return true;
  if (RAW_HEX_KEY_RE.test(trimmed)) return true;
  return false;
}

export function assertKeyReferenceOnly(signingKeyRef, env = process.env) {
  if (env && typeof env === 'object') {
    for (const forbidden of FORBIDDEN_ENV_KEY_NAMES) {
      if (typeof env[forbidden] === 'string' && env[forbidden].trim().length > 0) {
        throw new ReleaseSigningError(
          `Raw signing key environment variable '${forbidden}' is prohibited; use KB_RELEASE_KEY_REF with an HSM/KMS/OIDC reference`,
          { code: 'KB_RELEASE_KEY_MATERIAL_REJECTED' }
        );
      }
    }
  }

  const resolvedRef =
    typeof signingKeyRef === 'string' && signingKeyRef.length > 0
      ? signingKeyRef
      : typeof env?.KB_RELEASE_KEY_REF === 'string'
        ? env.KB_RELEASE_KEY_REF
        : '';

  if (containsRawKeyMaterial(resolvedRef)) {
    throw new ReleaseSigningError(
      'Raw signing key material is rejected; supply an HSM/KMS/OIDC key reference only',
      { code: 'KB_RELEASE_KEY_MATERIAL_REJECTED' }
    );
  }

  const trimmed = resolvedRef.trim();
  if (trimmed.length === 0 || !ALLOWED_KEY_REF_RE.test(trimmed)) {
    throw new ReleaseSigningError(
      'signingKeyRef must be a valid HSM/KMS/OIDC key reference (e.g. kms://..., hsm://..., oidc://..., pkcs11:...)',
      { code: 'KB_RELEASE_KEY_MATERIAL_REJECTED' }
    );
  }

  return trimmed;
}

function normalizeSignatureBase64(sig) {
  let base64Str;
  if (Buffer.isBuffer(sig)) {
    base64Str = sig.toString('base64');
  } else if (sig instanceof Uint8Array) {
    base64Str = Buffer.from(sig.buffer, sig.byteOffset, sig.byteLength).toString('base64');
  } else if (typeof sig === 'string') {
    base64Str = sig.trim();
  } else {
    throw new ReleaseSigningError('Detached Ed25519 signature must be a base64 string or Buffer', {
      code: 'KB_RELEASE_SIGNATURE_INVALID',
    });
  }

  if (containsRawKeyMaterial(base64Str)) {
    throw new ReleaseSigningError('Signature payload must never contain raw key material', {
      code: 'KB_RELEASE_KEY_MATERIAL_REJECTED',
    });
  }
  return base64Str;
}

export async function signRelease(options = {}) {
  if (!options || typeof options !== 'object') {
    throw new ReleaseSigningError('signRelease options must be an object', {
      code: 'KB_RELEASE_SIGNING_ERROR',
    });
  }

  if (
    options.privateKey !== undefined ||
    options.secretKey !== undefined ||
    options.privateKeyPem !== undefined ||
    options.keyMaterial !== undefined
  ) {
    throw new ReleaseSigningError(
      'Direct private key material is prohibited; pass a signingKeyRef and an external HSM/KMS/OIDC signer',
      { code: 'KB_RELEASE_KEY_MATERIAL_REJECTED' }
    );
  }

  const env = options.env ?? process.env;
  const signingKeyRef = assertKeyReferenceOnly(options.signingKeyRef, env);

  const manifest = options.manifest;
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    throw new ReleaseSigningError('manifest object is required for signRelease', {
      code: 'KB_RELEASE_SIGNING_ERROR',
    });
  }

  const payload = canonicalManifestPayload(manifest);

  let rawSignature;
  if (typeof options.signer === 'function') {
    rawSignature = await options.signer(payload, {
      signingKeyRef,
      algorithm: 'ed25519',
      version: manifest.version,
      sha256: manifest.sha256,
    });
  } else if (options.signatureBase64 !== undefined) {
    rawSignature = options.signatureBase64;
  } else {
    throw new ReleaseSigningError(
      'Either an external HSM/KMS/OIDC signer function or a detached signatureBase64 is required',
      { code: 'KB_RELEASE_SIGNING_ERROR' }
    );
  }

  const signatureBase64 = normalizeSignatureBase64(rawSignature);
  const trustedPubkeys =
    options.trustedPubkeys !== undefined ? options.trustedPubkeys : PINNED_RELEASE_PUBKEYS;

  const verification = verifyReleaseManifest(manifest, signatureBase64, {
    trustedPubkeys,
    now: options.now,
    currentVersion: options.currentVersion,
  });

  const provenance = options.provenance ?? {};
  const attestation = Object.freeze({
    predicateType: 'https://slsa.dev/provenance/v1',
    subject: Object.freeze([
      Object.freeze({
        name: `release-${manifest.version}.bundle.json`,
        digest: Object.freeze({ sha256: manifest.sha256 }),
      }),
    ]),
    algorithm: 'ed25519',
    signingKeyRef,
    matchedKeyIndex: verification.matchedKeyIndex,
    verified: true,
    ...(provenance.workflow ? { workflow: String(provenance.workflow) } : {}),
    ...(provenance.ref ? { ref: String(provenance.ref) } : {}),
    ...(provenance.commitSha ? { commitSha: String(provenance.commitSha) } : {}),
  });

  if (options.signatureOutPath) {
    fs.mkdirSync(path.dirname(path.resolve(options.signatureOutPath)), { recursive: true });
    fs.writeFileSync(path.resolve(options.signatureOutPath), `${signatureBase64}\n`, 'utf8');
  }

  if (options.attestationOutPath) {
    fs.mkdirSync(path.dirname(path.resolve(options.attestationOutPath)), { recursive: true });
    fs.writeFileSync(
      path.resolve(options.attestationOutPath),
      `${JSON.stringify(attestation, null, 2)}\n`,
      'utf8'
    );
  }

  return {
    ok: true,
    version: verification.version,
    sha256: verification.sha256,
    signatureBase64,
    signingKeyRef,
    verification,
    attestation,
  };
}

function parseArgs(argv) {
  const args = {
    manifestPath: undefined,
    signaturePath: undefined,
    signatureBase64: undefined,
    signingKeyRef: undefined,
    signatureOutPath: undefined,
    attestationOutPath: undefined,
    currentVersion: undefined,
    now: undefined,
    json: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--manifest' && i + 1 < argv.length) {
      args.manifestPath = argv[++i];
    } else if (token === '--signature-file' && i + 1 < argv.length) {
      args.signaturePath = argv[++i];
    } else if (token === '--signature' && i + 1 < argv.length) {
      args.signatureBase64 = argv[++i];
    } else if (token === '--key-ref' && i + 1 < argv.length) {
      args.signingKeyRef = argv[++i];
    } else if (token === '--signature-out' && i + 1 < argv.length) {
      args.signatureOutPath = argv[++i];
    } else if (token === '--attestation-out' && i + 1 < argv.length) {
      args.attestationOutPath = argv[++i];
    } else if (token === '--current-version' && i + 1 < argv.length) {
      args.currentVersion = argv[++i];
    } else if (token === '--now' && i + 1 < argv.length) {
      args.now = argv[++i];
    } else if (token === '--json') {
      args.json = true;
    } else if (token === '--help' || token === '-h') {
      args.help = true;
    } else {
      throw new ReleaseSigningError(`Unknown argument: ${token}`);
    }
  }
  return args;
}

const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  try {
    const args = parseArgs(process.argv.slice(2));
    if (args.help) {
      process.stdout.write(
        'Usage: node scripts/release/sign-release.mjs --manifest <file> (--signature <base64> | --signature-file <file>) --key-ref <kms|hsm|oidc ref> [--attestation-out <file>] [--current-version <semver>] [--json]\n'
      );
      process.exit(0);
    }
    if (!args.manifestPath) {
      throw new ReleaseSigningError('--manifest <file> is required');
    }
    const manifest = JSON.parse(fs.readFileSync(path.resolve(args.manifestPath), 'utf8'));
    const signatureBase64 = args.signaturePath
      ? fs.readFileSync(path.resolve(args.signaturePath), 'utf8').trim()
      : args.signatureBase64;

    const result = await signRelease({
      manifest,
      signatureBase64,
      signingKeyRef: args.signingKeyRef,
      signatureOutPath: args.signatureOutPath,
      attestationOutPath: args.attestationOutPath,
      currentVersion: args.currentVersion,
      now: args.now,
      provenance: {
        workflow: process.env.GITHUB_WORKFLOW,
        ref: process.env.GITHUB_REF,
        commitSha: process.env.GITHUB_SHA,
      },
    });

    if (args.json) {
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    } else {
      process.stdout.write(
        `Verified Ed25519 release ${result.version} (sha256=${result.sha256}, keyRef=${result.signingKeyRef})\n`
      );
    }
  } catch (err) {
    process.stderr.write(`release:sign failed [${err.code ?? 'ERR'}]: ${err.message}\n`);
    process.exit(1);
  }
}
