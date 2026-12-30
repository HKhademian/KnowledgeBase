import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { tlsOptions } from '../core/constants.mjs';

const PEM_CERT_BLOCK_RE =
  /-----BEGIN CERTIFICATE-----([A-Za-z0-9+/= \t\r\n]+)-----END CERTIFICATE-----/g;
const PEM_CERT_BEGIN_RE = /-----BEGIN CERTIFICATE-----/g;
const PEM_CERT_END_RE = /-----END CERTIFICATE-----/g;
const PEM_PRIVATE_KEY_RE = new RegExp(
  '-----' +
    'BEGIN' +
    '\\s+(?:[A-Z0-9 ]+\\s+)?' +
    'PRIVATE' +
    '\\s+' +
    'KEY' +
    '(?:\\s+[A-Z0-9 ]+)?' +
    '-----'
);

export class CaTrustError extends Error {
  constructor(message, { code = 'KB_CA_TRUST_ERROR', cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'CaTrustError';
    this.code = code;
  }
}

export function verifyCaBundleFile(caPath, opts = {}) {
  if (typeof caPath !== 'string' || caPath.trim().length === 0 || caPath.includes('\0')) {
    throw new CaTrustError('CA bundle path must be a non-empty string without null bytes', {
      code: 'KB_CA_INVALID_PATH',
    });
  }

  const resolved = path.resolve(caPath.trim());
  let stat;
  try {
    stat = fs.lstatSync(resolved);
  } catch (err) {
    throw new CaTrustError(`CA bundle file does not exist or cannot be inspected: ${err.message}`, {
      code: 'KB_CA_NOT_FOUND',
      cause: err,
    });
  }

  if (stat.isSymbolicLink()) {
    throw new CaTrustError('CA bundle path must not be a symbolic link', {
      code: 'KB_CA_SYMLINK_FORBIDDEN',
    });
  }
  if (!stat.isFile()) {
    throw new CaTrustError('CA bundle path must be a regular file', {
      code: 'KB_CA_NOT_FILE',
    });
  }

  const rawBuf = fs.readFileSync(resolved);
  if (rawBuf.length === 0) {
    throw new CaTrustError('CA bundle file is empty', {
      code: 'KB_CA_EMPTY',
    });
  }

  const text = rawBuf.toString('utf8');
  if (PEM_PRIVATE_KEY_RE.test(text)) {
    throw new CaTrustError('CA bundle must not contain private key material', {
      code: 'KB_CA_PRIVATE_KEY_FORBIDDEN',
    });
  }

  PEM_CERT_BEGIN_RE.lastIndex = 0;
  PEM_CERT_END_RE.lastIndex = 0;
  const beginCount = [...text.matchAll(PEM_CERT_BEGIN_RE)].length;
  const endCount = [...text.matchAll(PEM_CERT_END_RE)].length;
  if (beginCount === 0 || beginCount !== endCount) {
    throw new CaTrustError(
      `CA bundle PEM marker mismatch (BEGIN=${beginCount}, END=${endCount})`,
      { code: 'KB_CA_INVALID_PEM' }
    );
  }

  const blocks = [];
  PEM_CERT_BLOCK_RE.lastIndex = 0;
  let match;
  while ((match = PEM_CERT_BLOCK_RE.exec(text)) !== null) {
    const body = match[1].replace(/[ \t]/g, '').trim();
    blocks.push(`-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----`);
  }

  if (blocks.length === 0 || blocks.length !== beginCount || blocks.length !== endCount) {
    throw new CaTrustError(
      `CA bundle contains ${beginCount} BEGIN marker(s) but only ${blocks.length} complete parsed CERTIFICATE block(s)`,
      { code: 'KB_CA_INVALID_PEM' }
    );
  }

  const nowMs = opts.nowMs ?? Date.now();
  const certificates = [];
  let expiredCount = 0;
  let notYetValidCount = 0;

  for (let i = 0; i < blocks.length; i += 1) {
    let x509;
    try {
      x509 = new crypto.X509Certificate(blocks[i]);
    } catch (err) {
      throw new CaTrustError(`Invalid X.509 certificate at index ${i}: ${err.message}`, {
        code: 'KB_CA_INVALID_X509',
        cause: err,
      });
    }

    const validFromMs = Date.parse(x509.validFrom);
    const validToMs = Date.parse(x509.validTo);
    const expired = Number.isFinite(validToMs) && nowMs > validToMs;
    const notYetValid = Number.isFinite(validFromMs) && nowMs < validFromMs;
    if (expired) expiredCount += 1;
    if (notYetValid) notYetValidCount += 1;

    certificates.push({
      subject: x509.subject,
      issuer: x509.issuer,
      validFrom: x509.validFrom,
      validTo: x509.validTo,
      fingerprint256: x509.fingerprint256,
      expired,
      notYetValid,
    });
  }

  const sha256 = crypto.createHash('sha256').update(rawBuf).digest('hex');

  return {
    ok: true,
    path: resolved,
    certCount: certificates.length,
    expiredCount,
    notYetValidCount,
    sha256,
    certificates,
  };
}

export function resolveCaBundle(opts = {}) {
  if (opts.rejectUnauthorized !== undefined && opts.rejectUnauthorized !== true) {
    throw new CaTrustError(
      'Disabling TLS certificate verification (rejectUnauthorized: false) is strictly prohibited',
      { code: 'KB_CA_INSECURE_TLS' }
    );
  }

  const env = opts.env ?? process.env;
  const rawCaPath =
    opts.caFile !== undefined && opts.caFile !== null && opts.caFile !== ''
      ? opts.caFile
      : env?.NODE_EXTRA_CA_CERTS && env.NODE_EXTRA_CA_CERTS !== ''
        ? env.NODE_EXTRA_CA_CERTS
        : env?.GIT_SSL_CAINFO && env.GIT_SSL_CAINFO !== ''
          ? env.GIT_SSL_CAINFO
          : null;

  if (!rawCaPath) {
    return {
      configured: false,
      caFile: null,
      tls: tlsOptions({ env: {}, rejectUnauthorized: true }),
      verification: null,
    };
  }

  const verification = verifyCaBundleFile(rawCaPath, { nowMs: opts.nowMs });
  const tls = tlsOptions({
    caFile: verification.path,
    includeSystemRoots: opts.includeSystemRoots,
    rejectUnauthorized: true,
  });

  return {
    configured: true,
    caFile: verification.path,
    tls,
    verification,
  };
}

export function buildGitCaEnv(opts = {}) {
  const resolved = resolveCaBundle(opts);
  if (!resolved.configured || !resolved.caFile) {
    return {};
  }
  return {
    NODE_EXTRA_CA_CERTS: resolved.caFile,
    GIT_SSL_CAINFO: resolved.caFile,
  };
}
