import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { resolveKbHome } from '../core/constants.mjs';
import {
  activateReleasePointer,
  assertSafeVersionSegment,
  readReleasePointer,
} from './release-pointer.mjs';

export const PINNED_RELEASE_PUBKEYS = Object.freeze([
  [
    '-----BEGIN PUBLIC KEY-----',
    'MCowBQYDK2VwAyEA43nPNkG8RkHVZ/wxgm5jeya7OvDecZnekZU1Io7NNkU=',
    '-----END PUBLIC KEY-----',
  ].join('\n'),
]);

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const ISO_DATETIME_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(Z|([+-])(\d{2}):(\d{2}))$/;
const SEMVER_RE =
  /^(?:v)?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;
const NUMERIC_ID_RE = /^(0|[1-9]\d*)$/;

const ALLOWED_MANIFEST_KEYS = new Set([
  'schemaVersion',
  'version',
  'sha256',
  'expiresAt',
  'publishedAt',
  'releasedAt',
  'channel',
  'forwardRevert',
  'revertsTo',
  'notes',
  'files',
  'entries',
]);

const DEFAULT_MAX_BUNDLE_BYTES = 128 * 1024 * 1024;
const MAX_CANONICAL_DEPTH = 64;
const S_IFMT = 0o170000;
const S_IFLNK = 0o120000;
const S_IFREG = 0o100000;

export class UpdaterError extends Error {
  constructor(message, { code = 'KB_UPDATER_ERROR', cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'UpdaterError';
    this.code = code;
  }
}

function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function assertNoPrototypeKeys(value, pointer = '$') {
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertNoPrototypeKeys(value[i], `${pointer}[${i}]`);
    }
    return;
  }
  if (typeof value === 'object' && value !== null) {
    if (Object.prototype.hasOwnProperty.call(value, '__proto__')) {
      throw new UpdaterError(`Prohibited '__proto__' property at ${pointer}`, {
        code: 'KB_UPDATER_PROTOTYPE_KEY',
      });
    }
    for (const key of Object.keys(value)) {
      assertNoPrototypeKeys(value[key], `${pointer}.${key}`);
    }
  }
}

function sha256HexBuffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function timingSafeHexEqual(hexA, hexB) {
  if (typeof hexA !== 'string' || typeof hexB !== 'string') return false;
  if (!SHA256_HEX_RE.test(hexA) || !SHA256_HEX_RE.test(hexB)) return false;
  const bufA = Buffer.from(hexA, 'hex');
  const bufB = Buffer.from(hexB, 'hex');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function parseSemver(version) {
  if (typeof version !== 'string' || version.length === 0 || version.length > 64) {
    throw new UpdaterError(`Invalid SemVer string: '${String(version)}'`, {
      code: 'KB_UPDATER_INVALID_VERSION',
    });
  }
  if (version.includes('\0') || version.includes('/') || version.includes('\\')) {
    throw new UpdaterError(`Unsafe characters in version '${version}'`, {
      code: 'KB_UPDATER_INVALID_VERSION',
    });
  }

  const match = SEMVER_RE.exec(version);
  if (!match) {
    throw new UpdaterError(`Malformed SemVer version '${version}'`, {
      code: 'KB_UPDATER_INVALID_VERSION',
    });
  }

  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  if (
    !Number.isSafeInteger(major) ||
    !Number.isSafeInteger(minor) ||
    !Number.isSafeInteger(patch)
  ) {
    throw new UpdaterError(`SemVer numeric component out of range in '${version}'`, {
      code: 'KB_UPDATER_INVALID_VERSION',
    });
  }

  const prerelease = match[4] ? match[4].split('.') : [];
  for (const ident of prerelease) {
    if (/^\d+$/.test(ident) && !NUMERIC_ID_RE.test(ident)) {
      throw new UpdaterError(`Leading zero in numeric prerelease identifier '${version}'`, {
        code: 'KB_UPDATER_INVALID_VERSION',
      });
    }
  }

  return {
    major,
    minor,
    patch,
    prerelease,
    build: match[5] ? match[5].split('.') : [],
  };
}

export function compareSemver(a, b) {
  const va = parseSemver(a);
  const vb = parseSemver(b);

  if (va.major !== vb.major) return va.major > vb.major ? 1 : -1;
  if (va.minor !== vb.minor) return va.minor > vb.minor ? 1 : -1;
  if (va.patch !== vb.patch) return va.patch > vb.patch ? 1 : -1;

  if (va.prerelease.length === 0 && vb.prerelease.length === 0) return 0;
  if (va.prerelease.length === 0) return 1;
  if (vb.prerelease.length === 0) return -1;

  const len = Math.min(va.prerelease.length, vb.prerelease.length);
  for (let i = 0; i < len; i += 1) {
    const idA = va.prerelease[i];
    const idB = vb.prerelease[i];
    if (idA === idB) continue;

    const numA = NUMERIC_ID_RE.test(idA);
    const numB = NUMERIC_ID_RE.test(idB);
    if (numA && numB) {
      const nA = BigInt(idA);
      const nB = BigInt(idB);
      return nA > nB ? 1 : -1;
    }
    if (numA && !numB) return -1;
    if (!numA && numB) return 1;
    return idA > idB ? 1 : -1;
  }

  if (va.prerelease.length === vb.prerelease.length) return 0;
  return va.prerelease.length > vb.prerelease.length ? 1 : -1;
}

function canonicalizeJsonNode(value, seen, depth = 0) {
  if (depth > MAX_CANONICAL_DEPTH) {
    throw new UpdaterError('Maximum manifest nesting depth exceeded', {
      code: 'KB_UPDATER_INVALID_MANIFEST',
    });
  }
  if (value === null) {
    return 'null';
  }
  if (typeof value === 'boolean') {
    return value ? 'true' : 'false';
  }
  if (typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new UpdaterError('Non-finite numbers are prohibited in release manifests', {
        code: 'KB_UPDATER_INVALID_MANIFEST',
      });
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (
    value === undefined ||
    typeof value === 'bigint' ||
    typeof value === 'function' ||
    typeof value === 'symbol'
  ) {
    throw new UpdaterError(`Unsupported value type '${typeof value}' in release manifest`, {
      code: 'KB_UPDATER_INVALID_MANIFEST',
    });
  }

  if (seen.has(value)) {
    throw new UpdaterError('Circular reference detected in release manifest', {
      code: 'KB_UPDATER_INVALID_MANIFEST',
    });
  }

  if (Array.isArray(value)) {
    seen.add(value);
    try {
      const items = value.map((item) =>
        item === undefined ? 'null' : canonicalizeJsonNode(item, seen, depth + 1)
      );
      return `[${items.join(',')}]`;
    } finally {
      seen.delete(value);
    }
  }

  if (!isPlainObject(value)) {
    throw new UpdaterError('Non-plain object encountered in release manifest', {
      code: 'KB_UPDATER_INVALID_MANIFEST',
    });
  }
  if (Object.prototype.hasOwnProperty.call(value, '__proto__')) {
    throw new UpdaterError("Prohibited '__proto__' key in release manifest", {
      code: 'KB_UPDATER_PROTOTYPE_KEY',
    });
  }

  seen.add(value);
  try {
    const keys = Object.keys(value).sort((k1, k2) => (k1 < k2 ? -1 : k1 > k2 ? 1 : 0));
    const pairs = [];
    for (const key of keys) {
      const child = value[key];
      if (child === undefined) continue;
      pairs.push(`${JSON.stringify(key)}:${canonicalizeJsonNode(child, seen, depth + 1)}`);
    }
    return `{${pairs.join(',')}}`;
  } finally {
    seen.delete(value);
  }
}

export function canonicalManifestPayload(manifest) {
  if (!isPlainObject(manifest)) {
    throw new UpdaterError('Release manifest must be a plain object', {
      code: 'KB_UPDATER_INVALID_MANIFEST',
    });
  }
  assertNoPrototypeKeys(manifest);
  const canonicalJson = canonicalizeJsonNode(manifest, new Set(), 0);
  return Buffer.from(canonicalJson, 'utf8');
}

function parseValidIsoTimestampMs(value, fieldName) {
  if (typeof value !== 'string' || !ISO_DATETIME_RE.test(value)) {
    throw new UpdaterError(`Manifest '${fieldName}' must be a valid ISO-8601 date-time string`, {
      code: 'KB_UPDATER_INVALID_EXPIRY',
    });
  }
  const match = ISO_DATETIME_RE.exec(value);
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);

  if (
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > 31 ||
    hour > 23 ||
    minute > 59 ||
    second > 59
  ) {
    throw new UpdaterError(`Manifest '${fieldName}' contains out-of-range calendar fields`, {
      code: 'KB_UPDATER_INVALID_EXPIRY',
    });
  }

  const checkDate = new Date(0);
  checkDate.setUTCFullYear(year, month - 1, day);
  checkDate.setUTCHours(hour, minute, second, 0);
  if (
    checkDate.getUTCFullYear() !== year ||
    checkDate.getUTCMonth() !== month - 1 ||
    checkDate.getUTCDate() !== day
  ) {
    throw new UpdaterError(`Manifest '${fieldName}' represents an invalid calendar date`, {
      code: 'KB_UPDATER_INVALID_EXPIRY',
    });
  }

  const ms = Date.parse(value);
  if (Number.isNaN(ms)) {
    throw new UpdaterError(`Manifest '${fieldName}' could not be parsed as date-time`, {
      code: 'KB_UPDATER_INVALID_EXPIRY',
    });
  }
  return ms;
}

function resolveNowMs(nowOption) {
  if (nowOption === undefined || nowOption === null) {
    return Date.now();
  }
  if (typeof nowOption === 'function') {
    return resolveNowMs(nowOption());
  }
  if (nowOption instanceof Date) {
    const t = nowOption.getTime();
    if (Number.isNaN(t)) {
      throw new UpdaterError('Invalid Date instance passed to opts.now', {
        code: 'KB_UPDATER_INVALID_CLOCK',
      });
    }
    return t;
  }
  if (typeof nowOption === 'number' && Number.isFinite(nowOption)) {
    return nowOption;
  }
  if (typeof nowOption === 'string') {
    return parseValidIsoTimestampMs(nowOption, 'opts.now');
  }
  throw new UpdaterError('opts.now must be a timestamp number, ISO string, Date, or function', {
    code: 'KB_UPDATER_INVALID_CLOCK',
  });
}

export function assertSafeBundleEntryPath(entryPath) {
  if (typeof entryPath !== 'string' || entryPath.length === 0 || entryPath.length > 1024) {
    throw new UpdaterError('Bundle entry path must be a non-empty string (<= 1024 chars)', {
      code: 'KB_UPDATER_UNSAFE_PATH',
    });
  }
  if (
    entryPath.includes('\0') ||
    entryPath.startsWith('/') ||
    entryPath.endsWith('/') ||
    entryPath.includes('\\') ||
    entryPath.includes('//') ||
    /^[A-Za-z]:/.test(entryPath)
  ) {
    throw new UpdaterError(`Unsafe bundle entry path rejected: '${entryPath}'`, {
      code: 'KB_UPDATER_UNSAFE_PATH',
    });
  }
  const segments = entryPath.split('/');
  for (const seg of segments) {
    if (seg.length === 0 || seg === '.' || seg === '..') {
      throw new UpdaterError(`Path traversal segment rejected in bundle entry '${entryPath}'`, {
        code: 'KB_UPDATER_UNSAFE_PATH',
      });
    }
  }
  return entryPath;
}

function assertEntryNotSymlinkDescriptor(descriptor, labelPath) {
  if (!descriptor || typeof descriptor !== 'object') return;

  if (
    descriptor.symlink !== undefined ||
    descriptor.linkname !== undefined ||
    descriptor.target !== undefined ||
    descriptor.isSymbolicLink === true
  ) {
    throw new UpdaterError(`Symbolic link entry is prohibited in release bundle: '${labelPath}'`, {
      code: 'KB_UPDATER_SYMLINK_FORBIDDEN',
    });
  }
  if (descriptor.type !== undefined && descriptor.type !== 'file') {
    const code =
      descriptor.type === 'symlink' || descriptor.type === 'link'
        ? 'KB_UPDATER_SYMLINK_FORBIDDEN'
        : 'KB_UPDATER_UNSUPPORTED_ENTRY_TYPE';
    throw new UpdaterError(
      `Disallowed bundle entry type '${String(descriptor.type)}' for '${labelPath}'`,
      { code }
    );
  }
  if (descriptor.mode !== undefined) {
    if (!Number.isInteger(descriptor.mode) || descriptor.mode < 0) {
      throw new UpdaterError(`Invalid file mode on bundle entry '${labelPath}'`, {
        code: 'KB_UPDATER_INVALID_MANIFEST',
      });
    }
    const fileTypeBits = descriptor.mode & S_IFMT;
    if (fileTypeBits === S_IFLNK) {
      throw new UpdaterError(`POSIX S_IFLNK mode is prohibited on bundle entry '${labelPath}'`, {
        code: 'KB_UPDATER_SYMLINK_FORBIDDEN',
      });
    }
    if (fileTypeBits !== 0 && fileTypeBits !== S_IFREG) {
      throw new UpdaterError(`Non-regular POSIX file mode prohibited on '${labelPath}'`, {
        code: 'KB_UPDATER_UNSUPPORTED_ENTRY_TYPE',
      });
    }
  }
}

function validateManifestEntryList(list, fieldName) {
  if (!Array.isArray(list)) {
    throw new UpdaterError(`Manifest '${fieldName}' must be an array`, {
      code: 'KB_UPDATER_INVALID_MANIFEST',
    });
  }
  const seenLower = new Set();
  for (let i = 0; i < list.length; i += 1) {
    const item = list[i];
    if (typeof item === 'string') {
      assertSafeBundleEntryPath(item);
      const lower = item.toLowerCase();
      if (seenLower.has(lower)) {
        throw new UpdaterError(`Duplicate or case-colliding manifest entry '${item}'`, {
          code: 'KB_UPDATER_PATH_COLLISION',
        });
      }
      seenLower.add(lower);
      continue;
    }

    if (!isPlainObject(item)) {
      throw new UpdaterError(`Manifest '${fieldName}[${i}]' must be a string or plain object`, {
        code: 'KB_UPDATER_INVALID_MANIFEST',
      });
    }
    const entryPath = typeof item.path === 'string' ? item.path : '';
    assertEntryNotSymlinkDescriptor(item, entryPath || `${fieldName}[${i}]`);
    assertSafeBundleEntryPath(entryPath);

    if (item.sha256 !== undefined && (typeof item.sha256 !== 'string' || !SHA256_HEX_RE.test(item.sha256))) {
      throw new UpdaterError(`Invalid sha256 on manifest entry '${entryPath}'`, {
        code: 'KB_UPDATER_INVALID_SHA256',
      });
    }
    if (item.size !== undefined && (!Number.isInteger(item.size) || item.size < 0)) {
      throw new UpdaterError(`Invalid size on manifest entry '${entryPath}'`, {
        code: 'KB_UPDATER_INVALID_MANIFEST',
      });
    }

    const lower = entryPath.toLowerCase();
    if (seenLower.has(lower)) {
      throw new UpdaterError(`Duplicate or case-colliding manifest entry '${entryPath}'`, {
        code: 'KB_UPDATER_PATH_COLLISION',
      });
    }
    seenLower.add(lower);
  }
}

function resolveTrustedEd25519PublicKeys(opts = {}) {
  // Never silently fall back to PINNED_RELEASE_PUBKEYS if opts.trustedPubkeys was supplied
  const candidateList =
    opts.trustedPubkeys !== undefined ? opts.trustedPubkeys : PINNED_RELEASE_PUBKEYS;

  if (!Array.isArray(candidateList) || candidateList.length === 0) {
    throw new UpdaterError('No trusted Ed25519 public keys configured for release verification', {
      code: 'KB_UPDATER_NO_PUBKEYS',
    });
  }

  const keyObjects = [];
  for (let i = 0; i < candidateList.length; i += 1) {
    const rawKey = candidateList[i];
    if (!rawKey || (typeof rawKey !== 'string' && !Buffer.isBuffer(rawKey) && typeof rawKey !== 'object')) {
      throw new UpdaterError(`Invalid public key entry at index ${i}`, {
        code: 'KB_UPDATER_INVALID_PUBKEY',
      });
    }
    let keyObj;
    try {
      keyObj =
        rawKey instanceof crypto.KeyObject
          ? rawKey
          : crypto.createPublicKey(rawKey);
    } catch (err) {
      throw new UpdaterError(`Failed to parse public key at index ${i}: ${err.message}`, {
        code: 'KB_UPDATER_INVALID_PUBKEY',
        cause: err,
      });
    }

    if (keyObj.type !== 'public' || keyObj.asymmetricKeyType !== 'ed25519') {
      throw new UpdaterError(`Key at index ${i} must be an Ed25519 public key`, {
        code: 'KB_UPDATER_INVALID_PUBKEY',
      });
    }
    keyObjects.push(keyObj);
  }

  return keyObjects;
}

function decodeDetachedEd25519Signature(signatureBase64) {
  if (typeof signatureBase64 !== 'string') {
    throw new UpdaterError('Detached Ed25519 signature must be a base64 string', {
      code: 'KB_UPDATER_BAD_SIGNATURE',
    });
  }
  const trimmed = signatureBase64.trim();
  if (trimmed.length === 0 || /[\s\0]/.test(trimmed)) {
    throw new UpdaterError('Detached Ed25519 signature must not be empty or contain whitespace', {
      code: 'KB_UPDATER_BAD_SIGNATURE',
    });
  }

  const isUrlSafe = trimmed.includes('-') || trimmed.includes('_');
  if (isUrlSafe) {
    if (!/^[A-Za-z0-9_-]+={0,2}$/.test(trimmed)) {
      throw new UpdaterError('Malformed base64url Ed25519 signature', {
        code: 'KB_UPDATER_BAD_SIGNATURE',
      });
    }
    const buf = Buffer.from(trimmed, 'base64url');
    if (buf.length !== 64 || buf.toString('base64url') !== trimmed.replace(/=+$/, '')) {
      throw new UpdaterError('Ed25519 signature must decode strictly to 64 bytes', {
        code: 'KB_UPDATER_BAD_SIGNATURE',
      });
    }
    return buf;
  }

  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed) || trimmed.length % 4 !== 0) {
    throw new UpdaterError('Malformed base64 Ed25519 signature', {
      code: 'KB_UPDATER_BAD_SIGNATURE',
    });
  }
  const buf = Buffer.from(trimmed, 'base64');
  if (buf.length !== 64 || buf.toString('base64') !== trimmed) {
    throw new UpdaterError('Ed25519 signature must decode strictly to 64 bytes', {
      code: 'KB_UPDATER_BAD_SIGNATURE',
    });
  }
  return buf;
}

function validateManifestFields(manifest) {
  for (const key of Object.keys(manifest)) {
    if (!ALLOWED_MANIFEST_KEYS.has(key)) {
      throw new UpdaterError(`Unsupported property '${key}' in release manifest`, {
        code: 'KB_UPDATER_INVALID_MANIFEST',
      });
    }
  }

  if (
    manifest.schemaVersion !== undefined &&
    (!Number.isInteger(manifest.schemaVersion) || manifest.schemaVersion < 1)
  ) {
    throw new UpdaterError('manifest.schemaVersion must be an integer >= 1', {
      code: 'KB_UPDATER_INVALID_MANIFEST',
    });
  }

  if (typeof manifest.version !== 'string') {
    throw new UpdaterError('manifest.version is required and must be a string', {
      code: 'KB_UPDATER_INVALID_VERSION',
    });
  }
  parseSemver(manifest.version);
  try {
    assertSafeVersionSegment(manifest.version);
  } catch (err) {
    throw new UpdaterError(`Unsafe manifest.version: ${err.message}`, {
      code: 'KB_UPDATER_INVALID_VERSION',
      cause: err,
    });
  }

  if (typeof manifest.sha256 !== 'string' || !SHA256_HEX_RE.test(manifest.sha256)) {
    throw new UpdaterError('manifest.sha256 must be a 64-character lowercase SHA-256 hex digest', {
      code: 'KB_UPDATER_INVALID_SHA256',
    });
  }

  const expiresAtMs = parseValidIsoTimestampMs(manifest.expiresAt, 'expiresAt');

  if (manifest.publishedAt !== undefined) {
    parseValidIsoTimestampMs(manifest.publishedAt, 'publishedAt');
  }
  if (manifest.releasedAt !== undefined) {
    parseValidIsoTimestampMs(manifest.releasedAt, 'releasedAt');
  }
  if (
    manifest.channel !== undefined &&
    (typeof manifest.channel !== 'string' || manifest.channel.trim().length === 0)
  ) {
    throw new UpdaterError('manifest.channel must be a non-empty string when present', {
      code: 'KB_UPDATER_INVALID_MANIFEST',
    });
  }
  if (manifest.notes !== undefined && typeof manifest.notes !== 'string') {
    throw new UpdaterError('manifest.notes must be a string when present', {
      code: 'KB_UPDATER_INVALID_MANIFEST',
    });
  }
  if (manifest.forwardRevert !== undefined && typeof manifest.forwardRevert !== 'boolean') {
    throw new UpdaterError('manifest.forwardRevert must be a boolean when present', {
      code: 'KB_UPDATER_INVALID_MANIFEST',
    });
  }
  if (manifest.revertsTo !== undefined) {
    parseSemver(manifest.revertsTo);
  }
  if (manifest.files !== undefined) {
    validateManifestEntryList(manifest.files, 'files');
  }
  if (manifest.entries !== undefined) {
    validateManifestEntryList(manifest.entries, 'entries');
  }

  return { expiresAtMs };
}

export function verifyDetachedEd25519(payloadBuf, signatureBase64, opts = {}) {
  const trustedKeys = resolveTrustedEd25519PublicKeys(opts);
  const sigBuf = decodeDetachedEd25519Signature(signatureBase64);
  const data = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf, 'utf8');

  let matchedKeyIndex = -1;
  for (let i = 0; i < trustedKeys.length; i += 1) {
    const verified = crypto.verify(null, data, trustedKeys[i], sigBuf);
    if (verified && matchedKeyIndex === -1) {
      matchedKeyIndex = i;
    }
  }

  return {
    ok: matchedKeyIndex !== -1,
    matchedKeyIndex,
  };
}

export function verifyReleaseManifest(manifest, signatureBase64, opts = {}) {
  const trustedKeys = resolveTrustedEd25519PublicKeys(opts);
  const payloadBuf = canonicalManifestPayload(manifest);
  const sigBuf = decodeDetachedEd25519Signature(signatureBase64);

  let matchedKeyIndex = -1;
  for (let i = 0; i < trustedKeys.length; i += 1) {
    const verified = crypto.verify(null, payloadBuf, trustedKeys[i], sigBuf);
    if (verified && matchedKeyIndex === -1) {
      matchedKeyIndex = i;
    }
  }

  if (matchedKeyIndex === -1) {
    throw new UpdaterError('Ed25519 release signature verification failed', {
      code: 'KB_UPDATER_BAD_SIGNATURE',
    });
  }

  const { expiresAtMs } = validateManifestFields(manifest);
  const nowMs = resolveNowMs(opts.now);

  if (nowMs > expiresAtMs) {
    throw new UpdaterError(
      `Release manifest '${manifest.version}' expired at ${manifest.expiresAt}`,
      { code: 'KB_UPDATER_MANIFEST_EXPIRED' }
    );
  }

  if (opts.currentVersion !== undefined && opts.currentVersion !== null) {
    const cmp = compareSemver(manifest.version, opts.currentVersion);
    if (manifest.forwardRevert === true) {
      if (cmp <= 0) {
        throw new UpdaterError(
          `Forward-revert release '${manifest.version}' must have a strictly higher version than current '${opts.currentVersion}'`,
          { code: 'KB_UPDATER_DOWNGRADE_REJECTED' }
        );
      }
      if (
        manifest.revertsTo !== undefined &&
        compareSemver(manifest.revertsTo, manifest.version) >= 0
      ) {
        throw new UpdaterError(
          `Forward-revert target '${manifest.revertsTo}' must be older than '${manifest.version}'`,
          { code: 'KB_UPDATER_INVALID_MANIFEST' }
        );
      }
    } else if (cmp < 0) {
      throw new UpdaterError(
        `Downgrade from '${opts.currentVersion}' to '${manifest.version}' is prohibited`,
        { code: 'KB_UPDATER_DOWNGRADE_REJECTED' }
      );
    } else if (cmp === 0) {
      throw new UpdaterError(
        `Re-applying equal version '${manifest.version}' is prohibited`,
        { code: 'KB_UPDATER_SAME_VERSION_REJECTED' }
      );
    }
  }

  return {
    ok: true,
    version: manifest.version,
    sha256: manifest.sha256,
    expiresAt: manifest.expiresAt,
    forwardRevert: manifest.forwardRevert === true,
    matchedKeyIndex,
  };
}

function normalizeContentBytes(content, labelPath) {
  if (typeof content === 'string') {
    return Buffer.from(content, 'utf8');
  }
  if (Buffer.isBuffer(content)) {
    return Buffer.from(content);
  }
  if (content instanceof Uint8Array) {
    return Buffer.from(content.buffer, content.byteOffset, content.byteLength);
  }
  throw new UpdaterError(`Bundle entry '${labelPath}' content must be a string, Buffer, or Uint8Array`, {
    code: 'KB_UPDATER_INVALID_BUNDLE',
  });
}

function collectRawEntriesFromStructuredInput(bundleInput) {
  let rawEntries = [];

  if (Array.isArray(bundleInput)) {
    rawEntries = bundleInput;
  } else if (isPlainObject(bundleInput)) {
    assertNoPrototypeKeys(bundleInput);
    if (
      Array.isArray(bundleInput.files) &&
      Object.keys(bundleInput).every((k) => k === 'schemaVersion' || k === 'files')
    ) {
      rawEntries = bundleInput.files;
    } else {
      for (const [entryPath, val] of Object.entries(bundleInput)) {
        if (
          typeof val === 'string' ||
          Buffer.isBuffer(val) ||
          val instanceof Uint8Array
        ) {
          rawEntries.push({ path: entryPath, content: val });
        } else if (isPlainObject(val)) {
          rawEntries.push({ ...val, path: val.path ?? entryPath });
        } else {
          throw new UpdaterError(`Invalid bundle entry value for '${entryPath}'`, {
            code: 'KB_UPDATER_INVALID_BUNDLE',
          });
        }
      }
    }
  } else {
    throw new UpdaterError('Release bundle must be a Buffer, JSON string, file map, or entry array', {
      code: 'KB_UPDATER_INVALID_BUNDLE',
    });
  }

  const normalized = [];
  for (let i = 0; i < rawEntries.length; i += 1) {
    const item = rawEntries[i];
    if (!isPlainObject(item)) {
      throw new UpdaterError(`Bundle entry at index ${i} must be an object`, {
        code: 'KB_UPDATER_INVALID_BUNDLE',
      });
    }
    assertNoPrototypeKeys(item, `$.files[${i}]`);
    const rawPath = typeof item.path === 'string' ? item.path : '';
    let contentBuf;
    if (item.contentBase64 !== undefined) {
      if (typeof item.contentBase64 !== 'string') {
        throw new UpdaterError(`contentBase64 for '${rawPath}' must be a string`, {
          code: 'KB_UPDATER_INVALID_BUNDLE',
        });
      }
      contentBuf = Buffer.from(item.contentBase64, 'base64');
    } else if (item.content !== undefined) {
      contentBuf = normalizeContentBytes(item.content, rawPath || `index:${i}`);
    } else if (
      item.type === 'symlink' ||
      item.symlink !== undefined ||
      item.linkname !== undefined
    ) {
      contentBuf = Buffer.alloc(0);
    } else {
      throw new UpdaterError(`Bundle entry '${rawPath || i}' is missing content`, {
        code: 'KB_UPDATER_INVALID_BUNDLE',
      });
    }

    normalized.push({
      path: rawPath,
      content: contentBuf,
      mode: item.mode,
      type: item.type,
      symlink: item.symlink,
      linkname: item.linkname,
      target: item.target,
      isSymbolicLink: item.isSymbolicLink,
      executable: item.executable === true,
    });
  }

  normalized.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return normalized;
}

export function serializeReleaseBundle(bundleFiles) {
  if (Buffer.isBuffer(bundleFiles)) {
    return Buffer.from(bundleFiles);
  }
  if (bundleFiles instanceof Uint8Array) {
    return Buffer.from(bundleFiles.buffer, bundleFiles.byteOffset, bundleFiles.byteLength);
  }
  if (typeof bundleFiles === 'string') {
    return Buffer.from(bundleFiles, 'utf8');
  }

  const entries = collectRawEntriesFromStructuredInput(bundleFiles);
  const serializable = {
    schemaVersion: 1,
    files: entries.map((e) => {
      const rec = {
        path: e.path,
        contentBase64: e.content.toString('base64'),
      };
      if (e.executable) rec.executable = true;
      if (e.mode !== undefined) rec.mode = e.mode;
      if (e.type !== undefined) rec.type = e.type;
      if (e.symlink !== undefined) rec.symlink = e.symlink;
      if (e.linkname !== undefined) rec.linkname = e.linkname;
      return rec;
    }),
  };
  return Buffer.from(canonicalizeJsonNode(serializable, new Set(), 0), 'utf8');
}

export function computeBundleSha256(bundleFilesOrTarball) {
  const buf = serializeReleaseBundle(bundleFilesOrTarball);
  return sha256HexBuffer(buf);
}

function readTarString(block, start, length) {
  let end = start;
  const limit = start + length;
  while (end < limit && block[end] !== 0) {
    end += 1;
  }
  return block.subarray(start, end).toString('utf8');
}

function parseTarOctal(block, start, length, fieldName) {
  const raw = readTarString(block, start, length).trim();
  if (raw.length === 0) return 0;
  if (!/^[0-7]+$/.test(raw)) {
    throw new UpdaterError(`Invalid octal header field '${fieldName}' in tar bundle`, {
      code: 'KB_UPDATER_INVALID_BUNDLE',
    });
  }
  return Number.parseInt(raw, 8);
}

function isZeroBlock(block) {
  for (let i = 0; i < block.length; i += 1) {
    if (block[i] !== 0) return false;
  }
  return true;
}

function parsePureJsTarArchive(buf, maxBytes) {
  if (buf.length === 0 || buf.length % 512 !== 0) {
    throw new UpdaterError('Invalid tar bundle block alignment', {
      code: 'KB_UPDATER_INVALID_BUNDLE',
    });
  }

  const entries = [];
  let offset = 0;
  let totalBytes = 0;
  let nextPaxPath = null;

  while (offset + 512 <= buf.length) {
    const header = buf.subarray(offset, offset + 512);
    offset += 512;

    if (isZeroBlock(header)) {
      break;
    }

    const expectedChecksum = parseTarOctal(header, 148, 8, 'chksum');
    let unsignedSum = 0;
    let signedSum = 0;
    for (let i = 0; i < 512; i += 1) {
      const byte = i >= 148 && i < 156 ? 0x20 : header[i];
      unsignedSum += byte;
      signedSum += byte > 127 ? byte - 256 : byte;
    }
    if (expectedChecksum !== unsignedSum && expectedChecksum !== signedSum) {
      throw new UpdaterError('Tar header checksum verification failed', {
        code: 'KB_UPDATER_INVALID_BUNDLE',
      });
    }

    const name = readTarString(header, 0, 100);
    const mode = parseTarOctal(header, 100, 8, 'mode');
    const size = parseTarOctal(header, 124, 12, 'size');
    const typeFlagByte = header[156];
    const typeFlag = typeFlagByte === 0 ? '0' : String.fromCharCode(typeFlagByte);
    const magic = readTarString(header, 257, 6);
    const prefix = magic.startsWith('ustar') ? readTarString(header, 345, 155) : '';

    if (size < 0 || offset + size > buf.length) {
      throw new UpdaterError('Tar entry size exceeds archive bounds', {
        code: 'KB_UPDATER_INVALID_BUNDLE',
      });
    }

    const dataSlice = buf.subarray(offset, offset + size);
    const paddedBlocks = Math.ceil(size / 512) * 512;
    offset += paddedBlocks;

    let fullPath = nextPaxPath ?? (prefix ? `${prefix}/${name}` : name);
    nextPaxPath = null;

    // Extended PAX header ('x') or GNU longname ('L')
    if (typeFlag === 'x') {
      const paxText = dataSlice.toString('utf8');
      for (const line of paxText.split('\n')) {
        const spaceIdx = line.indexOf(' ');
        if (spaceIdx === -1) continue;
        const kv = line.slice(spaceIdx + 1);
        if (kv.startsWith('path=')) {
          nextPaxPath = kv.slice(5);
        } else if (kv.startsWith('linkpath=')) {
          throw new UpdaterError('PAX linkpath symlink/hardlink entries are prohibited', {
            code: 'KB_UPDATER_SYMLINK_FORBIDDEN',
          });
        }
      }
      continue;
    }
    if (typeFlag === 'L') {
      nextPaxPath = readTarString(dataSlice, 0, dataSlice.length);
      continue;
    }
    if (typeFlag === 'g') {
      continue;
    }

    // Reject symlinks ('2') and hardlinks ('1') explicitly
    if (typeFlag === '2' || typeFlag === '1') {
      throw new UpdaterError(`Symbolic or hard link entry '${fullPath}' is prohibited in tar bundle`, {
        code: 'KB_UPDATER_SYMLINK_FORBIDDEN',
      });
    }

    // Skip explicit directory records ('5'), validate path safety first
    if (typeFlag === '5') {
      const trimmedDir = fullPath.replace(/\/+$/, '');
      if (trimmedDir.length > 0 && trimmedDir !== '.') {
        assertSafeBundleEntryPath(trimmedDir);
      }
      continue;
    }

    if (typeFlag !== '0') {
      throw new UpdaterError(`Unsupported tar entry typeflag '${typeFlag}' for '${fullPath}'`, {
        code: 'KB_UPDATER_UNSUPPORTED_ENTRY_TYPE',
      });
    }

    totalBytes += size;
    if (totalBytes > maxBytes) {
      throw new UpdaterError('Extracted bundle payload exceeds maximum allowed size', {
        code: 'KB_UPDATER_BUNDLE_TOO_LARGE',
      });
    }

    entries.push({
      path: fullPath,
      content: Buffer.from(dataSlice),
      mode: mode & 0o777,
      executable: (mode & 0o100) !== 0,
    });
  }

  return entries;
}

function parseAndValidateBundleEntries(bundleFilesOrTarball, maxBytes) {
  let rawEntries;

  if (
    Buffer.isBuffer(bundleFilesOrTarball) ||
    bundleFilesOrTarball instanceof Uint8Array ||
    typeof bundleFilesOrTarball === 'string'
  ) {
    let buf =
      typeof bundleFilesOrTarball === 'string'
        ? Buffer.from(bundleFilesOrTarball, 'utf8')
        : Buffer.from(
            bundleFilesOrTarball.buffer,
            bundleFilesOrTarball.byteOffset,
            bundleFilesOrTarball.byteLength
          );

    if (buf.length > maxBytes) {
      throw new UpdaterError('Bundle archive exceeds maximum allowed byte size', {
        code: 'KB_UPDATER_BUNDLE_TOO_LARGE',
      });
    }

    // Pure-JS gzip decompression if gzip magic header (0x1f 0x8b) is present
    if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
      try {
        buf = zlib.gunzipSync(buf, { maxOutputLength: maxBytes });
      } catch (err) {
        throw new UpdaterError(`Failed to decompress gzip release bundle: ${err.message}`, {
          code: 'KB_UPDATER_INVALID_BUNDLE',
          cause: err,
        });
      }
    }

    let firstNonWs = 0;
    while (
      firstNonWs < buf.length &&
      (buf[firstNonWs] === 0x20 ||
        buf[firstNonWs] === 0x09 ||
        buf[firstNonWs] === 0x0a ||
        buf[firstNonWs] === 0x0d)
    ) {
      firstNonWs += 1;
    }

    const leadByte = firstNonWs < buf.length ? buf[firstNonWs] : 0;
    if (leadByte === 0x7b || leadByte === 0x5b) {
      let parsedJson;
      try {
        parsedJson = JSON.parse(buf.toString('utf8'), (key, val) => {
          if (key === '__proto__') {
            throw new UpdaterError("Prohibited '__proto__' key in JSON bundle", {
              code: 'KB_UPDATER_PROTOTYPE_KEY',
            });
          }
          return val;
        });
      } catch (err) {
        if (err instanceof UpdaterError) throw err;
        throw new UpdaterError(`Invalid JSON release bundle: ${err.message}`, {
          code: 'KB_UPDATER_INVALID_BUNDLE',
          cause: err,
        });
      }
      rawEntries = collectRawEntriesFromStructuredInput(parsedJson);
    } else {
      rawEntries = parsePureJsTarArchive(buf, maxBytes);
    }
  } else {
    rawEntries = collectRawEntriesFromStructuredInput(bundleFilesOrTarball);
  }

  if (!Array.isArray(rawEntries) || rawEntries.length === 0) {
    throw new UpdaterError('Release bundle must contain at least one regular file', {
      code: 'KB_UPDATER_EMPTY_BUNDLE',
    });
  }

  const seenLowerPaths = new Set();
  const seenLowerDirs = new Set();
  let totalBytes = 0;
  const validated = [];

  for (const entry of rawEntries) {
    assertEntryNotSymlinkDescriptor(entry, entry.path || '<unnamed>');
    const cleanPath = assertSafeBundleEntryPath(entry.path);
    const lowerPath = cleanPath.toLowerCase();

    if (seenLowerPaths.has(lowerPath) || seenLowerDirs.has(lowerPath)) {
      throw new UpdaterError(`Duplicate or case-colliding bundle path '${cleanPath}'`, {
        code: 'KB_UPDATER_PATH_COLLISION',
      });
    }

    const parts = lowerPath.split('/');
    let prefix = '';
    for (let i = 0; i < parts.length - 1; i += 1) {
      prefix = prefix ? `${prefix}/${parts[i]}` : parts[i];
      if (seenLowerPaths.has(prefix)) {
        throw new UpdaterError(`File/directory path collision in bundle at '${cleanPath}'`, {
          code: 'KB_UPDATER_PATH_COLLISION',
        });
      }
      seenLowerDirs.add(prefix);
    }
    seenLowerPaths.add(lowerPath);

    totalBytes += entry.content.length;
    if (totalBytes > maxBytes) {
      throw new UpdaterError('Total bundle content exceeds maximum allowed byte size', {
        code: 'KB_UPDATER_BUNDLE_TOO_LARGE',
      });
    }

    const isExecutable =
      entry.executable === true ||
      (Number.isInteger(entry.mode) && (entry.mode & 0o100) !== 0);

    validated.push({
      path: cleanPath,
      content: entry.content,
      sha256: sha256HexBuffer(entry.content),
      mode: isExecutable ? 0o755 : 0o644,
    });
  }

  validated.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return validated;
}

function verifyManifestPerFileDigests(manifest, validatedEntries) {
  const declaredList = manifest.files ?? manifest.entries;
  if (!declaredList) return;

  const entryMap = new Map(validatedEntries.map((e) => [e.path, e]));
  if (declaredList.length !== validatedEntries.length) {
    throw new UpdaterError(
      `Bundle entry count (${validatedEntries.length}) does not match manifest (${declaredList.length})`,
      { code: 'KB_UPDATER_MANIFEST_FILE_MISMATCH' }
    );
  }

  for (const item of declaredList) {
    const declPath = typeof item === 'string' ? item : item.path;
    const found = entryMap.get(declPath);
    if (!found) {
      throw new UpdaterError(`Manifest declared file '${declPath}' is missing from bundle`, {
        code: 'KB_UPDATER_MANIFEST_FILE_MISMATCH',
      });
    }
    if (typeof item === 'object' && item !== null) {
      if (item.sha256 !== undefined && !timingSafeHexEqual(found.sha256, item.sha256)) {
        throw new UpdaterError(`Per-file SHA-256 mismatch on '${declPath}'`, {
          code: 'KB_UPDATER_SHA256_MISMATCH',
        });
      }
      if (item.size !== undefined && found.content.length !== item.size) {
        throw new UpdaterError(`Per-file byte size mismatch on '${declPath}'`, {
          code: 'KB_UPDATER_MANIFEST_FILE_MISMATCH',
        });
      }
    }
  }
}

function ensureRealDirectory(dirPath, label) {
  const resolved = path.resolve(dirPath);
  if (!fs.existsSync(resolved)) {
    fs.mkdirSync(resolved, { recursive: true, mode: 0o755 });
  }
  const stat = fs.lstatSync(resolved);
  if (stat.isSymbolicLink()) {
    throw new UpdaterError(`${label} must not be a symbolic link`, {
      code: 'KB_UPDATER_SYMLINK_FORBIDDEN',
    });
  }
  if (!stat.isDirectory()) {
    throw new UpdaterError(`${label} must be a real directory`, {
      code: 'KB_UPDATER_INVALID_PATH',
    });
  }
  return resolved;
}

function extractEntriesIntoStagingDir(stagingDir, entries) {
  const realStaging = fs.realpathSync(stagingDir);

  for (const entry of entries) {
    const segments = entry.path.split('/');
    let currentDir = realStaging;

    for (let i = 0; i < segments.length - 1; i += 1) {
      const seg = segments[i];
      currentDir = path.resolve(currentDir, seg);
      const relDir = path.relative(realStaging, currentDir);
      if (
        !relDir ||
        relDir === '.' ||
        relDir === '..' ||
        relDir.startsWith(`..${path.sep}`) ||
        relDir.startsWith('../') ||
        path.isAbsolute(relDir)
      ) {
        throw new UpdaterError(`Subdirectory escapes staging root: '${entry.path}'`, {
          code: 'KB_UPDATER_UNSAFE_PATH',
        });
      }

      if (!fs.existsSync(currentDir)) {
        fs.mkdirSync(currentDir, { mode: 0o755 });
      }
      const dirStat = fs.lstatSync(currentDir);
      if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
        throw new UpdaterError('Staging subdirectory failed non-symlink directory check', {
          code: 'KB_UPDATER_SYMLINK_FORBIDDEN',
        });
      }
    }

    const fileName = segments[segments.length - 1];
    const targetFilePath = path.resolve(currentDir, fileName);
    const relFile = path.relative(realStaging, targetFilePath);
    if (
      !relFile ||
      relFile === '.' ||
      relFile === '..' ||
      relFile.startsWith(`..${path.sep}`) ||
      relFile.startsWith('../') ||
      path.isAbsolute(relFile)
    ) {
      throw new UpdaterError(`Target file escapes staging root: '${entry.path}'`, {
        code: 'KB_UPDATER_UNSAFE_PATH',
      });
    }

    const flags =
      fs.constants.O_CREAT |
      fs.constants.O_EXCL |
      fs.constants.O_WRONLY |
      (fs.constants.O_NOFOLLOW ?? 0);
    const fd = fs.openSync(targetFilePath, flags, entry.mode);
    try {
      let offset = 0;
      while (offset < entry.content.length) {
        offset += fs.writeSync(fd, entry.content, offset, entry.content.length - offset);
      }
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }

    const writtenStat = fs.lstatSync(targetFilePath);
    if (writtenStat.isSymbolicLink() || !writtenStat.isFile()) {
      throw new UpdaterError(`Extracted file '${entry.path}' failed regular-file verification`, {
        code: 'KB_UPDATER_SYMLINK_FORBIDDEN',
      });
    }
  }
}

export function applySignedUpdate(manifest, signatureBase64, bundleFilesOrTarball, opts = {}) {
  const kbHome = path.resolve(resolveKbHome(opts));
  if (fs.existsSync(kbHome)) {
    const homeStat = fs.lstatSync(kbHome);
    if (homeStat.isSymbolicLink()) {
      throw new UpdaterError('KB home directory must not be a symbolic link', {
        code: 'KB_UPDATER_SYMLINK_FORBIDDEN',
      });
    }
  }

  // Inspect existing pointer first (fails closed if current-release.json was replaced by a symlink)
  const existingPointer = readReleasePointer({
    ...opts,
    home: kbHome,
    allowMissing: true,
  });
  // The anti-downgrade floor is the STRICTLY HIGHER of the active pointer version and the
  // caller-supplied opts.currentVersion. The pointer is what is actually installed on disk, so
  // a stale or incorrect opts.currentVersion (e.g. '1.0.0' while releases/1.2.0 is active) must
  // never lower the floor. A null/undefined opts.currentVersion means "not supplied" and
  // defers to the pointer, matching verifyReleaseManifest's own treatment of null.
  const pointerVersion = existingPointer?.version ?? null;
  const requestedVersion =
    opts.currentVersion !== undefined && opts.currentVersion !== null
      ? opts.currentVersion
      : null;
  const currentVersion =
    pointerVersion !== null && requestedVersion !== null
      ? compareSemver(pointerVersion, requestedVersion) > 0
        ? pointerVersion
        : requestedVersion
      : (pointerVersion ?? requestedVersion);

  // 1. Verify signature, freshness, manifest fields, and anti-downgrade BEFORE touching bundle or disk
  verifyReleaseManifest(manifest, signatureBase64, {
    ...opts,
    currentVersion,
  });

  // 2. Verify exact bundle SHA-256 BEFORE decompressing or extracting
  const actualBundleSha256 = computeBundleSha256(bundleFilesOrTarball);
  if (!timingSafeHexEqual(actualBundleSha256, manifest.sha256)) {
    throw new UpdaterError(
      `Release bundle SHA-256 mismatch (expected ${manifest.sha256}, got ${actualBundleSha256})`,
      { code: 'KB_UPDATER_SHA256_MISMATCH' }
    );
  }

  // 3. Parse and validate all bundle entries in memory (0 symlinks, 0 path traversals) BEFORE disk writes
  const maxBundleBytes =
    Number.isInteger(opts.maxBundleBytes) && opts.maxBundleBytes > 0
      ? opts.maxBundleBytes
      : DEFAULT_MAX_BUNDLE_BYTES;
  const validatedEntries = parseAndValidateBundleEntries(bundleFilesOrTarball, maxBundleBytes);
  verifyManifestPerFileDigests(manifest, validatedEntries);

  // 4. Materialize <kbHome>/releases/<ver>/ atomically via sibling staging directory + rename
  ensureRealDirectory(kbHome, 'KB home directory');
  const realKbHome = fs.realpathSync(kbHome);
  const releasesRoot = ensureRealDirectory(path.resolve(kbHome, 'releases'), 'releases root');
  const realReleasesRoot = fs.realpathSync(releasesRoot);
  if (realReleasesRoot !== path.join(realKbHome, 'releases')) {
    throw new UpdaterError('Releases root escapes canonical KB home directory', {
      code: 'KB_UPDATER_UNSAFE_PATH',
    });
  }

  const verSegment = assertSafeVersionSegment(manifest.version);
  const targetReleaseDir = path.resolve(releasesRoot, verSegment);
  if (path.dirname(targetReleaseDir) !== releasesRoot) {
    throw new UpdaterError('Target release directory must be a direct child of <kbHome>/releases', {
      code: 'KB_UPDATER_UNSAFE_PATH',
    });
  }

  if (fs.existsSync(targetReleaseDir)) {
    const existingTargetStat = fs.lstatSync(targetReleaseDir);
    if (existingTargetStat.isSymbolicLink()) {
      throw new UpdaterError('Target release path must not be a symbolic link', {
        code: 'KB_UPDATER_SYMLINK_FORBIDDEN',
      });
    }
    if (
      existingPointer &&
      path.resolve(existingPointer.releaseDir) === targetReleaseDir
    ) {
      throw new UpdaterError('Refusing to overwrite currently active release directory in-place', {
        code: 'KB_UPDATER_IN_PLACE_FORBIDDEN',
      });
    }
    throw new UpdaterError(`Target release directory already exists: ${targetReleaseDir}`, {
      code: 'KB_UPDATER_RELEASE_EXISTS',
    });
  }

  const randHex = crypto.randomBytes(8).toString('hex');
  const stagingDir = path.resolve(
    releasesRoot,
    `.staging-${verSegment}-${process.pid}-${randHex}`
  );

  let promoted = false;
  try {
    fs.mkdirSync(stagingDir, { mode: 0o755 });
    const stagingStat = fs.lstatSync(stagingDir);
    if (stagingStat.isSymbolicLink() || !stagingStat.isDirectory()) {
      throw new UpdaterError('Staging directory failed regular-directory verification', {
        code: 'KB_UPDATER_SYMLINK_FORBIDDEN',
      });
    }

    extractEntriesIntoStagingDir(stagingDir, validatedEntries);
    fs.renameSync(stagingDir, targetReleaseDir);
    promoted = true;
  } finally {
    if (!promoted && fs.existsSync(stagingDir)) {
      try {
        fs.rmSync(stagingDir, { recursive: true, force: true });
      } catch {
        // Ignore cleanup errors
      }
    }
  }

  // 5. Atomically activate non-symlink current-release.json pointer file
  const nowIso = new Date(resolveNowMs(opts.now)).toISOString();
  const pointerPayload = {
    schemaVersion: 1,
    version: manifest.version,
    releaseDir: targetReleaseDir,
    sha256: manifest.sha256,
    activatedAt: nowIso,
    ...(currentVersion ? { previousVersion: currentVersion } : {}),
    signature: signatureBase64.trim(),
  };

  const activatedPointer = activateReleasePointer(pointerPayload, {
    ...opts,
    home: kbHome,
  });

  return {
    ok: true,
    version: manifest.version,
    previousVersion: currentVersion,
    releaseDir: targetReleaseDir,
    fileCount: validatedEntries.length,
    pointer: activatedPointer,
  };
}
