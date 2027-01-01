import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { extractOrigin } from './ssrf-guard.mjs';

const DEFAULT_DRY_RUN_TTL_MS = 5 * 60 * 1000;
const DEFAULT_MAX_TOKENS = 1000;
const SAFE_HTTP_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const SIMPLE_CONTENT_TYPES = new Set([
  'application/x-www-form-urlencoded',
  'multipart/form-data',
  'text/plain',
]);
const ALLOWED_MUTATION_CONTENT_TYPES = new Set([
  'application/json',
  'application/jsonl',
  'application/x-ndjson',
]);

export class MutationWallError extends Error {
  constructor(message, { code = 'KB_MUTATION_WALL_ERROR', reason = undefined } = {}) {
    super(message);
    this.name = 'MutationWallError';
    this.code = code;
    if (reason !== undefined) {
      this.reason = reason;
    }
  }
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function timingSafeEqualString(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    // Compare equal-length hashes to keep work uniform before returning false
    const hashA = crypto.createHash('sha256').update(bufA).digest();
    const hashB = crypto.createHash('sha256').update(bufB).digest();
    crypto.timingSafeEqual(hashA, hashB);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

const MAX_CANONICAL_DEPTH = 64;

function canonicalizeNode(value, seen, depth = 0) {
  if (depth > MAX_CANONICAL_DEPTH) {
    throw new MutationWallError('Maximum canonicalization depth exceeded', {
      code: 'KB_CANONICAL_ARGS_INVALID',
    });
  }
  if (value === null || value === undefined) {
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
      throw new MutationWallError('Cannot canonicalize non-finite number', {
        code: 'KB_CANONICAL_ARGS_INVALID',
      });
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (typeof value === 'bigint' || typeof value === 'function' || typeof value === 'symbol') {
    throw new MutationWallError(`Unsupported argument type '${typeof value}' for canonicalization`, {
      code: 'KB_CANONICAL_ARGS_INVALID',
    });
  }

  if (seen.has(value)) {
    throw new MutationWallError('Circular reference detected in mutation arguments', {
      code: 'KB_CANONICAL_ARGS_INVALID',
    });
  }

  if (Array.isArray(value)) {
    seen.add(value);
    try {
      const items = [];
      for (let i = 0; i < value.length; i += 1) {
        if (value[i] === undefined) {
          items.push('null');
        } else {
          items.push(canonicalizeNode(value[i], seen, depth + 1));
        }
      }
      return `[${items.join(',')}]`;
    } finally {
      seen.delete(value);
    }
  }

  if (typeof value === 'object') {
    if (typeof value.toJSON === 'function') {
      seen.add(value);
      try {
        let converted;
        try {
          converted = value.toJSON();
        } catch (err) {
          throw new MutationWallError(`toJSON() failed during canonicalization: ${err.message}`, {
            code: 'KB_CANONICAL_ARGS_INVALID',
          });
        }
        return canonicalizeNode(converted, seen, depth + 1);
      } finally {
        seen.delete(value);
      }
    }

    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new MutationWallError(
        'Cannot canonicalize non-plain object instance without plain toJSON()',
        { code: 'KB_CANONICAL_ARGS_INVALID' }
      );
    }

    if (Object.prototype.hasOwnProperty.call(value, '__proto__')) {
      throw new MutationWallError("Own '__proto__' property is prohibited in mutation arguments", {
        code: 'KB_CANONICAL_ARGS_INVALID',
      });
    }

    seen.add(value);
    try {
      const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      const pairs = [];
      for (const k of keys) {
        const v = value[k];
        if (v === undefined) continue;
        pairs.push(`${JSON.stringify(k)}:${canonicalizeNode(v, seen, depth + 1)}`);
      }
      return `{${pairs.join(',')}}`;
    } finally {
      seen.delete(value);
    }
  }

  throw new MutationWallError('Unsupported argument value for canonicalization', {
    code: 'KB_CANONICAL_ARGS_INVALID',
  });
}

export function canonicalizeArgs(args) {
  return canonicalizeNode(args, new Set(), 0);
}

export function computeCanonicalArgsSha256(args) {
  return sha256Hex(canonicalizeArgs(args));
}

export class MutationWall {
  constructor(opts = {}) {
    const defaultTtlMs = opts.defaultTtlMs ?? DEFAULT_DRY_RUN_TTL_MS;
    if (typeof defaultTtlMs !== 'number' || !Number.isFinite(defaultTtlMs) || defaultTtlMs <= 0) {
      throw new RangeError('defaultTtlMs must be a positive finite number');
    }
    const maxTokens = opts.maxTokens ?? DEFAULT_MAX_TOKENS;
    if (!Number.isInteger(maxTokens) || maxTokens < 1) {
      throw new RangeError('maxTokens must be a positive integer');
    }
    this.defaultTtlMs = defaultTtlMs;
    this.maxTokens = maxTokens;
    this._now = typeof opts.now === 'function' ? opts.now : () => Date.now();
    // Map<tokenSha256, { operation, canonicalArgsSha256, issuedAt, expiresAt, used, consumedAt }>
    this._tokens = new Map();
  }

  _evictIfNeeded() {
    if (this._tokens.size < this.maxTokens) return;
    const now = this._now();
    // First evict expired unused tokens
    for (const [k, rec] of this._tokens.entries()) {
      if (!rec.used && now >= rec.expiresAt) {
        this._tokens.delete(k);
      }
      if (this._tokens.size < this.maxTokens) return;
    }
    // Then evict oldest entries
    while (this._tokens.size >= this.maxTokens) {
      const oldest = this._tokens.keys().next().value;
      if (oldest === undefined) break;
      this._tokens.delete(oldest);
    }
  }

  issueDryRunToken(operation, args, opts = {}) {
    if (typeof operation !== 'string' || operation.trim().length === 0) {
      throw new MutationWallError('operation must be a non-empty string', {
        code: 'KB_TOKEN_INVALID_OPERATION',
      });
    }
    const ttlMs = opts.ttlMs ?? this.defaultTtlMs;
    if (typeof ttlMs !== 'number' || !Number.isFinite(ttlMs) || ttlMs <= 0) {
      throw new RangeError('ttlMs must be a positive finite number');
    }

    const canonicalArgsSha256 = computeCanonicalArgsSha256(args);
    const issuedAt = this._now();
    const expiresAt = issuedAt + ttlMs;
    const token = crypto.randomBytes(32).toString('hex');
    const tokenKey = sha256Hex(token);

    this._evictIfNeeded();
    this._tokens.set(tokenKey, {
      operation,
      canonicalArgsSha256,
      issuedAt,
      expiresAt,
      used: false,
      consumedAt: null,
    });

    return {
      dryRunToken: token,
      token,
      operation,
      canonicalArgsSha256,
      issuedAt,
      expiresAt,
    };
  }

  consumeDryRunToken(token, operation, args) {
    if (typeof token !== 'string' || token.trim().length === 0) {
      throw new MutationWallError('Missing dryRunToken for mutating operation', {
        code: 'KB_TOKEN_MISSING',
      });
    }
    if (typeof operation !== 'string' || operation.trim().length === 0) {
      throw new MutationWallError('operation must be a non-empty string', {
        code: 'KB_TOKEN_MISMATCH',
      });
    }

    const tokenKey = sha256Hex(token);
    const record = this._tokens.get(tokenKey);
    if (!record) {
      throw new MutationWallError('Invalid or unknown dryRunToken', {
        code: 'KB_TOKEN_MISSING',
      });
    }

    if (record.used) {
      throw new MutationWallError('dryRunToken has already been consumed (replay blocked)', {
        code: 'KB_TOKEN_REPLAY',
      });
    }

    const now = this._now();
    if (now >= record.expiresAt) {
      throw new MutationWallError('dryRunToken has expired', {
        code: 'KB_TOKEN_EXPIRED',
      });
    }

    const actualArgsSha256 = computeCanonicalArgsSha256(args);
    const opMatches = timingSafeEqualString(record.operation, operation);
    const argsMatch = timingSafeEqualString(record.canonicalArgsSha256, actualArgsSha256);

    if (!opMatches || !argsMatch) {
      throw new MutationWallError(
        'dryRunToken does not match bound operation or canonicalArgsSha256',
        { code: 'KB_TOKEN_MISMATCH' }
      );
    }

    // Atomically mark single-use token as consumed
    record.used = true;
    record.consumedAt = now;

    return {
      ok: true,
      operation: record.operation,
      canonicalArgsSha256: record.canonicalArgsSha256,
      consumedAt: now,
    };
  }
}

export function validateAntiCsrf({
  method,
  contentType,
  origin,
  allowedOrigins,
  csrfToken,
  expectedCsrfToken,
} = {}) {
  const normalizedMethod = typeof method === 'string' ? method.trim().toUpperCase() : '';
  if (!normalizedMethod) {
    throw new MutationWallError('HTTP method is required for anti-CSRF validation', {
      code: 'KB_CSRF_INVALID',
      reason: 'missing_method',
    });
  }

  if (SAFE_HTTP_METHODS.has(normalizedMethod)) {
    return { ok: true, method: normalizedMethod, safe: true };
  }

  // 1. Require non-simple Content-Type
  if (typeof contentType !== 'string' || contentType.trim().length === 0) {
    throw new MutationWallError('Content-Type header is required for mutating requests', {
      code: 'KB_CSRF_INVALID',
      reason: 'missing_content_type',
    });
  }
  const mediaType = contentType.split(';')[0].trim().toLowerCase();
  if (SIMPLE_CONTENT_TYPES.has(mediaType) || !ALLOWED_MUTATION_CONTENT_TYPES.has(mediaType)) {
    throw new MutationWallError(
      `Disallowed or simple Content-Type '${mediaType}' for mutating request`,
      { code: 'KB_CSRF_INVALID', reason: 'invalid_content_type' }
    );
  }

  // 2. Strict Origin allowlist match
  if (typeof origin !== 'string' || origin.trim().length === 0) {
    throw new MutationWallError('Origin header is required for mutating requests', {
      code: 'KB_CSRF_INVALID',
      reason: 'missing_origin',
    });
  }
  if (!allowedOrigins || typeof allowedOrigins[Symbol.iterator] !== 'function') {
    throw new MutationWallError('allowedOrigins must be provided for anti-CSRF validation', {
      code: 'KB_CSRF_INVALID',
      reason: 'missing_allowed_origins',
    });
  }

  let normalizedOrigin;
  try {
    normalizedOrigin = extractOrigin(origin);
  } catch {
    throw new MutationWallError('Invalid Origin header', {
      code: 'KB_CSRF_INVALID',
      reason: 'invalid_origin',
    });
  }

  const normalizedAllowed = new Set();
  for (const allowed of allowedOrigins) {
    try {
      normalizedAllowed.add(extractOrigin(allowed));
    } catch {
      // Ignore malformed entries in allowlist; fail closed if none match
    }
  }
  if (!normalizedAllowed.has(normalizedOrigin)) {
    throw new MutationWallError(`Origin '${normalizedOrigin}' is not allowed`, {
      code: 'KB_CSRF_INVALID',
      reason: 'origin_mismatch',
    });
  }

  // 3. Constant-time anti-CSRF token check
  if (
    typeof csrfToken !== 'string' ||
    csrfToken.length === 0 ||
    typeof expectedCsrfToken !== 'string' ||
    expectedCsrfToken.length === 0
  ) {
    throw new MutationWallError('Anti-CSRF token is missing', {
      code: 'KB_CSRF_INVALID',
      reason: 'missing_csrf_token',
    });
  }

  if (!timingSafeEqualString(csrfToken, expectedCsrfToken)) {
    throw new MutationWallError('Anti-CSRF token mismatch', {
      code: 'KB_CSRF_INVALID',
      reason: 'csrf_token_mismatch',
    });
  }

  return {
    ok: true,
    method: normalizedMethod,
    origin: normalizedOrigin,
  };
}

function sleepSyncOrAsync(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function withOuterLock(lockPath, fn, opts = {}) {
  if (typeof lockPath !== 'string' || lockPath.trim().length === 0 || lockPath.includes('\0')) {
    throw new MutationWallError('withOuterLock requires a valid lock file path', {
      code: 'KB_LOCK_INVALID_PATH',
    });
  }
  if (typeof fn !== 'function') {
    throw new MutationWallError('withOuterLock requires a callback function', {
      code: 'KB_LOCK_INVALID_FN',
    });
  }

  const fsImpl = opts.fs ?? fs;
  const timeoutMs = opts.timeoutMs ?? 5_000;
  const retryMs = opts.retryMs ?? 15;
  const resolvedLock = path.resolve(lockPath);
  const lockDir = path.dirname(resolvedLock);

  fsImpl.mkdirSync(lockDir, { recursive: true, mode: 0o700 });
  const dirStat = fsImpl.lstatSync(lockDir);
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new MutationWallError('Outer lock directory must be a real directory, not a symlink', {
      code: 'KB_SYMLINK_REJECTED',
    });
  }

  const deadline = Date.now() + timeoutMs;
  const nonce = crypto.randomBytes(8).toString('hex');
  const lockPayload = `${JSON.stringify({ pid: process.pid, nonce, acquiredAt: new Date().toISOString() })}\n`;
  let acquired = false;

  while (!acquired) {
    try {
      const existing = fsImpl.lstatSync(resolvedLock);
      if (existing.isSymbolicLink()) {
        throw new MutationWallError('Outer lock path must not be a symbolic link', {
          code: 'KB_SYMLINK_REJECTED',
        });
      }
    } catch (err) {
      if (err instanceof MutationWallError) throw err;
      if (!err || err.code !== 'ENOENT') throw err;
    }

    try {
      const fd = fsImpl.openSync(resolvedLock, 'wx', 0o600);
      let writeSucceeded = false;
      try {
        fsImpl.writeFileSync(fd, lockPayload, 'utf8');
        if (typeof fsImpl.fsyncSync === 'function') {
          fsImpl.fsyncSync(fd);
        }
        writeSucceeded = true;
      } finally {
        try {
          fsImpl.closeSync(fd);
        } finally {
          if (!writeSucceeded) {
            try {
              fsImpl.unlinkSync(resolvedLock);
            } catch {
              // Best-effort cleanup of partially initialized lock file
            }
          }
        }
      }
      acquired = true;
    } catch (err) {
      if (err && err.code === 'EEXIST') {
        if (Date.now() >= deadline) {
          throw new MutationWallError(`Timed out acquiring outer lock '${resolvedLock}'`, {
            code: 'KB_OUTER_LOCK_TIMEOUT',
          });
        }
        await sleepSyncOrAsync(retryMs);
        continue;
      }
      throw err;
    }
  }

  try {
    return await fn({ lockPath: resolvedLock, nonce });
  } finally {
    try {
      const st = fsImpl.lstatSync(resolvedLock);
      if (!st.isSymbolicLink() && st.isFile()) {
        const current = fsImpl.readFileSync(resolvedLock, 'utf8');
        if (current.includes(nonce)) {
          fsImpl.unlinkSync(resolvedLock);
        }
      }
    } catch {
      // Best-effort release when lock was already cleaned up
    }
  }
}
