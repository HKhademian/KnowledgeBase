import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { computeCanonicalArgsSha256 } from '../security/mutation-wall.mjs';

export const DEFAULT_DRY_RUN_TTL_MS = 5 * 60 * 1000;
export const MAX_STORED_TOKENS = 1000;

export class TokenWallError extends Error {
  constructor(message, { code = 'KB_TOKEN_WALL_ERROR' } = {}) {
    super(message);
    this.name = 'TokenWallError';
    this.code = code;
  }
}

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function assertNoPrototypeKeys(value, pointer = '$') {
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) assertNoPrototypeKeys(value[i], `${pointer}[${i}]`);
    return;
  }
  if (!isPlainObject(value)) return;
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_KEYS.has(key)) {
      throw new TokenWallError(`Prohibited key '${key}' at ${pointer} in mutation arguments`, {
        code: 'KB_PROTOTYPE_KEY',
      });
    }
    assertNoPrototypeKeys(value[key], `${pointer}.${key}`);
  }
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function timingSafeEqualString(a, b) {
  const bufA = Buffer.from(String(a), 'utf8');
  const bufB = Buffer.from(String(b), 'utf8');
  if (bufA.length !== bufB.length) {
    crypto.timingSafeEqual(
      crypto.createHash('sha256').update(bufA).digest(),
      crypto.createHash('sha256').update(bufB).digest()
    );
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function assertOperation(operation) {
  if (typeof operation !== 'string' || operation.trim().length === 0) {
    throw new TokenWallError('operation must be a non-empty string', {
      code: 'KB_TOKEN_INVALID_OPERATION',
    });
  }
  return operation;
}

function assertAttachments(attachments) {
  if (attachments === undefined || attachments === null) return {};
  if (!isPlainObject(attachments)) {
    throw new TokenWallError('attachments must be a plain object', { code: 'KB_TOKEN_INVALID_ATTACHMENT' });
  }
  assertNoPrototypeKeys(attachments, '$.attachments');
  return JSON.parse(JSON.stringify(attachments));
}

/**
 * In-memory single-use token store. Used by long-lived hosts (stdio MCP server) where the
 * dry-run and the confirm step happen inside the same process.
 */
export class MemoryTokenStore {
  constructor() {
    this._records = new Map();
  }

  get size() {
    return this._records.size;
  }

  get(tokenKey) {
    return this._records.get(tokenKey) ?? null;
  }

  set(tokenKey, record) {
    if (this._records.size >= MAX_STORED_TOKENS) {
      const oldest = this._records.keys().next().value;
      if (oldest !== undefined) this._records.delete(oldest);
    }
    this._records.set(tokenKey, record);
  }

  consume(tokenKey) {
    const record = this._records.get(tokenKey);
    if (record === undefined) return null;
    if (record.used === true) return null;
    // Keep a consumed tombstone (until it expires) so replays are reported as replays.
    this._records.set(tokenKey, { ...record, used: true, consumedAt: this._now() });
    return record;
  }

  _now() {
    return Date.now();
  }

  prune(now) {
    for (const [key, record] of this._records.entries()) {
      const expiresAt = Number(record?.expiresAt);
      if (!Number.isFinite(expiresAt) || now >= expiresAt) this._records.delete(key);
    }
  }
}

/**
 * File-backed single-use token store. Used by one-shot CLI processes so a dry-run token issued by
 * one `kb` invocation can be confirmed by a later one. Records are keyed by the SHA-256 of the
 * token (never the token itself), written 0600 inside a 0700 directory, and consumed through an
 * atomic rename so concurrent confirms cannot both succeed.
 */
export class FileTokenStore {
  constructor(opts = {}) {
    if (typeof opts.dir !== 'string' || opts.dir.trim().length === 0 || opts.dir.includes('\0')) {
      throw new TokenWallError('FileTokenStore requires a directory path', {
        code: 'KB_TOKEN_INVALID_STORE',
      });
    }
    this.dir = path.resolve(opts.dir);
    this.now = typeof opts.now === 'function' ? opts.now : () => Date.now();
  }

  _assertPosixSafe(stat, label) {
    if (process.platform === 'win32') return;
    if ((stat.mode & 0o077) !== 0) {
      throw new TokenWallError(`${label} has unsafe permissions (group/other bits must be clear)`, {
        code: 'KB_TOKEN_STORE_INSECURE_PERMS',
      });
    }
    if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) {
      throw new TokenWallError(`${label} is not owned by the current user`, {
        code: 'KB_TOKEN_STORE_BAD_OWNER',
      });
    }
  }

  _assertDirSafe({ allowMissing = false } = {}) {
    let stat;
    try {
      stat = fs.lstatSync(this.dir);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        if (allowMissing) return false;
        throw err;
      }
      throw err;
    }
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      throw new TokenWallError('Mutation token store must be a real directory, not a symlink', {
        code: 'KB_TOKEN_STORE_SYMLINK',
      });
    }
    this._assertPosixSafe(stat, 'Mutation token store directory');
    return true;
  }

  _ensureDir() {
    if (this._assertDirSafe({ allowMissing: true })) return;
    fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    if (process.platform !== 'win32') fs.chmodSync(this.dir, 0o700);
    this._assertDirSafe({ allowMissing: false });
  }

  _recordPath(tokenKey) {
    if (!/^[0-9a-f]{64}$/.test(tokenKey)) {
      throw new TokenWallError('Token store key must be a SHA-256 hex digest', {
        code: 'KB_TOKEN_INVALID_STORE',
      });
    }
    return path.join(this.dir, `${tokenKey}.json`);
  }

  _readRecord(filePath) {
    // Explicit lstatSync closes the Windows gap where fs.constants.O_NOFOLLOW is 0/undefined;
    // O_NOFOLLOW remains enforced atomically on POSIX below.
    let preStat;
    try {
      preStat = fs.lstatSync(filePath);
    } catch (err) {
      if (err && err.code === 'ENOENT') return null;
      throw err;
    }
    if (preStat.isSymbolicLink() || !preStat.isFile()) {
      throw new TokenWallError('Mutation token record must be a regular non-symlink file', {
        code: 'KB_TOKEN_STORE_SYMLINK',
      });
    }
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
    let fd;
    let raw;
    try {
      fd = fs.openSync(filePath, flags);
      const stat = fs.fstatSync(fd);
      if (!stat.isFile()) {
        throw new TokenWallError('Mutation token record must be a regular non-symlink file', {
          code: 'KB_TOKEN_STORE_SYMLINK',
        });
      }
      this._assertPosixSafe(stat, 'Mutation token record');
      raw = fs.readFileSync(fd, 'utf8');
    } catch (err) {
      if (err instanceof TokenWallError) throw err;
      if (err && err.code === 'ENOENT') return null;
      if (err && err.code === 'ELOOP') {
        throw new TokenWallError('Mutation token record must be a regular non-symlink file', {
          code: 'KB_TOKEN_STORE_SYMLINK',
        });
      }
      throw err;
    } finally {
      if (fd !== undefined) {
        try {
          fs.closeSync(fd);
        } catch {
          // best-effort close
        }
      }
    }
    let parsed;
    try {
      parsed = JSON.parse(raw, (key, val) => {
        if (FORBIDDEN_KEYS.has(key)) {
          throw new TokenWallError(`Prohibited key '${key}' in mutation token record`, {
            code: 'KB_PROTOTYPE_KEY',
          });
        }
        return val;
      });
    } catch (err) {
      if (err instanceof TokenWallError) throw err;
      throw new TokenWallError('Mutation token record is not valid JSON', {
        code: 'KB_TOKEN_STORE_CORRUPT',
      });
    }
    if (!isPlainObject(parsed)) {
      throw new TokenWallError('Mutation token record must be a plain object', {
        code: 'KB_TOKEN_STORE_CORRUPT',
      });
    }
    if (
      typeof parsed.operation !== 'string' ||
      parsed.operation.trim().length === 0 ||
      typeof parsed.canonicalArgsSha256 !== 'string' ||
      !/^[0-9a-f]{64}$/.test(parsed.canonicalArgsSha256) ||
      typeof parsed.expiresAt !== 'number' ||
      !Number.isFinite(parsed.expiresAt)
    ) {
      throw new TokenWallError('Mutation token record is missing required fields or has invalid types', {
        code: 'KB_TOKEN_STORE_CORRUPT',
      });
    }
    return parsed;
  }

  set(tokenKey, record) {
    this._ensureDir();
    const filePath = this._recordPath(tokenKey);
    const payload = `${JSON.stringify(record)}\n`;
    const nonce = crypto.randomBytes(6).toString('hex');
    const tmpPath = path.join(this.dir, `.${tokenKey}.${process.pid}.${nonce}.tmp`);
    let fd;
    try {
      fd = fs.openSync(tmpPath, 'wx', 0o600);
      fs.writeFileSync(fd, payload, 'utf8');
      fs.closeSync(fd);
      fd = undefined;
      if (process.platform !== 'win32') fs.chmodSync(tmpPath, 0o600);
      fs.renameSync(tmpPath, filePath);
    } catch (err) {
      if (fd !== undefined) {
        try {
          fs.closeSync(fd);
        } catch {
          // best-effort close
        }
      }
      try {
        if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
      } catch {
        // best-effort cleanup
      }
      throw err;
    }
  }

  get(tokenKey) {
    if (!this._assertDirSafe({ allowMissing: true })) return null;
    const live = this._readRecord(this._recordPath(tokenKey));
    if (live !== null) return live;
    const used = this._readRecord(this._usedPath(tokenKey));
    return used ? { ...used, used: true } : null;
  }

  _usedPath(tokenKey) {
    return path.join(this.dir, `${tokenKey}.used`);
  }

  consume(tokenKey) {
    if (!this._assertDirSafe({ allowMissing: true })) return null;
    const filePath = this._recordPath(tokenKey);
    let record;
    try {
      record = this._readRecord(filePath);
    } catch (err) {
      if (err && err.code === 'ENOENT') return null;
      throw err;
    }
    if (record === null) return null;
    // Atomic rename into a consumed tombstone: exactly one concurrent confirm can win.
    try {
      fs.renameSync(filePath, this._usedPath(tokenKey));
    } catch (err) {
      if (err && err.code === 'ENOENT') return null;
      throw err;
    }
    return record;
  }

  prune() {
    if (!this._assertDirSafe({ allowMissing: true })) return 0;
    let entries;
    try {
      entries = fs.readdirSync(this.dir);
    } catch (err) {
      if (err && err.code === 'ENOENT') return 0;
      throw err;
    }
    const now = this.now();
    let pruned = 0;
    for (const name of entries) {
      const match = /^([0-9a-f]{64})\.(?:json|used)$/.exec(name);
      if (!match) continue;
      try {
        const record = this._readRecord(path.join(this.dir, name));
        const expiresAt = Number(record?.expiresAt);
        if (record && (!Number.isFinite(expiresAt) || now >= expiresAt)) {
          fs.unlinkSync(path.join(this.dir, name));
          pruned += 1;
        }
      } catch {
        // Skip unreadable records during pruning
      }
    }
    return pruned;
  }
}

/**
 * Cryptographically bound 2-step mutation wall shared by the CLI and the stdio MCP server.
 *
 * Every token is a 32-byte random nonce bound to `(operation, canonicalArgsSha256, expiresAt)` and
 * is strictly single-use. Replay, expiry, or any mutation of the arguments between the dry-run
 * and the confirm step fails closed.
 */
export class TokenWall {
  constructor(opts = {}) {
    this.store = opts.store ?? new MemoryTokenStore();
    this.defaultTtlMs = opts.defaultTtlMs ?? DEFAULT_DRY_RUN_TTL_MS;
    if (typeof this.defaultTtlMs !== 'number' || !Number.isFinite(this.defaultTtlMs) || this.defaultTtlMs <= 0) {
      throw new RangeError('defaultTtlMs must be a positive finite number');
    }
    this._now = typeof opts.now === 'function' ? opts.now : () => Date.now();
  }

  issue(operation, args, opts = {}) {
    assertOperation(operation);
    const ttlMs = opts.ttlMs ?? this.defaultTtlMs;
    if (typeof ttlMs !== 'number' || !Number.isFinite(ttlMs) || ttlMs <= 0) {
      throw new RangeError('ttlMs must be a positive finite number');
    }
    const canonicalArgsSha256 = computeCanonicalArgsSha256(args);
    const attachments = assertAttachments(opts.attachments);
    const token = crypto.randomBytes(32).toString('hex');
    const tokenKey = sha256Hex(token);
    const issuedAt = this._now();
    const expiresAt = issuedAt + ttlMs;

    if (typeof this.store.prune === 'function') this.store.prune(issuedAt);
    this.store.set(tokenKey, { operation, canonicalArgsSha256, issuedAt, expiresAt, attachments });

    return {
      dryRunToken: token,
      operation,
      canonicalArgsSha256,
      issuedAt,
      expiresAt,
    };
  }

  precheck(token, operation, opts = {}) {
    assertOperation(operation);
    if (typeof token !== 'string' || token.trim().length === 0) {
      throw new TokenWallError('Missing dryRunToken for mutating operation', {
        code: 'KB_TOKEN_MISSING',
      });
    }
    const tokenKey = sha256Hex(token.trim());
    const record = this.store.get(tokenKey);
    if (!record) {
      throw new TokenWallError('Invalid or unknown dryRunToken', { code: 'KB_TOKEN_MISSING' });
    }
    if (record.used === true) {
      throw new TokenWallError('dryRunToken has already been consumed (replay blocked)', {
        code: 'KB_TOKEN_REPLAY',
      });
    }
    const expiresAt = Number(record.expiresAt);
    if (!Number.isFinite(expiresAt) || this._now() >= expiresAt) {
      throw new TokenWallError('dryRunToken has expired', { code: 'KB_TOKEN_EXPIRED' });
    }
    if (!timingSafeEqualString(record.operation, operation)) {
      throw new TokenWallError('dryRunToken does not match bound operation', {
        code: 'KB_TOKEN_MISMATCH',
      });
    }
    if (
      opts &&
      opts.sourceId !== undefined &&
      isPlainObject(record.attachments) &&
      typeof record.attachments.sourceId === 'string' &&
      !timingSafeEqualString(record.attachments.sourceId, opts.sourceId)
    ) {
      throw new TokenWallError('dryRunToken does not match bound sourceId', {
        code: 'KB_TOKEN_MISMATCH',
      });
    }
    if (
      opts &&
      opts.entryId !== undefined &&
      isPlainObject(record.attachments) &&
      typeof record.attachments.entryId === 'string' &&
      !timingSafeEqualString(record.attachments.entryId, opts.entryId)
    ) {
      throw new TokenWallError('dryRunToken does not match bound entryId', {
        code: 'KB_TOKEN_MISMATCH',
      });
    }
  }

  consume(token, operation, args) {
    assertOperation(operation);
    if (typeof token !== 'string' || token.trim().length === 0) {
      throw new TokenWallError('Missing dryRunToken for mutating operation', {
        code: 'KB_TOKEN_MISSING',
      });
    }
    const tokenKey = sha256Hex(token.trim());
    // Peek before consuming so a mismatched attempt does not burn a legitimately issued token;
    // the store's atomic consume below still guarantees strict single use under concurrency.
    const record = this.store.get(tokenKey);
    if (!record) {
      throw new TokenWallError('Invalid or unknown dryRunToken', { code: 'KB_TOKEN_MISSING' });
    }
    if (record.used === true) {
      throw new TokenWallError('dryRunToken has already been consumed (replay blocked)', {
        code: 'KB_TOKEN_REPLAY',
      });
    }
    const now = this._now();
    const expiresAt = Number(record.expiresAt);
    if (!Number.isFinite(expiresAt) || now >= expiresAt) {
      throw new TokenWallError('dryRunToken has expired', { code: 'KB_TOKEN_EXPIRED' });
    }
    const actualSha = computeCanonicalArgsSha256(args);
    const opMatches = timingSafeEqualString(record.operation, operation);
    const argsMatch = timingSafeEqualString(record.canonicalArgsSha256, actualSha);
    if (!opMatches || !argsMatch) {
      throw new TokenWallError('dryRunToken does not match bound operation or canonicalArgsSha256', {
        code: 'KB_TOKEN_MISMATCH',
      });
    }
    const consumedRecord = this.store.consume(tokenKey);
    if (!consumedRecord) {
      throw new TokenWallError('dryRunToken has already been consumed (replay blocked)', {
        code: 'KB_TOKEN_REPLAY',
      });
    }
    return {
      ok: true,
      operation: record.operation,
      canonicalArgsSha256: record.canonicalArgsSha256,
      consumedAt: now,
      attachments: isPlainObject(record.attachments) ? record.attachments : {},
    };
  }
}

/**
 * Runs a 2-step guarded mutation.
 *
 * - `args.dryRun === true` → executes `preview()`, issues a bound token and returns the dry-run
 *   envelope (including the preview and server-side attachments needed to finish the mutation).
 * - otherwise, when `required` is true → consumes `args.dryRunToken` bound to `boundArgs` and
 *   executes `commit(attachments)`.
 * - otherwise (unguarded local mutation) → executes `commit({})` directly.
 */
export async function runGuardedMutation({
  wall,
  operation,
  args,
  boundArgs,
  required,
  preview,
  commit,
  onIssue,
}) {
  const bound = boundArgs ?? args;
  if (args && args.dryRun === true) {
    if (args.dryRunToken !== undefined && args.dryRunToken !== null) {
      throw new TokenWallError('dryRun preview must not carry a dryRunToken', {
        code: 'KB_TOKEN_INVALID_REQUEST',
      });
    }
    const previewResult = await preview();
    const issued = wall.issue(operation, bound, { attachments: previewResult?.attachments });
    if (typeof onIssue === 'function') onIssue(issued);
    const { attachments, ...safePreview } = previewResult ?? {};
    return {
      dryRun: true,
      requiresConfirmation: true,
      operation,
      dryRunToken: issued.dryRunToken,
      canonicalArgsSha256: issued.canonicalArgsSha256,
      issuedAt: issued.issuedAt,
      expiresAt: issued.expiresAt,
      next: `Re-issue the identical ${operation} call with dryRun=false and this single-use dryRunToken to confirm.`,
      preview: safePreview ?? null,
    };
  }

  if (required || (args && args.dryRunToken !== undefined && args.dryRunToken !== null)) {
    const consumed = wall.consume(args?.dryRunToken, operation, bound);
    return {
      dryRun: false,
      confirmed: true,
      operation,
      canonicalArgsSha256: consumed.canonicalArgsSha256,
      result: await commit(consumed.attachments ?? {}),
    };
  }

  return {
    dryRun: false,
    confirmed: false,
    operation,
    result: await commit({}),
  };
}

export function omitConfirmKeys(args, keys = ['dryRun', 'dryRunToken']) {
  const out = {};
  if (!isPlainObject(args)) return out;
  for (const key of Object.keys(args)) {
    if (keys.includes(key)) continue;
    if (FORBIDDEN_KEYS.has(key)) {
      throw new TokenWallError(`Prohibited key '${key}' in mutation arguments`, {
        code: 'KB_PROTOTYPE_KEY',
      });
    }
    out[key] = args[key];
  }
  assertNoPrototypeKeys(out);
  return out;
}
