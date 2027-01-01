import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { resolveKbHome } from '../core/constants.mjs';
import { parseJsonl, serializeJsonl } from '../core/jsonl.mjs';
import { assertNoRomProseKeys } from './manifest.mjs';

export const ROM_REGISTRY_FILE = 'roms.jsonl';
export const DEFAULT_ROM_RUN_TIMEOUT_MS = 30_000;
export const DEFAULT_ROM_MAX_BUFFER = 4 * 1024 * 1024;

const ROM_ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const ALLOWED_REGISTRY_KEYS = new Set(['romId', 'binary', 'sha256', 'enabled', 'packDir']);

export class RomRunError extends Error {
  constructor(message, { code = 'KB_ROM_DISPATCH_REJECTED', exitCode = undefined, cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'RomRunError';
    this.code = code;
    if (exitCode !== undefined) this.exitCode = exitCode;
  }
}

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function romsRegistryPath(opts = {}) {
  const kbHome = resolveKbHome(opts);
  return path.join(kbHome, ROM_REGISTRY_FILE);
}

function currentUid(opts = {}) {
  if (opts.uid !== undefined) return opts.uid;
  return typeof process.getuid === 'function' ? process.getuid() : 0;
}

function validateRegistryRecord(record) {
  if (!isPlainObject(record)) {
    throw new RomRunError('ROM registry entry must be a plain object', {
      code: 'KB_ROM_REGISTRY_INSECURE',
    });
  }
  assertNoRomProseKeys(record);
  for (const key of Object.keys(record)) {
    if (!ALLOWED_REGISTRY_KEYS.has(key)) {
      throw new RomRunError(`Unexpected property '${key}' in roms.jsonl`, {
        code: 'KB_ROM_REGISTRY_INSECURE',
      });
    }
  }
  if (typeof record.romId !== 'string' || !ROM_ID_RE.test(record.romId)) {
    throw new RomRunError(`Invalid romId '${String(record.romId)}' in roms.jsonl`, {
      code: 'KB_ROM_DISPATCH_REJECTED',
    });
  }
  if (
    typeof record.binary !== 'string' ||
    record.binary.length === 0 ||
    /[\0\r\n]/.test(record.binary) ||
    !path.isAbsolute(record.binary)
  ) {
    throw new RomRunError(`ROM '${record.romId}' binary must be an absolute path`, {
      code: 'KB_ROM_BINARY_NOT_ABSOLUTE',
    });
  }
  if (record.sha256 !== undefined) {
    if (typeof record.sha256 !== 'string' || !SHA256_RE.test(record.sha256)) {
      throw new RomRunError(`ROM '${record.romId}' sha256 must be a 64-char lowercase hex digest`, {
        code: 'KB_ROM_REGISTRY_INSECURE',
      });
    }
  }
  if (record.enabled !== undefined && typeof record.enabled !== 'boolean') {
    throw new RomRunError(`ROM '${record.romId}' enabled flag must be a boolean`, {
      code: 'KB_ROM_REGISTRY_INSECURE',
    });
  }
  if (record.packDir !== undefined) {
    if (
      typeof record.packDir !== 'string' ||
      record.packDir.length === 0 ||
      /[\0\r\n]/.test(record.packDir) ||
      !path.isAbsolute(record.packDir)
    ) {
      throw new RomRunError(`ROM '${record.romId}' packDir must be an absolute path`, {
        code: 'KB_ROM_REGISTRY_INSECURE',
      });
    }
  }
  return Object.freeze({
    romId: record.romId,
    binary: record.binary,
    ...(record.sha256 !== undefined ? { sha256: record.sha256 } : {}),
    enabled: record.enabled !== false,
    ...(record.packDir !== undefined ? { packDir: record.packDir } : {}),
  });
}

function inspectHardenedRegistryFile(filePath, opts = {}) {
  const platform = opts.platform ?? process.platform;
  const checkPosix = platform !== 'win32';
  const expectedUid = currentUid(opts);
  const resolved = path.resolve(filePath);

  let stat;
  try {
    stat = fs.lstatSync(resolved);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw new RomRunError(`Unable to inspect ${ROM_REGISTRY_FILE}: ${err.message}`, {
      code: 'KB_ROM_REGISTRY_INSECURE',
      cause: err,
    });
  }

  if (stat.isSymbolicLink()) {
    throw new RomRunError(`${ROM_REGISTRY_FILE} must not be a symbolic link`, {
      code: 'KB_ROM_REGISTRY_INSECURE',
    });
  }
  if (!stat.isFile()) {
    throw new RomRunError(`${ROM_REGISTRY_FILE} must be a regular file`, {
      code: 'KB_ROM_REGISTRY_INSECURE',
    });
  }

  if (checkPosix) {
    if (stat.uid !== expectedUid) {
      throw new RomRunError(
        `${ROM_REGISTRY_FILE} UID mismatch (expected ${expectedUid}, found ${stat.uid})`,
        { code: 'KB_ROM_REGISTRY_INSECURE' }
      );
    }
    const mode = stat.mode & 0o777;
    if (mode !== 0o600) {
      throw new RomRunError(
        `${ROM_REGISTRY_FILE} permissions 0${mode.toString(8)} must be 0600`,
        { code: 'KB_ROM_REGISTRY_INSECURE' }
      );
    }
  }

  return { resolved, stat };
}

export function readRomRegistry(opts = {}) {
  const filePath = romsRegistryPath(opts);
  const inspected = inspectHardenedRegistryFile(filePath, opts);
  if (inspected === null) return Object.freeze([]);
  const raw = fs.readFileSync(inspected.resolved);
  if (raw.length === 0) return Object.freeze([]);
  const rows = parseJsonl(raw);
  const seen = new Set();
  const validated = [];
  for (const row of rows) {
    const clean = validateRegistryRecord(row);
    if (seen.has(clean.romId)) {
      throw new RomRunError(`Duplicate romId '${clean.romId}' in ${ROM_REGISTRY_FILE}`, {
        code: 'KB_DUPLICATE_ID',
      });
    }
    seen.add(clean.romId);
    validated.push(clean);
  }
  return Object.freeze(validated);
}

export function writeRomRegistry(records, opts = {}) {
  if (!Array.isArray(records)) {
    throw new RomRunError('writeRomRegistry expects an array of ROM registry objects', {
      code: 'KB_ROM_REGISTRY_INSECURE',
    });
  }
  const seen = new Set();
  const validated = [];
  for (const row of records) {
    const clean = validateRegistryRecord(row);
    if (seen.has(clean.romId)) {
      throw new RomRunError(`Duplicate romId '${clean.romId}' in ${ROM_REGISTRY_FILE}`, {
        code: 'KB_DUPLICATE_ID',
      });
    }
    seen.add(clean.romId);
    validated.push(clean);
  }

  const filePath = romsRegistryPath(opts);
  inspectHardenedRegistryFile(filePath, opts);

  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const serialized = serializeJsonl(validated);
  const nonce = crypto.randomBytes(6).toString('hex');
  const tmpPath = path.join(dir, `.${ROM_REGISTRY_FILE}.${process.pid}.${nonce}.tmp`);
  try {
    fs.writeFileSync(tmpPath, serialized, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    if ((opts.platform ?? process.platform) !== 'win32') {
      fs.chmodSync(tmpPath, 0o600);
    }
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // Best-effort cleanup of temp file
    }
    throw err;
  }
  return Object.freeze(validated);
}

function inspectCanonicalBinary(rawBinary, expectedSha256, opts = {}) {
  if (typeof rawBinary !== 'string' || rawBinary.length === 0 || !path.isAbsolute(rawBinary)) {
    throw new RomRunError('ROM binary path must be absolute', {
      code: 'KB_ROM_BINARY_NOT_ABSOLUTE',
    });
  }
  let stat;
  try {
    stat = fs.lstatSync(rawBinary);
  } catch (err) {
    throw new RomRunError(`ROM binary not accessible: ${err.message}`, {
      code: 'KB_ROM_DISPATCH_REJECTED',
      cause: err,
    });
  }
  if (stat.isSymbolicLink()) {
    throw new RomRunError('ROM binary must not be a symbolic link', {
      code: 'KB_SYMLINK_REJECTED',
    });
  }
  if (!stat.isFile()) {
    throw new RomRunError('ROM binary must be a regular file', {
      code: 'KB_ROM_DISPATCH_REJECTED',
    });
  }
  if ((opts.platform ?? process.platform) !== 'win32' && (stat.mode & 0o002) !== 0) {
    throw new RomRunError('ROM binary must not be world-writable', {
      code: 'KB_ROM_REGISTRY_INSECURE',
    });
  }

  const canonicalBinary = fs.realpathSync(rawBinary);
  if (!path.isAbsolute(canonicalBinary)) {
    throw new RomRunError('Canonical ROM binary path must be absolute', {
      code: 'KB_ROM_BINARY_NOT_ABSOLUTE',
    });
  }

  if (typeof expectedSha256 === 'string') {
    const actualSha256 = crypto
      .createHash('sha256')
      .update(fs.readFileSync(canonicalBinary))
      .digest('hex');
    if (actualSha256 !== expectedSha256) {
      throw new RomRunError(
        `ROM binary SHA-256 digest mismatch (expected ${expectedSha256}, got ${actualSha256})`,
        { code: 'KB_ROM_DIGEST_MISMATCH' }
      );
    }
  }

  return canonicalBinary;
}

export async function runRom(romId, args = [], opts = {}) {
  if (typeof romId !== 'string' || !ROM_ID_RE.test(romId)) {
    throw new RomRunError(`Invalid romId '${String(romId)}'`, {
      code: 'KB_ROM_DISPATCH_REJECTED',
    });
  }
  if (!Array.isArray(args)) {
    throw new RomRunError('ROM arguments must be an array of strings', {
      code: 'KB_ROM_DISPATCH_REJECTED',
    });
  }
  const safeArgs = [];
  for (const arg of args) {
    if (typeof arg !== 'string' || arg.includes('\0')) {
      throw new RomRunError('ROM argument must be a string without null bytes', {
        code: 'KB_ROM_DISPATCH_REJECTED',
      });
    }
    safeArgs.push(arg);
  }

  const registry = readRomRegistry(opts);
  const entry = registry.find((item) => item.romId === romId);
  if (!entry) {
    throw new RomRunError(
      `ROM '${romId}' is not registered in user-owned ${ROM_REGISTRY_FILE}`,
      { code: 'KB_ROM_DISPATCH_REJECTED' }
    );
  }
  if (entry.enabled === false) {
    throw new RomRunError(`ROM '${romId}' is disabled in ${ROM_REGISTRY_FILE}`, {
      code: 'KB_ROM_DISPATCH_REJECTED',
    });
  }

  const canonicalBinary = inspectCanonicalBinary(entry.binary, entry.sha256, opts);

  const execOptions = {
    shell: false,
    windowsHide: true,
    timeout: opts.timeoutMs ?? DEFAULT_ROM_RUN_TIMEOUT_MS,
    maxBuffer: opts.maxBuffer ?? DEFAULT_ROM_MAX_BUFFER,
    encoding: 'utf8',
    ...(opts.cwd ? { cwd: opts.cwd } : {}),
    ...(opts.env ? { env: opts.env } : {}),
  };

  if (typeof opts.execFileImpl === 'function') {
    return opts.execFileImpl(canonicalBinary, safeArgs, execOptions);
  }

  return new Promise((resolve, reject) => {
    execFile(canonicalBinary, safeArgs, execOptions, (err, stdout, stderr) => {
      if (err) {
        const exitCode = typeof err.code === 'number' ? err.code : 1;
        reject(
          new RomRunError(`ROM '${romId}' execution failed: ${err.message}`, {
            code: 'KB_ROM_EXEC_FAILED',
            exitCode,
            cause: err,
          })
        );
        return;
      }
      resolve({
        ok: true,
        romId,
        binary: canonicalBinary,
        exitCode: 0,
        stdout: String(stdout ?? ''),
        stderr: String(stderr ?? ''),
      });
    });
  });
}
