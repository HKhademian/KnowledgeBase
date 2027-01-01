import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

import {
  DAEMON_IDLE_TIMEOUT_MS,
  DAEMON_IDLE_TIMEOUT_MAX_MS,
  DAEMON_IDLE_TIMEOUT_MIN_MS,
  DAEMON_IPC_METHODS,
  DAEMON_MAX_OLD_SPACE_MB,
  DAEMON_METADATA_THROTTLE_MS,
  E_ALREADY_RUNNING,
  IdleTimeoutError,
  VAULT_AUTO_LOCK_MS,
  detectLegacySocketPath,
  parseIdleTimeout,
  resolveIdleTimeoutPrecedence,
} from '../core/constants.mjs';
import {
  ensureInstanceStorage,
  readBindings,
  readDaemonConfig,
  writeDaemonMetadata,
} from '../config/registries.mjs';
import { parseJsonObject } from '../core/json.mjs';
import { parseJsonl } from '../core/jsonl.mjs';
import { queryPack } from '../pack/query.mjs';
import { joinEntryRollups } from '../drivers/normalize.mjs';
import {
  DEFAULT_MAX_FRAME_BYTES,
  DaemonRequestError,
  DaemonSecurityError,
  assertZeroTcpOptions,
  boundSocketIdentityMatches,
  captureBoundSocketIdentity,
  createIpcNetServer,
  ensureSafeSocketDir,
  hardenBoundSocketFile,
  hardenWindowsPipeAcl,
  isDaemonSecurityError,
  resolveCurrentUid,
  resolveDaemonEndpoint,
  validateUnixSocketPath,
  validateWindowsPipePath,
  verifySafeSocketDir,
  verifyWindowsPipeAcl,
} from './ipc-transport.mjs';
import {
  generateDaemonToken,
  ownsDaemonTokenFile,
  verifyDaemonToken,
  writeDaemonTokenFile,
} from './token-auth.mjs';

export { DAEMON_IDLE_TIMEOUT_MS, DAEMON_IPC_METHODS, DAEMON_MAX_OLD_SPACE_MB, VAULT_AUTO_LOCK_MS };

export const DAEMON_NODE_MEMORY_FLAG = `--max-old-space-size=${DAEMON_MAX_OLD_SPACE_MB}`;
export const DAEMON_NODE_EXEC_ARGS = Object.freeze([DAEMON_NODE_MEMORY_FLAG]);

const DEFAULT_CACHE_MAX_ENTRIES = 256;
const DEFAULT_CACHE_MAX_BYTES = 32 * 1024 * 1024;
const DEFAULT_REF_CACHE_MAX_ENTRIES = 512;
const DEFAULT_MAX_SECRETS = 256;

const ALLOWED_METHODS_SET = new Set(DAEMON_IPC_METHODS);
const GIT_SHA_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/i;

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function deepFreeze(value) {
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      deepFreeze(value[i]);
    }
    return Object.freeze(value);
  }
  if (isPlainObject(value)) {
    for (const key of Object.keys(value)) {
      deepFreeze(value[key]);
    }
    return Object.freeze(value);
  }
  return value;
}

export class DaemonIndexLruCache {
  constructor(opts = {}) {
    const maxEntries = opts.maxEntries ?? DEFAULT_CACHE_MAX_ENTRIES;
    const maxBytes = opts.maxBytes ?? DEFAULT_CACHE_MAX_BYTES;

    if (!Number.isInteger(maxEntries) || maxEntries < 1) {
      throw new RangeError('maxEntries must be a positive integer');
    }
    if (!Number.isInteger(maxBytes) || maxBytes < 64) {
      throw new RangeError('maxBytes must be an integer >= 64');
    }

    this.maxEntries = maxEntries;
    this.maxBytes = maxBytes;
    this._map = new Map();
    this._bytes = 0;
    this._evictionCount = 0;
    this._hitCount = 0;
    this._missCount = 0;
  }

  get size() {
    return this._map.size;
  }

  get bytes() {
    return this._bytes;
  }

  get evictionCount() {
    return this._evictionCount;
  }

  get hitCount() {
    return this._hitCount;
  }

  get missCount() {
    return this._missCount;
  }

  keys() {
    return [...this._map.keys()];
  }

  has(key) {
    return this._map.has(key);
  }

  set(key, payload) {
    if (typeof key !== 'string' || key.trim().length === 0) {
      throw new DaemonRequestError('Cache key must be a non-empty string', {
        code: 'KB_DAEMON_INVALID_CACHE_KEY',
      });
    }
    if (payload === undefined) {
      throw new DaemonRequestError('Cache payload must not be undefined', {
        code: 'KB_DAEMON_INVALID_CACHE_VALUE',
      });
    }

    const serialized = JSON.stringify(payload);
    if (typeof serialized !== 'string') {
      throw new DaemonRequestError('Cache payload must be JSON-serializable', {
        code: 'KB_DAEMON_INVALID_CACHE_VALUE',
      });
    }

    const byteLength = Buffer.byteLength(serialized, 'utf8');
    if (byteLength > this.maxBytes) {
      throw new DaemonRequestError(
        `Index entry (${byteLength} bytes) exceeds cache maxBytes (${this.maxBytes} bytes)`,
        { code: 'KB_DAEMON_CACHE_ENTRY_TOO_LARGE' }
      );
    }

    if (this._map.has(key)) {
      const existing = this._map.get(key);
      this._bytes -= existing.byteLength;
      this._map.delete(key);
    }

    while (
      this._map.size > 0 &&
      (this._map.size >= this.maxEntries || this._bytes + byteLength > this.maxBytes)
    ) {
      const oldestKey = this._map.keys().next().value;
      if (oldestKey === undefined) break;
      const evicted = this._map.get(oldestKey);
      this._map.delete(oldestKey);
      this._bytes -= evicted.byteLength;
      this._evictionCount += 1;
    }

    const immutableValue = deepFreeze(JSON.parse(serialized));
    const record = Object.freeze({
      key,
      value: immutableValue,
      serialized,
      byteLength,
    });

    this._map.set(key, record);
    this._bytes += byteLength;
    return record;
  }

  getRecord(key) {
    if (typeof key !== 'string' || !this._map.has(key)) {
      this._missCount += 1;
      return undefined;
    }
    const record = this._map.get(key);
    this._map.delete(key);
    this._map.set(key, record);
    this._hitCount += 1;
    return record;
  }

  get(key) {
    const record = this.getRecord(key);
    return record ? record.value : undefined;
  }

  delete(key) {
    const existing = this._map.get(key);
    if (!existing) return false;
    this._bytes -= existing.byteLength;
    this._map.delete(key);
    return true;
  }

  clear() {
    this._map.clear();
    this._bytes = 0;
  }

  stats() {
    return {
      entries: this._map.size,
      maxEntries: this.maxEntries,
      bytes: this._bytes,
      maxBytes: this.maxBytes,
      evictionCount: this._evictionCount,
      hitCount: this._hitCount,
      missCount: this._missCount,
    };
  }
}

function defaultIsPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) {
    return false;
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    if (err && err.code === 'EPERM') {
      return true;
    }
    return false;
  }
}

function resolveServerIdleConfig(opts, paths) {
  if (opts.idleTimeoutMs !== undefined) {
    if (opts.idleTimeoutMs === null) {
      return { idleTimeoutMs: null, disabled: true, source: 'option' };
    }
    if (
      typeof opts.idleTimeoutMs !== 'number' ||
      !Number.isSafeInteger(opts.idleTimeoutMs) ||
      opts.idleTimeoutMs < DAEMON_IDLE_TIMEOUT_MIN_MS ||
      opts.idleTimeoutMs > DAEMON_IDLE_TIMEOUT_MAX_MS
    ) {
      throw new IdleTimeoutError(
        `idleTimeoutMs must be null or an integer within ${DAEMON_IDLE_TIMEOUT_MIN_MS}..${DAEMON_IDLE_TIMEOUT_MAX_MS} ms`
      );
    }
    return { idleTimeoutMs: opts.idleTimeoutMs, disabled: false, source: 'option' };
  }

  const finish = (parsed, source) => ({
    idleTimeoutMs: parsed.disabled ? null : parsed.idleTimeoutMs,
    disabled: parsed.disabled,
    source,
  });

  if (opts.idleTimeout !== undefined && opts.idleTimeout !== null) {
    return finish(
      parseIdleTimeout(opts.idleTimeout, { allowDisabled: true, allowUnset: false }),
      'cli'
    );
  }

  const env = opts.env ?? process.env;
  const envValue = env?.KB_DAEMON_IDLE_TIMEOUT;
  if (envValue !== undefined && envValue !== null && envValue !== '') {
    return finish(
      parseIdleTimeout(envValue, { allowDisabled: true, allowUnset: false }),
      'env'
    );
  }

  let configValue;
  try {
    const config = readDaemonConfig({
      ...opts,
      home: paths.kbHome,
      instance: paths.instance,
      platform: paths.platform,
      uid: opts.uid,
    });
    if (config && typeof config.idleTimeout === 'string') configValue = config.idleTimeout;
  } catch (err) {
    if (opts.ignoreConfigErrors !== true) throw err;
  }
  if (configValue !== undefined) {
    return finish(parseIdleTimeout(configValue, { allowDisabled: true, allowUnset: false }), 'config');
  }

  let bindingValue;
  try {
    const rows = readBindings({
      ...opts,
      home: paths.kbHome,
      instance: paths.instance,
      platform: paths.platform,
      uid: opts.uid,
    });
    const matching = rows.filter(
      (row) => row.instance === paths.instance && typeof row.idleTimeout === 'string'
    );
    if (matching.length > 0) {
      const cwdCandidate =
        typeof opts.cwd === 'string' ? path.resolve(opts.cwd) : null;
      const preferred = cwdCandidate
        ? matching.find((row) => {
            const normalized = path.resolve(row.dir);
            return cwdCandidate === normalized || cwdCandidate.startsWith(`${normalized}${path.sep}`);
          })
        : null;
      bindingValue = (preferred ?? matching[0]).idleTimeout;
    }
  } catch (err) {
    if (opts.ignoreBindingErrors !== true) throw err;
  }
  if (bindingValue !== undefined) {
    return finish(parseIdleTimeout(bindingValue, { allowDisabled: true, allowUnset: false }), 'binding');
  }

  return finish(
    parseIdleTimeout('60m', { allowDisabled: true, allowUnset: false }),
    'default'
  );
}

function ensureSafeRegularDir(dirPath) {
  const resolved = path.resolve(dirPath);
  let stat = null;
  try {
    stat = fs.lstatSync(resolved);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') {
      throw err;
    }
  }

  if (stat !== null) {
    if (stat.isSymbolicLink()) {
      throw new DaemonSecurityError(`Directory must not be a symbolic link: ${resolved}`, {
        code: 'KB_DAEMON_PID_SYMLINK',
      });
    }
    if (!stat.isDirectory()) {
      throw new DaemonSecurityError(`Expected directory path: ${resolved}`, {
        code: 'KB_DAEMON_PID_NOT_FILE',
      });
    }
    return resolved;
  }

  fs.mkdirSync(resolved, { recursive: true, mode: 0o700 });
  const created = fs.lstatSync(resolved);
  if (created.isSymbolicLink() || !created.isDirectory()) {
    throw new DaemonSecurityError(`Directory failed post-creation lstat check: ${resolved}`, {
      code: 'KB_DAEMON_PID_SYMLINK',
    });
  }
  return resolved;
}

function safeUnlinkNonSymlinkFile(filePath, { allowSocket = false, uid = undefined, checkPosix = true } = {}) {
  const resolved = path.resolve(filePath);
  let stat;
  try {
    stat = fs.lstatSync(resolved);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return false;
    }
    throw err;
  }

  if (stat.isSymbolicLink()) {
    throw new DaemonSecurityError(`Refusing to unlink symbolic link runtime file: ${resolved}`, {
      code: allowSocket ? 'KB_DAEMON_SOCKET_SYMLINK' : 'KB_DAEMON_PID_SYMLINK',
    });
  }

  if (allowSocket) {
    if (!stat.isSocket()) {
      throw new DaemonSecurityError(`Expected Unix socket at runtime socket path: ${resolved}`, {
        code: 'KB_DAEMON_SOCKET_NOT_SOCKET',
      });
    }
  } else if (!stat.isFile()) {
    throw new DaemonSecurityError(`Expected regular runtime file: ${resolved}`, {
      code: 'KB_DAEMON_PID_NOT_FILE',
    });
  }

  if (checkPosix && uid !== undefined && stat.uid !== uid) {
    throw new DaemonSecurityError(
      `Runtime file UID mismatch during cleanup (expected ${uid}, found ${stat.uid})`,
      { code: allowSocket ? 'KB_DAEMON_SOCKET_UID_MISMATCH' : 'KB_DAEMON_PID_UID_MISMATCH' }
    );
  }

  try {
    fs.unlinkSync(resolved);
    return true;
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return false;
    }
    throw err;
  }
}

function writeAtomicPidFile(pidFilePath, pid, { checkPosix, currentUid }) {
  const resolvedPath = path.resolve(pidFilePath);
  ensureSafeRegularDir(path.dirname(resolvedPath));

  const tmpPath = `${resolvedPath}.tmp.${pid}.${crypto.randomBytes(6).toString('hex')}`;
  let fd = null;
  try {
    fd = fs.openSync(tmpPath, 'wx', 0o600);
    if (checkPosix) {
      fs.fchmodSync(fd, 0o600);
    }
    fs.writeFileSync(fd, `${pid}\n`, 'utf8');
    fs.closeSync(fd);
    fd = null;

    const tmpStat = fs.lstatSync(tmpPath);
    if (tmpStat.isSymbolicLink() || !tmpStat.isFile()) {
      throw new DaemonSecurityError('Temporary PID file failed lstat verification', {
        code: 'KB_DAEMON_PID_SYMLINK',
      });
    }

    try {
      const targetStat = fs.lstatSync(resolvedPath);
      if (targetStat.isSymbolicLink()) {
        throw new DaemonSecurityError('Symbolic link race detected on daemon PID file', {
          code: 'KB_DAEMON_PID_SYMLINK',
        });
      }
    } catch (err) {
      if (isDaemonSecurityError(err)) throw err;
      if (!err || err.code !== 'ENOENT') throw err;
    }

    fs.renameSync(tmpPath, resolvedPath);
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close error
      }
    }
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // Ignore temp file unlink error
    }
    throw err;
  }

  const finalStat = fs.lstatSync(resolvedPath);
  if (finalStat.isSymbolicLink()) {
    throw new DaemonSecurityError('Daemon PID file is a symbolic link after write', {
      code: 'KB_DAEMON_PID_SYMLINK',
    });
  }
  if (!finalStat.isFile()) {
    throw new DaemonSecurityError('Daemon PID file is not a regular file after write', {
      code: 'KB_DAEMON_PID_NOT_FILE',
    });
  }
  if (checkPosix) {
    if (finalStat.uid !== currentUid) {
      throw new DaemonSecurityError(
        `Daemon PID file UID mismatch (expected ${currentUid}, found ${finalStat.uid})`,
        { code: 'KB_DAEMON_PID_UID_MISMATCH' }
      );
    }
    const mode = finalStat.mode & 0o777;
    if (mode !== 0o600) {
      throw new DaemonSecurityError(
        `Daemon PID file mode must be 0600 (found 0${mode.toString(8)})`,
        { code: 'KB_DAEMON_PID_MODE_INVALID' }
      );
    }
  }

  return resolvedPath;
}

function probeLiveSocketListenerStatus(socketPath, timeoutMs = 80) {
  return new Promise((resolve) => {
    let done = false;
    let sock = null;
    const settle = (status) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (sock && !sock.destroyed) sock.destroy();
      resolve(status);
    };
    const timer = setTimeout(() => settle({ alive: true, code: 'ETIMEDOUT' }), timeoutMs);
    timer.unref?.();
    try {
      sock = net.createConnection({ path: socketPath });
    } catch (err) {
      settle({ alive: false, code: err?.code ?? 'EUNKNOWN' });
      return;
    }
    sock.once('connect', () => settle({ alive: true, code: null }));
    sock.once('error', (err) => settle({ alive: false, code: err?.code ?? 'EUNKNOWN' }));
  });
}

function probeLiveSocketListener(socketPath, timeoutMs = 80) {
  return probeLiveSocketListenerStatus(socketPath, timeoutMs).then((status) => status.alive);
}

function validateSafeGitRefName(ref) {
  if (typeof ref !== 'string' || ref.trim().length === 0) {
    throw new DaemonRequestError('Git ref must be a non-empty string', {
      code: 'KB_DAEMON_INVALID_REF',
    });
  }
  if (
    ref.includes('\0') ||
    ref.includes('\r') ||
    ref.includes('\n') ||
    ref.includes('\\') ||
    ref.startsWith('/') ||
    ref.endsWith('/') ||
    ref.includes('//') ||
    ref.includes('..') ||
    ref.endsWith('.lock')
  ) {
    throw new DaemonSecurityError(`Unsafe Git ref path rejected: '${ref}'`, {
      code: 'KB_DAEMON_UNSAFE_REF',
    });
  }
  if (ref !== 'HEAD' && !ref.startsWith('refs/')) {
    throw new DaemonSecurityError(
      `Git ref must be 'HEAD' or under 'refs/' (received '${ref}')`,
      { code: 'KB_DAEMON_UNSAFE_REF' }
    );
  }
  const parts = ref.split('/');
  for (const seg of parts) {
    if (!seg || seg === '.' || seg === '..') {
      throw new DaemonSecurityError(`Invalid Git ref segment in '${ref}'`, {
        code: 'KB_DAEMON_UNSAFE_REF',
      });
    }
  }
  return ref;
}

function statNonSymlinkFileOrMissing(baseDir, relPosixPath) {
  const segments = relPosixPath.split('/');
  let current = baseDir;
  for (let i = 0; i < segments.length - 1; i += 1) {
    current = path.join(current, segments[i]);
    let dirStat;
    try {
      dirStat = fs.lstatSync(current);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        return null;
      }
      throw err;
    }
    if (dirStat.isSymbolicLink()) {
      throw new DaemonSecurityError(`Symbolic link prohibited inside bare repository: ${current}`, {
        code: 'KB_DAEMON_REPO_SYMLINK',
      });
    }
    if (!dirStat.isDirectory()) {
      return null;
    }
  }

  const targetPath = path.join(current, segments[segments.length - 1]);
  let stat;
  try {
    stat = fs.lstatSync(targetPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return null;
    }
    throw err;
  }

  if (stat.isSymbolicLink()) {
    throw new DaemonSecurityError(`Symbolic link ref prohibited inside bare repository: ${targetPath}`, {
      code: 'KB_DAEMON_REPO_SYMLINK',
    });
  }
  if (!stat.isFile()) {
    throw new DaemonRequestError(`Expected regular ref file at: ${targetPath}`, {
      code: 'KB_DAEMON_INVALID_REPO',
    });
  }

  return { path: targetPath, stat };
}

function lookupRefInPackedRefs(packedRefsText, targetRef) {
  const lines = packedRefsText.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (!line || line.startsWith('#') || line.startsWith('^')) {
      continue;
    }
    const spaceIdx = line.indexOf(' ');
    if (spaceIdx <= 0) continue;
    const sha = line.slice(0, spaceIdx).trim();
    const refName = line.slice(spaceIdx + 1).trim();
    if (refName === targetRef && GIT_SHA_RE.test(sha)) {
      return sha.toLowerCase();
    }
  }
  return null;
}

function statSignatureMatches(stat, snap) {
  return (
    stat.ino === snap.ino &&
    stat.size === snap.size &&
    stat.mtimeMs === snap.mtimeMs &&
    stat.ctimeMs === snap.ctimeMs
  );
}

function createBareRepoRefChecker({ maxEntries = DEFAULT_REF_CACHE_MAX_ENTRIES } = {}) {
  const refMap = new Map();

  function remember(cacheKey, record) {
    if (refMap.has(cacheKey)) {
      refMap.delete(cacheKey);
    } else if (refMap.size >= maxEntries) {
      const oldest = refMap.keys().next().value;
      if (oldest !== undefined) refMap.delete(oldest);
    }
    refMap.set(cacheKey, record);
  }

  function check(repoPath, ref = 'HEAD') {
    const startNs = process.hrtime.bigint();

    if (typeof repoPath !== 'string' || repoPath.trim().length === 0 || repoPath.includes('\0')) {
      throw new DaemonRequestError('repoPath must be a non-empty valid path string', {
        code: 'KB_DAEMON_INVALID_REPO',
      });
    }

    const safeRef = validateSafeGitRefName(ref);
    const resolvedRepo = path.resolve(repoPath);
    const cacheKey = `${resolvedRepo}\0${safeRef}`;

    const cached = refMap.get(cacheKey);
    if (cached !== undefined) {
      try {
        let valid = true;

        if (cached.headSnap !== null) {
          const hStat = fs.lstatSync(cached.headSnap.path);
          if (hStat.isSymbolicLink() || !statSignatureMatches(hStat, cached.headSnap)) {
            valid = false;
          }
        }

        if (valid && cached.looseSnap !== null) {
          const lStat = fs.lstatSync(cached.looseSnap.path);
          if (lStat.isSymbolicLink() || !statSignatureMatches(lStat, cached.looseSnap)) {
            valid = false;
          }
        } else if (valid && cached.targetLoosePath !== null) {
          try {
            fs.lstatSync(cached.targetLoosePath);
            valid = false;
          } catch (err) {
            if (!err || err.code !== 'ENOENT') {
              valid = false;
            }
          }
        }

        if (valid && cached.packedSnap !== null) {
          const pStat = fs.lstatSync(cached.packedSnap.path);
          if (pStat.isSymbolicLink() || !statSignatureMatches(pStat, cached.packedSnap)) {
            valid = false;
          }
        } else if (valid && cached.checkPackedAbsence) {
          try {
            fs.lstatSync(cached.packedRefsPath);
            valid = false;
          } catch (err) {
            if (!err || err.code !== 'ENOENT') {
              valid = false;
            }
          }
        }

        if (valid) {
          refMap.delete(cacheKey);
          refMap.set(cacheKey, cached);
          const durationMs = Number(process.hrtime.bigint() - startNs) / 1e6;
          return {
            repoPath: resolvedRepo,
            ref: safeRef,
            targetRef: cached.targetRef,
            sha: cached.sha,
            cached: true,
            durationMs,
          };
        }
      } catch (err) {
        if (isDaemonSecurityError(err)) {
          throw err;
        }
        refMap.delete(cacheKey);
      }
    }

    let repoStat;
    try {
      repoStat = fs.lstatSync(resolvedRepo);
    } catch (err) {
      throw new DaemonRequestError(`Bare repository path not found: ${resolvedRepo}`, {
        code: 'KB_DAEMON_REPO_NOT_FOUND',
        cause: err,
      });
    }
    if (repoStat.isSymbolicLink()) {
      throw new DaemonSecurityError(`Bare repository root must not be a symbolic link: ${resolvedRepo}`, {
        code: 'KB_DAEMON_REPO_SYMLINK',
      });
    }
    if (!repoStat.isDirectory()) {
      throw new DaemonRequestError(`Bare repository path is not a directory: ${resolvedRepo}`, {
        code: 'KB_DAEMON_INVALID_REPO',
      });
    }

    let targetRef = safeRef;
    let headSnap = null;
    let directSha = null;

    if (safeRef === 'HEAD') {
      const headInfo = statNonSymlinkFileOrMissing(resolvedRepo, 'HEAD');
      if (!headInfo) {
        throw new DaemonRequestError(`Missing HEAD in bare repository: ${resolvedRepo}`, {
          code: 'KB_DAEMON_INVALID_REPO',
        });
      }
      headSnap = {
        path: headInfo.path,
        ino: headInfo.stat.ino,
        size: headInfo.stat.size,
        mtimeMs: headInfo.stat.mtimeMs,
        ctimeMs: headInfo.stat.ctimeMs,
      };
      const headRaw = fs.readFileSync(headInfo.path, 'utf8').trim();
      if (headRaw.startsWith('ref:')) {
        targetRef = validateSafeGitRefName(headRaw.slice(4).trim());
      } else if (GIT_SHA_RE.test(headRaw)) {
        directSha = headRaw.toLowerCase();
      } else {
        throw new DaemonRequestError(`Malformed HEAD contents in bare repository: ${resolvedRepo}`, {
          code: 'KB_DAEMON_INVALID_REPO',
        });
      }
    }

    let sha = directSha;
    let looseSnap = null;
    let targetLoosePath = null;
    let packedSnap = null;
    let checkPackedAbsence = false;
    const packedRefsPath = path.join(resolvedRepo, 'packed-refs');

    if (sha === null) {
      const looseInfo = statNonSymlinkFileOrMissing(resolvedRepo, targetRef);
      if (looseInfo !== null) {
        const rawSha = fs.readFileSync(looseInfo.path, 'utf8').trim();
        if (!GIT_SHA_RE.test(rawSha)) {
          throw new DaemonRequestError(`Malformed loose ref SHA in ${targetRef}`, {
            code: 'KB_DAEMON_INVALID_REPO',
          });
        }
        sha = rawSha.toLowerCase();
        looseSnap = {
          path: looseInfo.path,
          ino: looseInfo.stat.ino,
          size: looseInfo.stat.size,
          mtimeMs: looseInfo.stat.mtimeMs,
          ctimeMs: looseInfo.stat.ctimeMs,
        };
      } else {
        targetLoosePath = path.join(resolvedRepo, ...targetRef.split('/'));
        const packedInfo = statNonSymlinkFileOrMissing(resolvedRepo, 'packed-refs');
        if (packedInfo !== null) {
          const packedRaw = fs.readFileSync(packedInfo.path, 'utf8');
          sha = lookupRefInPackedRefs(packedRaw, targetRef);
          packedSnap = {
            path: packedInfo.path,
            ino: packedInfo.stat.ino,
            size: packedInfo.stat.size,
            mtimeMs: packedInfo.stat.mtimeMs,
            ctimeMs: packedInfo.stat.ctimeMs,
          };
        } else {
          checkPackedAbsence = true;
          sha = null;
        }
      }
    }

    remember(cacheKey, {
      targetRef,
      sha,
      headSnap,
      looseSnap,
      targetLoosePath,
      packedSnap,
      packedRefsPath,
      checkPackedAbsence,
    });

    const durationMs = Number(process.hrtime.bigint() - startNs) / 1e6;
    return {
      repoPath: resolvedRepo,
      ref: safeRef,
      targetRef,
      sha,
      cached: false,
      durationMs,
    };
  }

  function clear() {
    refMap.clear();
  }

  return { check, clear };
}

function stripBodyFromLeanEntry(entry) {
  if (!isPlainObject(entry)) {
    return entry;
  }
  const clean = {};
  for (const key of Object.keys(entry)) {
    if (key === 'bodyMd' || key === '_bodyMd') continue;
    clean[key] = entry[key];
  }
  return clean;
}

function loadLeanPackIndexFromDir(packDir) {
  if (typeof packDir !== 'string' || packDir.trim().length === 0 || packDir.includes('\0')) {
    throw new DaemonRequestError('packDir must be a valid directory path', {
      code: 'KB_DAEMON_INVALID_PACK_DIR',
    });
  }
  const resolvedRoot = path.resolve(packDir);
  const rootStat = fs.lstatSync(resolvedRoot);
  if (rootStat.isSymbolicLink()) {
    throw new DaemonSecurityError(`Pack root must not be a symbolic link: ${resolvedRoot}`, {
      code: 'KB_DAEMON_PACK_SYMLINK',
    });
  }
  if (!rootStat.isDirectory()) {
    throw new DaemonRequestError(`Pack path is not a directory: ${resolvedRoot}`, {
      code: 'KB_DAEMON_INVALID_PACK_DIR',
    });
  }

  const packFile = path.join(resolvedRoot, 'pack.json');
  const packStat = fs.lstatSync(packFile);
  if (packStat.isSymbolicLink() || !packStat.isFile()) {
    throw new DaemonSecurityError('pack.json must be a regular non-symlink file', {
      code: 'KB_DAEMON_PACK_SYMLINK',
    });
  }
  let pack;
  try {
    pack = parseJsonObject(fs.readFileSync(packFile), { schema: 'pack' });
  } catch (err) {
    if (err?.code === 'KB_VALIDATION_ERROR') throw err;
    throw new DaemonRequestError(`pack.json must contain a valid JSON object: ${err.message}`, {
      code: 'KB_DAEMON_INVALID_PACK_MANIFEST',
      cause: err,
    });
  }

  const indexDir = path.join(resolvedRoot, 'index');
  let entries = [];
  let tombstones = [];
  let categories = [];
  let tags = [];
  let phrases = [];

  try {
    const idxStat = fs.lstatSync(indexDir);
    if (idxStat.isSymbolicLink()) {
      throw new DaemonSecurityError('Pack index directory must not be a symbolic link', {
        code: 'KB_DAEMON_PACK_SYMLINK',
      });
    }
    if (idxStat.isDirectory()) {
      const readOptionalShard = (filename, schema) => {
        const p = path.join(indexDir, filename);
        let st;
        try {
          st = fs.lstatSync(p);
        } catch (err) {
          if (err && err.code === 'ENOENT') return [];
          throw err;
        }
        if (st.isSymbolicLink() || !st.isFile()) {
          throw new DaemonSecurityError(`Index shard '${filename}' must not be a symbolic link`, {
            code: 'KB_DAEMON_PACK_SYMLINK',
          });
        }
        return parseJsonl(fs.readFileSync(p), schema ? { schema } : {});
      };

      const rawEntries = readOptionalShard('entries.jsonl', 'indexEntry').map(stripBodyFromLeanEntry);
      tombstones = readOptionalShard('tombstones.jsonl', 'tombstone');
      categories = readOptionalShard('categories.jsonl', 'indexCategory');
      tags = readOptionalShard('tags.jsonl', 'indexTag');
      phrases = readOptionalShard('phrases.jsonl', 'indexPhrase');
      entries = joinEntryRollups(rawEntries, tags, phrases);
    }
  } catch (err) {
    if (isDaemonSecurityError(err)) throw err;
    if (!err || err.code !== 'ENOENT') throw err;
  }

  return {
    pack,
    packId: pack.packId,
    trust: pack.trust,
    entries,
    tombstones,
    categories,
    tags,
    phrases,
  };
}

function loadLeanEntriesFromJsonlFile(indexPath) {
  if (typeof indexPath !== 'string' || indexPath.trim().length === 0 || indexPath.includes('\0')) {
    throw new DaemonRequestError('indexPath must be a non-empty string', {
      code: 'KB_DAEMON_INVALID_INDEX_PATH',
    });
  }
  const resolved = path.resolve(indexPath);
  const stat = fs.lstatSync(resolved);
  if (stat.isSymbolicLink()) {
    throw new DaemonSecurityError('Index JSONL file must not be a symbolic link', {
      code: 'KB_DAEMON_PACK_SYMLINK',
    });
  }
  if (!stat.isFile()) {
    throw new DaemonRequestError('Index JSONL path is not a regular file', {
      code: 'KB_DAEMON_INVALID_INDEX_PATH',
    });
  }
  const rows = parseJsonl(fs.readFileSync(resolved)).map(stripBodyFromLeanEntry);
  return { entries: rows };
}

function executeLeanQuery(cachedValue, queryOpts = {}) {
  const safeOpts = isPlainObject(queryOpts) ? { ...queryOpts, includeBody: false } : { includeBody: false };

  delete safeOpts.key;
  delete safeOpts.packDir;
  delete safeOpts.indexPath;
  delete safeOpts.query;

  const entries = Array.isArray(cachedValue)
    ? cachedValue
    : Array.isArray(cachedValue?.entries)
      ? cachedValue.entries
      : [];

  const canUsePackQuery =
    isPlainObject(cachedValue) &&
    Array.isArray(cachedValue.entries) &&
    entries.every(
      (e) =>
        isPlainObject(e) &&
        typeof (e.id ?? e.meta?.id) === 'string' &&
        (e.id ?? e.meta?.id).includes('/')
    );

  if (canUsePackQuery && (entries.length > 0 || cachedValue.packId || cachedValue.pack)) {
    return queryPack(cachedValue, safeOpts);
  }

  const text = safeOpts.text ?? safeOpts.query ?? safeOpts.q;
  const normalizedText = typeof text === 'string' ? text.trim().toLowerCase() : '';
  const tokens = normalizedText ? normalizedText.split(/\s+/).filter(Boolean) : [];
  const requiredTag = typeof safeOpts.tag === 'string' ? safeOpts.tag : null;
  const requiredTags = Array.isArray(safeOpts.tags) ? safeOpts.tags : [];
  const requiredCategory = typeof safeOpts.category === 'string' ? safeOpts.category : null;

  const rollupTags = new Map();
  const rollupPhrases = new Map();
  for (const row of Array.isArray(cachedValue?.tags) ? cachedValue.tags : []) {
    if (!isPlainObject(row) || typeof row.tag !== 'string' || !Array.isArray(row.ids)) continue;
    for (const id of row.ids) {
      if (!rollupTags.has(id)) rollupTags.set(id, []);
      rollupTags.get(id).push(row.tag);
    }
  }
  for (const row of Array.isArray(cachedValue?.phrases) ? cachedValue.phrases : []) {
    if (!isPlainObject(row) || typeof row.phrase !== 'string' || !Array.isArray(row.ids)) continue;
    for (const id of row.ids) {
      if (!rollupPhrases.has(id)) rollupPhrases.set(id, []);
      rollupPhrases.get(id).push(row.phrase);
    }
  }
  const tagsFor = (item) =>
    Array.isArray(item.tags) ? item.tags : rollupTags.get(item.id) ?? [];
  const phrasesFor = (item) =>
    Array.isArray(item.phrases) ? item.phrases : rollupPhrases.get(item.id) ?? [];

  let filtered = entries.filter((item) => {
    if (!isPlainObject(item)) return false;
    if (requiredCategory !== null && item.category !== requiredCategory) return false;
    const itemTags = tagsFor(item);
    const itemPhrases = phrasesFor(item);
    if (requiredTag !== null && !itemTags.includes(requiredTag)) return false;
    if (requiredTags.length > 0 && !requiredTags.every((t) => itemTags.includes(t))) return false;
    if (tokens.length > 0) {
      const haystack = [
        item.id ?? '',
        item.title ?? '',
        item.category ?? '',
        ...itemTags,
        ...itemPhrases,
      ]
        .join(' ')
        .toLowerCase();
      if (!tokens.every((tok) => haystack.includes(tok))) return false;
    }
    return true;
  });

  const offset = Number.isInteger(safeOpts.offset) && safeOpts.offset > 0 ? safeOpts.offset : 0;
  const limit = Number.isInteger(safeOpts.limit) && safeOpts.limit >= 0 ? safeOpts.limit : undefined;
  const total = filtered.length;
  const sliced =
    offset > 0 || limit !== undefined
      ? filtered.slice(offset, limit !== undefined ? offset + limit : undefined)
      : filtered;
  return {
    entries: sliced,
    total,
    offset,
    limit: limit ?? null,
    hasMore: offset + sliced.length < total,
  };
}

function assertSafeSecretRef(ref) {
  if (typeof ref !== 'string' || ref.trim().length === 0) {
    throw new DaemonRequestError('Secret ref must be a non-empty string', {
      code: 'KB_DAEMON_INVALID_SECRET_REF',
    });
  }
  if (ref.length > 256 || /[\0\r\n]/.test(ref)) {
    throw new DaemonRequestError('Secret ref contains invalid characters or exceeds 256 chars', {
      code: 'KB_DAEMON_INVALID_SECRET_REF',
    });
  }
  return ref.trim();
}

export function createDaemonServer(opts = {}) {
  assertZeroTcpOptions(opts);

  const paths = resolveDaemonEndpoint(opts);
  const checkPosix = paths.platform !== 'win32' || opts.uid !== undefined;
  const currentUid = checkPosix ? resolveCurrentUid(opts) : 0;

  const idleConfig = resolveServerIdleConfig(opts, paths);
  const idleTimeoutMs = idleConfig.idleTimeoutMs;
  if (
    idleTimeoutMs !== null &&
    (typeof idleTimeoutMs !== 'number' || !Number.isFinite(idleTimeoutMs) || idleTimeoutMs <= 0)
  ) {
    throw new RangeError('idleTimeoutMs must be a positive finite number or null');
  }

  const maxFrameBytes = opts.maxFrameBytes ?? DEFAULT_MAX_FRAME_BYTES;
  const nowFn = typeof opts.now === 'function' ? opts.now : () => Date.now();
  const isPidAlive = typeof opts.isPidAlive === 'function' ? opts.isPidAlive : defaultIsPidAlive;
  const maxSecrets = opts.maxSecrets ?? DEFAULT_MAX_SECRETS;
  const metadataThrottleMs = opts.metadataThrottleMs ?? DAEMON_METADATA_THROTTLE_MS;
  let activeRequests = 0;
  let lastActivityAtMs = null;
  let startedAtIso = null;
  let lastMetadataWriteAtMs = null;
  let metadataWriteCount = 0;
  let idleDisabledWarning = idleConfig.disabled;

  const indexCache = new DaemonIndexLruCache({
    maxEntries: opts.maxEntries ?? opts.cacheMaxEntries ?? DEFAULT_CACHE_MAX_ENTRIES,
    maxBytes: opts.maxBytes ?? opts.cacheMaxBytes ?? DEFAULT_CACHE_MAX_BYTES,
  });

  const refChecker = createBareRepoRefChecker({
    maxEntries: opts.refCacheMaxEntries ?? DEFAULT_REF_CACHE_MAX_ENTRIES,
  });

  // Strictly RAM-only secret vault: Map<ref, { buf: Buffer, expiresAt: number | null, timer: Timeout | null }>
  const secretVault = new Map();

  const emitter = new EventEmitter();
  let ipcServer = null;
  let activeToken = null;
  let startedAtMs = null;
  let running = false;
  let stoppingPromise = null;
  let idleTimer = null;
  let stalePidCleaned = null;
  // Identity (dev+ino) of the socket file THIS instance bound; null until listen() succeeds and
  // reset on cleanup. Cleanup never unlinks a socket it cannot prove it owns.
  let boundSocketIdentity = null;

  let exitResolve = null;
  let exitPromise = new Promise((resolve) => {
    exitResolve = resolve;
  });

  function zeroAndDeleteSecret(ref) {
    const entry = secretVault.get(ref);
    if (!entry) return false;
    if (entry.timer !== null) {
      clearTimeout(entry.timer);
      entry.timer = null;
    }
    entry.buf.fill(0);
    secretVault.delete(ref);
    return true;
  }

  function zeroAndClearAllSecrets() {
    let cleared = 0;
    for (const [ref, entry] of secretVault.entries()) {
      if (entry.timer !== null) {
        clearTimeout(entry.timer);
        entry.timer = null;
      }
      entry.buf.fill(0);
      secretVault.delete(ref);
      cleared += 1;
    }
    secretVault.clear();
    return cleared;
  }

  function wipeSecretsVault() {
    return zeroAndClearAllSecrets();
  }

  function clearIdleTimer() {
    if (idleTimer !== null) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
  }

  function computeMetadataRecord() {
    const lastActivityIso = new Date(lastActivityAtMs ?? nowFn()).toISOString();
    const expiresAt =
      idleTimeoutMs === null
        ? null
        : new Date((lastActivityAtMs ?? nowFn()) + idleTimeoutMs).toISOString();
    return {
      schemaVersion: 1,
      instance: paths.instance,
      pid: process.pid,
      startedAt: startedAtIso,
      updatedAt: new Date(nowFn()).toISOString(),
      idleTimeoutMs,
      lastActivityAt: lastActivityIso,
      expiresAt,
    };
  }

  function writeMetadata(force = false, { rethrow = false } = {}) {
    if (startedAtIso === null) return false;
    const nowMs = nowFn();
    if (
      !force &&
      lastMetadataWriteAtMs !== null &&
      nowMs - lastMetadataWriteAtMs < metadataThrottleMs
    ) {
      return false;
    }
    try {
      writeDaemonMetadata(computeMetadataRecord(), {
        ...opts,
        home: paths.kbHome,
        instance: paths.instance,
        platform: paths.platform,
        uid: checkPosix ? currentUid : undefined,
      });
      lastMetadataWriteAtMs = nowMs;
      metadataWriteCount += 1;
      return true;
    } catch (err) {
      if (rethrow) {
        throw new DaemonSecurityError(
          `Unable to write daemon.json metadata at start: ${err?.message ?? String(err)}`,
          { code: 'KB_DAEMON_METADATA_WRITE_FAILED', cause: err }
        );
      }
      return false;
    }
  }

  function scheduleIdleTimer() {
    clearIdleTimer();
    if (!running || idleTimeoutMs === null) return;
    const nowMs = nowFn();
    const elapsed = nowMs - (lastActivityAtMs ?? nowMs);
    const remaining = Math.max(1, idleTimeoutMs - elapsed);
    idleTimer = setTimeout(() => {
      if (!running) return;
      if (activeRequests > 0) {
        // handleIpcFrame's finally block reschedules once activeRequests returns to 0.
        // Avoid a 1 ms poll loop while a long request is still in flight.
        return;
      }
      const current = nowFn();
      if (current - (lastActivityAtMs ?? current) < idleTimeoutMs) {
        scheduleIdleTimer();
        return;
      }
      void stopInternal('idle');
    }, remaining);
    idleTimer.unref?.();
  }

  function resetIdleTimer() {
    lastActivityAtMs = nowFn();
    scheduleIdleTimer();
    writeMetadata(false);
  }

  async function inspectAndAcquirePidLock() {
    const resolvedPidPath = path.resolve(paths.pidFile);
    ensureSafeRegularDir(path.dirname(resolvedPidPath));

    let stat = null;
    try {
      stat = fs.lstatSync(resolvedPidPath);
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        throw err;
      }
    }

    let stalePidDetected = false;
    let stalePidValue = null;
    let pidLive = false;

    if (stat !== null) {
      if (stat.isSymbolicLink()) {
        throw new DaemonSecurityError('Daemon PID lock file must not be a symbolic link', {
          code: 'KB_DAEMON_PID_SYMLINK',
        });
      }
      if (!stat.isFile()) {
        throw new DaemonSecurityError('Daemon PID lock path is not a regular file', {
          code: 'KB_DAEMON_PID_NOT_FILE',
        });
      }
      if (checkPosix) {
        if (stat.uid !== currentUid) {
          throw new DaemonSecurityError(
            `Daemon PID file UID mismatch (expected ${currentUid}, found ${stat.uid})`,
            { code: 'KB_DAEMON_PID_UID_MISMATCH' }
          );
        }
        const mode = stat.mode & 0o777;
        if (mode !== 0o600) {
          throw new DaemonSecurityError(
            `Daemon PID file mode must be 0600 (found 0${mode.toString(8)})`,
            { code: 'KB_DAEMON_PID_MODE_INVALID' }
          );
        }
      }

      const rawPidText = fs.readFileSync(resolvedPidPath, 'utf8').trim();
      const parsedPid = /^\d+$/.test(rawPidText) ? Number.parseInt(rawPidText, 10) : Number.NaN;
      pidLive = Number.isInteger(parsedPid) && parsedPid > 0 && isPidAlive(parsedPid);
      // PID liveness alone never authorizes unlinking a live endpoint. The endpoint probe below
      // is authoritative; ECONNREFUSED wins over a stale/recycled PID.
      stalePidDetected = true;
      stalePidValue = Number.isInteger(parsedPid) ? parsedPid : -1;
    }

    if (paths.transport === 'unix-socket') {
      ensureSafeSocketDir(paths.dir, { uid: currentUid });
      const resolvedSock = validateUnixSocketPath(paths.socketPath);
      let sockStat = null;
      try {
        sockStat = fs.lstatSync(resolvedSock);
      } catch (err) {
        if (!err || err.code !== 'ENOENT') throw err;
      }

      if (sockStat !== null) {
        if (sockStat.isSymbolicLink()) {
          throw new DaemonSecurityError('Refusing to bind over symbolic link socket file', {
            code: 'KB_DAEMON_SOCKET_SYMLINK',
          });
        }
        if (!sockStat.isSocket()) {
          throw new DaemonSecurityError('Refusing to bind over non-socket file', {
            code: 'KB_DAEMON_SOCKET_NOT_SOCKET',
          });
        }
        if (checkPosix && sockStat.uid !== currentUid) {
          throw new DaemonSecurityError(
            `Existing socket file UID mismatch (expected ${currentUid}, found ${sockStat.uid})`,
            { code: 'KB_DAEMON_SOCKET_UID_MISMATCH' }
          );
        }

        const probe = await probeLiveSocketListenerStatus(resolvedSock);
        if (probe.alive) {
          throw new DaemonRequestError('An active kb-daemon listener is already bound to socket', {
            code: E_ALREADY_RUNNING,
          });
        }
        if (probe.code !== 'ECONNREFUSED') {
          throw new DaemonRequestError(
            `Existing socket probe did not return ECONNREFUSED (received ${String(probe.code)})`,
            { code: 'KB_DAEMON_SOCKET_PROBE_UNSAFE' }
          );
        }

        // ECONNREFUSED plus lstat-verified socket (isSocket, !isSymbolicLink, matching UID) is
        // authoritative: unlink the dead socket exactly once and let listen() bind freshly.
        safeUnlinkNonSymlinkFile(resolvedSock, {
          allowSocket: true,
          uid: currentUid,
          checkPosix,
        });
      } else if (pidLive) {
        throw new DaemonRequestError('kb-daemon is already running', {
          code: E_ALREADY_RUNNING,
        });
      }
    } else {
      validateWindowsPipePath(paths.pipePath);
      if (process.platform === 'win32') {
        // A live pipe listener wins over a stale PID file just like a live socket listener does.
        const listenerAlive = await probeLiveSocketListener(paths.pipePath);
        if (listenerAlive) {
          throw new DaemonRequestError('An active kb-daemon listener is already bound to pipe', {
            code: E_ALREADY_RUNNING,
          });
        }
      }
    }

    // No live listener exists anywhere on the endpoint: the stale PID and the token that belonged
    // to the dead owner may now be cleared. (A live daemon's daemon.token is never touched here.)
    if (stalePidDetected) {
      safeUnlinkNonSymlinkFile(resolvedPidPath, {
        allowSocket: false,
        uid: currentUid,
        checkPosix,
      });
      safeUnlinkNonSymlinkFile(paths.tokenFile, {
        allowSocket: false,
        uid: currentUid,
        checkPosix,
      });
      stalePidCleaned = stalePidValue;
    }

    writeAtomicPidFile(resolvedPidPath, process.pid, { checkPosix, currentUid });
  }

  async function resolveAndCacheIndex(key, params) {
    let payload;
    if (params.data !== undefined) {
      payload = params.data;
    } else if (params.index !== undefined) {
      payload = params.index;
    } else if (Array.isArray(params.entries) || isPlainObject(params.pack)) {
      payload = {
        ...(isPlainObject(params.pack) ? { pack: params.pack } : {}),
        ...(typeof params.packId === 'string' ? { packId: params.packId } : {}),
        ...(typeof params.trust === 'string' ? { trust: params.trust } : {}),
        entries: Array.isArray(params.entries)
          ? params.entries.map(stripBodyFromLeanEntry)
          : [],
        ...(Array.isArray(params.tombstones) ? { tombstones: params.tombstones } : {}),
        ...(Array.isArray(params.categories) ? { categories: params.categories } : {}),
        ...(Array.isArray(params.tags) ? { tags: params.tags } : {}),
        ...(Array.isArray(params.phrases) ? { phrases: params.phrases } : {}),
      };
    } else if (typeof params.packDir === 'string') {
      payload = loadLeanPackIndexFromDir(params.packDir);
    } else if (typeof params.indexPath === 'string') {
      payload = loadLeanEntriesFromJsonlFile(params.indexPath);
    } else if (typeof opts.indexLoader === 'function') {
      payload = await opts.indexLoader(key, params);
    } else {
      throw new DaemonRequestError(
        `No index data, packDir, indexPath, or indexLoader available for key '${key}'`,
        { code: 'KB_DAEMON_INDEX_NOT_FOUND' }
      );
    }

    return indexCache.set(key, payload);
  }

  async function dispatchMethod(method, params) {
    switch (method) {
      case 'ping':
        return {
          pong: true,
          pid: process.pid,
          transport: paths.transport,
        };

      case 'health':
        return {
          ok: true,
          status: 'healthy',
          instance: paths.instance,
          pid: process.pid,
          transport: paths.transport,
          socketPath: paths.socketPath,
          uptimeMs: startedAtMs !== null ? Math.max(0, nowFn() - startedAtMs) : 0,
          idleTimeoutMs,
          idleDisabledWarning,
          activeRequests,
          lastActivityAt:
            lastActivityAtMs !== null ? new Date(lastActivityAtMs).toISOString() : null,
          expiresAt:
            idleTimeoutMs === null || lastActivityAtMs === null
              ? null
              : new Date(lastActivityAtMs + idleTimeoutMs).toISOString(),
          maxOldSpaceMb: DAEMON_MAX_OLD_SPACE_MB,
          cache: indexCache.stats(),
        };

      case 'index.reload': {
        if (params.clear === true && params.key === undefined) {
          indexCache.clear();
          return {
            cleared: true,
            reloaded: true,
            cache: indexCache.stats(),
          };
        }
        const key = params.key ?? params.packDir ?? params.indexPath;
        if (typeof key !== 'string' || key.trim().length === 0) {
          throw new DaemonRequestError('index.reload requires a non-empty string key', {
            code: 'KB_DAEMON_INVALID_PARAMS',
          });
        }
        if (
          params.invalidate === true &&
          params.entries === undefined &&
          params.packDir === undefined &&
          params.data === undefined &&
          typeof opts.indexLoader !== 'function'
        ) {
          const deleted = indexCache.delete(key);
          return {
            key,
            invalidated: deleted,
            reloaded: false,
            cache: indexCache.stats(),
          };
        }
        const record = await resolveAndCacheIndex(key, params);
        const entryCount = Array.isArray(record.value)
          ? record.value.length
          : Array.isArray(record.value?.entries)
            ? record.value.entries.length
            : 1;
        return {
          key,
          reloaded: true,
          entryCount,
          bytes: record.byteLength,
          cache: indexCache.stats(),
        };
      }

      case 'index.get': {
        const key = params.key;
        if (typeof key !== 'string' || key.trim().length === 0) {
          throw new DaemonRequestError('index.get requires a non-empty string key', {
            code: 'KB_DAEMON_INVALID_PARAMS',
          });
        }
        let record = indexCache.getRecord(key);
        let hit = record !== undefined;
        if (
          !record &&
          (params.packDir !== undefined ||
            params.indexPath !== undefined ||
            typeof opts.indexLoader === 'function')
        ) {
          record = await resolveAndCacheIndex(key, params);
          hit = false;
        }
        return {
          key,
          hit,
          value: record ? record.value : null,
          cache: indexCache.stats(),
        };
      }

      case 'index.query': {
        const key = params.key ?? params.packDir ?? params.indexPath;
        if (typeof key !== 'string' || key.trim().length === 0) {
          throw new DaemonRequestError('index.query requires a non-empty string key', {
            code: 'KB_DAEMON_INVALID_PARAMS',
          });
        }
        let record = indexCache.getRecord(key);
        let hit = record !== undefined;
        if (!record) {
          if (
            params.packDir !== undefined ||
            params.indexPath !== undefined ||
            typeof opts.indexLoader === 'function'
          ) {
            record = await resolveAndCacheIndex(key, params);
            hit = false;
          } else {
            throw new DaemonRequestError(`Index '${key}' is not loaded in kb-daemon RAM cache`, {
              code: 'KB_DAEMON_INDEX_NOT_FOUND',
            });
          }
        }
        const queryOpts = isPlainObject(params.query) ? params.query : params;
        const queryOutcome = executeLeanQuery(record.value, queryOpts);
        return {
          key,
          hit,
          entries: queryOutcome.entries,
          total: queryOutcome.total,
          offset: queryOutcome.offset,
          limit: queryOutcome.limit,
          hasMore: queryOutcome.hasMore,
          cache: indexCache.stats(),
        };
      }

      case 'ref.check': {
        const repoPath = params.repoPath;
        const ref = params.ref ?? 'HEAD';
        return refChecker.check(repoPath, ref);
      }

      case 'secret.unlock': {
        const ref = assertSafeSecretRef(params.ref ?? params.authRef);
        const secretValue = params.value;
        if (typeof secretValue !== 'string' || secretValue.length === 0) {
          throw new DaemonRequestError('secret.unlock requires a non-empty string value', {
            code: 'KB_DAEMON_INVALID_SECRET_VALUE',
          });
        }

        let ttlMs = VAULT_AUTO_LOCK_MS;
        if (params.ttlMs !== undefined && params.ttlMs !== null) {
          if (
            typeof params.ttlMs !== 'number' ||
            !Number.isFinite(params.ttlMs) ||
            params.ttlMs <= 0
          ) {
            throw new DaemonRequestError('secret.unlock ttlMs must be a positive finite number', {
              code: 'KB_DAEMON_INVALID_TTL',
            });
          }
          ttlMs = params.ttlMs;
        }
        const expiresAt = nowFn() + ttlMs;

        if (secretVault.has(ref)) {
          zeroAndDeleteSecret(ref);
        } else if (secretVault.size >= maxSecrets) {
          const oldestRef = secretVault.keys().next().value;
          if (oldestRef !== undefined) {
            zeroAndDeleteSecret(oldestRef);
          }
        }

        const secretBuf = Buffer.from(secretValue, 'utf8');
        const timer = setTimeout(() => {
          zeroAndDeleteSecret(ref);
        }, ttlMs);
        timer.unref?.();

        secretVault.set(ref, {
          buf: secretBuf,
          expiresAt,
          timer,
        });

        return {
          unlocked: true,
          ref,
          expiresAt,
        };
      }

      case 'secret.get': {
        const ref = assertSafeSecretRef(params.ref ?? params.authRef);
        const entry = secretVault.get(ref);
        if (!entry) {
          return {
            unlocked: false,
            ref,
            value: null,
          };
        }

        if (entry.expiresAt !== null && nowFn() >= entry.expiresAt) {
          zeroAndDeleteSecret(ref);
          return {
            unlocked: false,
            ref,
            value: null,
          };
        }

        return {
          unlocked: true,
          ref,
          value: entry.buf.toString('utf8'),
        };
      }

      case 'secret.lock': {
        const rawRef = params.ref ?? params.authRef;
        if (rawRef !== undefined && rawRef !== null) {
          const ref = assertSafeSecretRef(rawRef);
          const existed = zeroAndDeleteSecret(ref);
          return {
            locked: true,
            ref,
            clearedCount: existed ? 1 : 0,
          };
        }

        const clearedCount = zeroAndClearAllSecrets();
        return {
          locked: true,
          ref: null,
          clearedCount,
        };
      }

      default:
        throw new DaemonSecurityError(`IPC method '${method}' is not allowlisted`, {
          code: 'KB_DAEMON_METHOD_NOT_ALLOWED',
        });
    }
  }

  async function handleIpcFrame(frame) {
    activeRequests += 1;
    try {
      return await handleIpcFrameInner(frame);
    } finally {
      activeRequests = Math.max(0, activeRequests - 1);
      if (running && activeRequests === 0 && idleTimeoutMs !== null) {
        scheduleIdleTimer();
      }
    }
  }

  async function handleIpcFrameInner(frame) {
    const reqId = frame.id ?? null;

    if (!running || activeToken === null) {
      return {
        response: {
          id: reqId,
          ok: false,
          error: {
            code: 'KB_DAEMON_SHUTTING_DOWN',
            message: 'kb-daemon is shutting down',
          },
        },
        closeSocket: true,
      };
    }

    if (!verifyDaemonToken(frame.token, activeToken)) {
      return {
        response: {
          id: reqId,
          ok: false,
          error: {
            code: 'KB_DAEMON_AUTH_REJECTED',
            message: 'Invalid or missing daemon authentication token',
          },
        },
        closeSocket: true,
      };
    }

    if (!ALLOWED_METHODS_SET.has(frame.method)) {
      return {
        response: {
          id: reqId,
          ok: false,
          error: {
            code: 'KB_DAEMON_METHOD_NOT_ALLOWED',
            message: `IPC method '${String(frame.method)}' is not in DAEMON_IPC_METHODS allowlist`,
          },
        },
        closeSocket: true,
      };
    }

    resetIdleTimer();

    if (frame.method === 'shutdown') {
      return {
        response: {
          id: reqId,
          ok: true,
          result: {
            shuttingDown: true,
            pid: process.pid,
          },
        },
        closeSocket: true,
        afterWrite: () => {
          void stopInternal('shutdown');
        },
      };
    }

    try {
      const result = await dispatchMethod(frame.method, frame.params ?? {});
      return {
        response: {
          id: reqId,
          ok: true,
          result,
        },
        closeSocket: false,
      };
    } catch (err) {
      const securityErr = isDaemonSecurityError(err);
      return {
        response: {
          id: reqId,
          ok: false,
          error: {
            code: err?.code ?? 'KB_DAEMON_REQUEST_ERROR',
            message: err?.message ?? 'Daemon handler error',
          },
        },
        closeSocket: securityErr,
      };
    }
  }

  // Removes only runtime files this instance can PROVE it owns:
  //   - socket: the bound dev+ino identity captured right after listen() still matches the path;
  //   - token: the file's current contents still equal this instance's token (timingSafeEqual);
  //   - PID:  the file's contents still equal this process's PID.
  // Anything else (a successor daemon's socket, token, or PID file) is left untouched.
  function cleanupRuntimeFiles({ ownedToken = null } = {}) {
    if (boundSocketIdentity !== null) {
      const identity = boundSocketIdentity;
      boundSocketIdentity = null;
      if (paths.transport === 'unix-socket') {
        try {
          if (boundSocketIdentityMatches(paths.socketPath, identity)) {
            safeUnlinkNonSymlinkFile(paths.socketPath, {
              allowSocket: true,
              uid: currentUid,
              checkPosix,
            });
          }
        } catch {
          // Best-effort cleanup on shutdown
        }
      }
    }

    if (ownedToken !== null) {
      try {
        if (
          ownsDaemonTokenFile(paths.tokenFile, ownedToken, {
            uid: checkPosix ? currentUid : undefined,
            platform: paths.platform,
          })
        ) {
          safeUnlinkNonSymlinkFile(paths.tokenFile, {
            allowSocket: false,
            uid: currentUid,
            checkPosix,
          });
        }
      } catch {
        // Best-effort cleanup on shutdown
      }
    }

    try {
      const resolvedPid = path.resolve(paths.pidFile);
      const pidStat = fs.lstatSync(resolvedPid);
      if (!pidStat.isSymbolicLink() && pidStat.isFile()) {
        const content = fs.readFileSync(resolvedPid, 'utf8').trim();
        if (content === String(process.pid)) {
          fs.unlinkSync(resolvedPid);
        }
      }
    } catch {
      // Ignore if already removed
    }

    try {
      const resolvedMeta = path.resolve(paths.metadataFile);
      const metaStat = fs.lstatSync(resolvedMeta);
      if (!metaStat.isSymbolicLink() && metaStat.isFile()) {
        if (startedAtIso !== null) {
          const row = parseJsonObject(fs.readFileSync(resolvedMeta, 'utf8'));
          if (
            row.instance === paths.instance &&
            row.pid === process.pid &&
            row.startedAt === startedAtIso
          ) {
            fs.unlinkSync(resolvedMeta);
          }
        }
      }
    } catch {
      // Ignore if metadata is already removed or belongs to a successor
    }
  }

  async function stopInternal(reason = 'shutdown') {
    if (stoppingPromise !== null) {
      return stoppingPromise;
    }

    stoppingPromise = (async () => {
      const wasRunning = running;
      running = false;
      clearIdleTimer();

      wipeSecretsVault();
      indexCache.clear();
      refChecker.clear();
      // Hand the token to cleanup before clearing it so ownership can be proven.
      const ownedToken = activeToken;
      activeToken = null;

      if (ipcServer !== null) {
        await ipcServer.close();
        ipcServer = null;
      }

      if (wasRunning) {
        cleanupRuntimeFiles({ ownedToken });
        const payload = { reason, pid: process.pid };
        if (reason === 'idle') {
          emitter.emit('idle-exit', payload);
          if (typeof opts.onIdleExit === 'function') {
            opts.onIdleExit(payload);
          }
        }
        emitter.emit('exit', payload);
        if (exitResolve) {
          exitResolve(payload);
        }
      }
    })();

    return stoppingPromise;
  }

  async function detectLiveLegacyEndpoint() {
    const legacyPath = detectLegacySocketPath({
      home: paths.kbHome,
      platform: paths.platform,
      uid: opts.uid,
      tmpRoot: opts.tmpRoot,
      username: opts.username,
      env: opts.env,
    });
    if (legacyPath === paths.socketPath) return;
    if (paths.transport === 'unix-socket') {
      let stat = null;
      try {
        stat = fs.lstatSync(legacyPath);
      } catch (err) {
        if (!err || err.code !== 'ENOENT') throw err;
      }
      if (stat === null || stat.isSymbolicLink() || !stat.isSocket()) return;
      if (checkPosix && stat.uid !== currentUid) return;
      const probe = await probeLiveSocketListenerStatus(legacyPath);
      if (probe.alive) {
        throw new DaemonRequestError(
          'A live legacy kb-daemon socket was detected. Stop and replace the legacy daemon before starting this instance.',
          { code: 'KB_DAEMON_LEGACY_CONFLICT' }
        );
      }
      return;
    }
    if (process.platform === 'win32') {
      const probe = await probeLiveSocketListenerStatus(legacyPath);
      if (probe.alive) {
        throw new DaemonRequestError(
          'A live legacy kb-daemon Named Pipe was detected. Stop and replace the legacy daemon before starting this instance.',
          { code: 'KB_DAEMON_LEGACY_CONFLICT' }
        );
      }
    }
  }

  async function start() {
    if (running) {
      throw new DaemonRequestError('Daemon server instance is already running', {
        code: E_ALREADY_RUNNING,
      });
    }

    // A simulated win32 pipe endpoint on a non-win32 host cannot have its ACL verified without an
    // injected checker. Fail closed BEFORE touching any runtime file or binding anything.
    if (
      paths.platform === 'win32' &&
      process.platform !== 'win32' &&
      typeof opts.aclChecker !== 'function'
    ) {
      throw new DaemonSecurityError(
        'Windows Named Pipe ACL cannot be verified on a non-win32 host without an explicit aclChecker',
        { code: 'KB_DAEMON_PIPE_ACL_UNVERIFIABLE' }
      );
    }

    stoppingPromise = null;
    stalePidCleaned = null;
    boundSocketIdentity = null;
    exitPromise = new Promise((resolve) => {
      exitResolve = resolve;
    });

    await detectLiveLegacyEndpoint();
    ensureInstanceStorage({
      ...opts,
      home: paths.kbHome,
      instance: paths.instance,
      platform: paths.platform,
      uid: opts.uid,
    });
    await inspectAndAcquirePidLock();

    // The token this instance wrote (null until writeDaemonTokenFile succeeds); cleanup only
    // removes runtime files it can prove this instance owns.
    let ownedToken = null;
    let suppressCleanup = false;
    try {
      const token = opts.token ?? generateDaemonToken();
      writeDaemonTokenFile(paths.tokenFile, token, {
        uid: checkPosix ? currentUid : undefined,
        platform: paths.platform,
      });
      activeToken = token;
      ownedToken = token;

      if (paths.transport === 'unix-socket') {
        verifySafeSocketDir(paths.dir, { uid: currentUid });
      }

      let listenRetried = false;
      for (;;) {
        ipcServer = createIpcNetServer({
          endpointPath: paths.socketPath,
          maxFrameBytes,
          onRequest: handleIpcFrame,
        });
        try {
          await ipcServer.listen();
          break;
        } catch (listenErr) {
          if (ipcServer !== null) {
            try {
              await ipcServer.close();
            } catch {
              // Ignore close failure while probing EADDRINUSE
            }
            ipcServer = null;
          }
          if (
            listenErr &&
            listenErr.code === 'EADDRINUSE' &&
            paths.transport === 'unix-socket' &&
            !listenRetried
          ) {
            listenRetried = true;
            const probe = await probeLiveSocketListenerStatus(paths.socketPath);
            if (probe.alive) {
              suppressCleanup = true;
              throw new DaemonRequestError(
                'An active kb-daemon listener is already bound to socket',
                { code: E_ALREADY_RUNNING }
              );
            }
            if (probe.code !== 'ECONNREFUSED') {
              suppressCleanup = true;
              throw new DaemonRequestError(
                `Existing socket probe did not return ECONNREFUSED (received ${String(probe.code)})`,
                { code: 'KB_DAEMON_SOCKET_PROBE_UNSAFE' }
              );
            }
            safeUnlinkNonSymlinkFile(paths.socketPath, {
              allowSocket: true,
              uid: currentUid,
              checkPosix,
            });
            continue;
          }
          if (listenErr && listenErr.code === 'EADDRINUSE') {
            suppressCleanup = true;
            throw new DaemonRequestError(
              'An active kb-daemon listener is already bound to socket',
              { code: E_ALREADY_RUNNING }
            );
          }
          throw listenErr;
        }
      }

      if (paths.transport === 'unix-socket') {
        // Capture the identity of the socket we just bound so cleanup can prove ownership.
        boundSocketIdentity = captureBoundSocketIdentity(paths.socketPath);
        hardenBoundSocketFile(paths.socketPath, { uid: currentUid });
      } else if (typeof opts.aclChecker === 'function' || paths.platform === 'win32') {
        if (
          paths.platform === 'win32' &&
          process.platform !== 'win32' &&
          typeof opts.aclChecker !== 'function'
        ) {
          throw new DaemonSecurityError(
            'Windows Named Pipe ACL cannot be verified on a non-win32 host without an explicit aclChecker',
            { code: 'KB_DAEMON_PIPE_ACL_UNVERIFIABLE' }
          );
        }
        if (
          typeof opts.aclHardener === 'function' ||
          (paths.platform === 'win32' && process.platform === 'win32' && typeof opts.aclChecker !== 'function')
        ) {
          await hardenWindowsPipeAcl(paths.pipePath, {
            aclHardener: opts.aclHardener,
            currentSid: opts.currentSid,
            allowSystemSid: opts.allowSystemSid,
            allowAdministratorsSid: opts.allowAdministratorsSid,
            platform: paths.platform,
            env: opts.env,
          });
        }
        await verifyWindowsPipeAcl(paths.pipePath, {
          aclChecker: opts.aclChecker,
          currentSid: opts.currentSid,
          allowSystemSid: opts.allowSystemSid,
          allowAdministratorsSid: opts.allowAdministratorsSid,
          platform: paths.platform,
        });
      }

      startedAtMs = nowFn();
      startedAtIso = new Date(startedAtMs).toISOString();
      lastActivityAtMs = startedAtMs;
      lastMetadataWriteAtMs = null;
      writeMetadata(true, { rethrow: true });
      running = true;
      scheduleIdleTimer();

      return {
        pid: process.pid,
        instance: paths.instance,
        transport: paths.transport,
        dir: paths.dir,
        socketPath: paths.socketPath,
        tokenFile: paths.tokenFile,
        pidFile: paths.pidFile,
        metadataFile: paths.metadataFile,
        stalePidCleaned,
      };
    } catch (err) {
      running = false;
      clearIdleTimer();
      activeToken = null;
      if (ipcServer !== null) {
        try {
          await ipcServer.close();
        } catch {
          // Ignore rollback close error
        }
        ipcServer = null;
      }
      if (!suppressCleanup) {
        // Single ownership-proven rollback: token only if still ours, socket only if bound by us,
        // PID only if it still names this process.
        cleanupRuntimeFiles({ ownedToken });
      }
      throw err;
    }
  }

  async function stop() {
    await stopInternal('shutdown');
  }

  return {
    paths,
    endpoint: paths,
    indexCache,
    start,
    stop,
    close: stop,
    shutdown: stop,
    waitForExit() {
      return exitPromise;
    },
    isRunning() {
      return running;
    },
    get running() {
      return running;
    },
    get stalePidCleaned() {
      return stalePidCleaned;
    },
    get activeRequests() {
      return activeRequests;
    },
    get idleTimeoutMs() {
      return idleTimeoutMs;
    },
    get idleDisabledWarning() {
      return idleDisabledWarning;
    },
    get metadataWriteCount() {
      return metadataWriteCount;
    },
    get vaultSize() {
      return secretVault.size;
    },
    cacheStats() {
      return indexCache.stats();
    },
    checkRef(repoPath, ref = 'HEAD') {
      return refChecker.check(repoPath, ref);
    },
    on(event, listener) {
      emitter.on(event, listener);
      return this;
    },
    once(event, listener) {
      emitter.once(event, listener);
      return this;
    },
    off(event, listener) {
      emitter.off(event, listener);
      return this;
    },
  };
}

export const createDaemon = createDaemonServer;

export async function startDaemonServer(opts = {}) {
  const server = createDaemonServer(opts);
  await server.start();
  return server;
}
