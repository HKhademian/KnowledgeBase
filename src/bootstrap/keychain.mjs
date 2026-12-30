import { execFile as nodeExecFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DAEMON_IPC_METHODS, resolveKbHome } from '../core/constants.mjs';

const SCRYPT_VAULT_SCHEMA_VERSION = 1;
const SCRYPT_DEFAULT_N = 32768;
const SCRYPT_MIN_N = 16384;
const SCRYPT_DEFAULT_R = 8;
const SCRYPT_DEFAULT_P = 1;
const SCRYPT_KEY_LEN = 32;
const SCRYPT_MAX_N = 262144;
const SCRYPT_MAX_R = 32;
const SCRYPT_MAX_P = 8;
const SCRYPT_MAX_MEM = 256 * 1024 * 1024;
const SCRYPT_SALT_BYTES = 32;
const RESERVED_MAP_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const GCM_IV_BYTES = 12;
const GCM_TAG_BYTES = 16;

const SECRET_UNLOCK_METHOD = 'secret.unlock';
const SECRET_GET_METHOD = 'secret.get';
const SECRET_LOCK_METHOD = 'secret.lock';

if (
  !DAEMON_IPC_METHODS.includes(SECRET_UNLOCK_METHOD) ||
  !DAEMON_IPC_METHODS.includes(SECRET_GET_METHOD) ||
  !DAEMON_IPC_METHODS.includes(SECRET_LOCK_METHOD)
) {
  throw new Error('Core DAEMON_IPC_METHODS missing required secret.* IPC methods');
}

const PLAINTEXT_SECRET_FILENAMES = Object.freeze([
  '.env',
  'secrets.json',
  'secrets.jsonl',
  'credentials.json',
  'credentials.jsonl',
  'auth.json',
  'tokens.json',
  'token.txt',
  'vault.plain.json',
]);

export class KeychainError extends Error {
  constructor(message, { code = 'KB_KEYCHAIN_ERROR', cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'KeychainError';
    this.code = code;
  }
}

function assertValidAuthRef(authRef) {
  if (
    typeof authRef !== 'string' ||
    authRef.length === 0 ||
    authRef.length > 256 ||
    /[\x00-\x20\x7f]/.test(authRef) ||
    RESERVED_MAP_KEYS.has(authRef)
  ) {
    throw new KeychainError(
      'authRef must be a non-empty opaque identifier without whitespace, control characters, or prototype keys',
      { code: 'KB_KEYCHAIN_INVALID_REF' }
    );
  }
  return authRef;
}

function assertValidSecret(secret) {
  if (
    typeof secret !== 'string' ||
    secret.length === 0 ||
    secret.includes('\0') ||
    /[\r\n]/.test(secret)
  ) {
    throw new KeychainError(
      'Secret value must be a non-empty single-line string without null bytes',
      { code: 'KB_KEYCHAIN_INVALID_SECRET' }
    );
  }
  return secret;
}

function assertValidPassphrase(passphrase) {
  if (typeof passphrase !== 'string' || passphrase.length === 0 || passphrase.includes('\0')) {
    throw new KeychainError('Vault passphrase must be a non-empty string without null bytes', {
      code: 'KB_VAULT_INVALID_PASSPHRASE',
    });
  }
  return passphrase;
}

function assertNoSymlinkFile(filePath, label = 'Path') {
  if (typeof filePath !== 'string' || filePath.trim().length === 0 || filePath.includes('\0')) {
    throw new KeychainError(`${label} must be a non-empty string without null bytes`, {
      code: 'KB_VAULT_INVALID_PATH',
    });
  }
  const resolved = path.resolve(filePath);
  try {
    const stat = fs.lstatSync(resolved);
    if (stat.isSymbolicLink()) {
      throw new KeychainError(`${label} must not be a symbolic link`, {
        code: 'KB_VAULT_SYMLINK_FORBIDDEN',
      });
    }
    return { resolved, exists: true, stat };
  } catch (err) {
    if (err instanceof KeychainError) throw err;
    if (err && err.code === 'ENOENT') {
      return { resolved, exists: false, stat: null };
    }
    throw new KeychainError(`Failed to inspect ${label}: ${err.message}`, {
      code: 'KB_VAULT_IO_ERROR',
      cause: err,
    });
  }
}

function atomicWriteFile0600(filePath, content) {
  const { resolved } = assertNoSymlinkFile(filePath, 'Vault file');
  const dir = path.dirname(resolved);
  const dirCheck = assertNoSymlinkFile(dir, 'Vault parent directory');
  if (!dirCheck.exists) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  } else if (!dirCheck.stat.isDirectory()) {
    throw new KeychainError('Vault parent path is not a directory', {
      code: 'KB_VAULT_INVALID_PATH',
    });
  }

  const base = path.basename(resolved);
  const nonce = crypto.randomBytes(6).toString('hex');
  const tmpPath = path.join(dir, `.${base}.${process.pid}.${nonce}.tmp`);

  try {
    fs.writeFileSync(tmpPath, content, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    if (process.platform !== 'win32') {
      fs.chmodSync(tmpPath, 0o600);
    }
    fs.renameSync(tmpPath, resolved);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // Best-effort temp cleanup
    }
    throw err;
  }
  return resolved;
}

function buildVaultAad(header) {
  return Buffer.from(
    JSON.stringify({
      schemaVersion: header.schemaVersion,
      kdf: header.kdf,
      params: header.params,
      cipher: header.cipher,
      salt: header.salt,
      iv: header.iv,
    }),
    'utf8'
  );
}

function assertStrongScryptParams(params) {
  if (!params || typeof params !== 'object') {
    throw new KeychainError('Missing scrypt parameters', { code: 'KB_VAULT_INVALID_FORMAT' });
  }
  const { N, r, p, keyLen } = params;
  if (
    !Number.isSafeInteger(N) ||
    N < SCRYPT_MIN_N ||
    N > SCRYPT_MAX_N ||
    (BigInt(N) & (BigInt(N) - 1n)) !== 0n
  ) {
    throw new KeychainError(
      `Invalid scrypt cost parameter N (must be power of 2 in [${SCRYPT_MIN_N}, ${SCRYPT_MAX_N}])`,
      { code: 'KB_VAULT_WEAK_KDF' }
    );
  }
  if (!Number.isSafeInteger(r) || r < 1 || r > SCRYPT_MAX_R) {
    throw new KeychainError(`Invalid scrypt block size parameter r (must be 1..${SCRYPT_MAX_R})`, {
      code: 'KB_VAULT_WEAK_KDF',
    });
  }
  if (!Number.isSafeInteger(p) || p < 1 || p > SCRYPT_MAX_P) {
    throw new KeychainError(
      `Invalid scrypt parallelization parameter p (must be 1..${SCRYPT_MAX_P})`,
      { code: 'KB_VAULT_WEAK_KDF' }
    );
  }
  if (BigInt(128) * BigInt(N) * BigInt(r) > BigInt(SCRYPT_MAX_MEM)) {
    throw new KeychainError(
      `scrypt memory requirement exceeds ${Math.floor(SCRYPT_MAX_MEM / (1024 * 1024))} MiB ceiling`,
      { code: 'KB_VAULT_WEAK_KDF' }
    );
  }
  if (keyLen !== SCRYPT_KEY_LEN) {
    throw new KeychainError('Invalid scrypt key length (expected 32 bytes for AES-256-GCM)', {
      code: 'KB_VAULT_WEAK_KDF',
    });
  }
}

export function encryptScryptVault(payload, passphrase, opts = {}) {
  assertValidPassphrase(passphrase);
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new KeychainError('Vault payload must be a plain object mapping authRef to secret', {
      code: 'KB_VAULT_INVALID_PAYLOAD',
    });
  }

  const N = opts.N ?? SCRYPT_DEFAULT_N;
  const r = opts.r ?? SCRYPT_DEFAULT_R;
  const p = opts.p ?? SCRYPT_DEFAULT_P;
  const params = { N, r, p, keyLen: SCRYPT_KEY_LEN };
  assertStrongScryptParams(params);

  const salt = opts.salt ?? crypto.randomBytes(SCRYPT_SALT_BYTES);
  const iv = opts.iv ?? crypto.randomBytes(GCM_IV_BYTES);
  if (!Buffer.isBuffer(salt) || salt.length < 16) {
    throw new KeychainError('scrypt salt must be a Buffer of at least 16 bytes', {
      code: 'KB_VAULT_INVALID_FORMAT',
    });
  }
  if (!Buffer.isBuffer(iv) || iv.length !== GCM_IV_BYTES) {
    throw new KeychainError('AES-256-GCM IV must be a 12-byte Buffer', {
      code: 'KB_VAULT_INVALID_FORMAT',
    });
  }

  const key = crypto.scryptSync(passphrase, salt, SCRYPT_KEY_LEN, {
    N,
    r,
    p,
    maxmem: SCRYPT_MAX_MEM,
  });

  try {
    const header = {
      schemaVersion: SCRYPT_VAULT_SCHEMA_VERSION,
      kdf: 'scrypt',
      params,
      cipher: 'aes-256-gcm',
      salt: salt.toString('base64'),
      iv: iv.toString('base64'),
    };
    const aad = buildVaultAad(header);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, {
      authTagLength: GCM_TAG_BYTES,
    });
    cipher.setAAD(aad);
    const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    plaintext.fill(0);

    return {
      ...header,
      tag: tag.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
    };
  } finally {
    key.fill(0);
  }
}

export function decryptScryptVault(vaultInput, passphrase) {
  assertValidPassphrase(passphrase);

  let vaultObj = vaultInput;
  if (typeof vaultInput === 'string') {
    try {
      vaultObj = JSON.parse(vaultInput);
    } catch (err) {
      throw new KeychainError('Vault JSON is malformed', {
        code: 'KB_VAULT_INVALID_FORMAT',
        cause: err,
      });
    }
  }

  if (!vaultObj || typeof vaultObj !== 'object' || Array.isArray(vaultObj)) {
    throw new KeychainError('Vault object is invalid', { code: 'KB_VAULT_INVALID_FORMAT' });
  }
  if (vaultObj.schemaVersion !== SCRYPT_VAULT_SCHEMA_VERSION) {
    throw new KeychainError(`Unsupported vault schemaVersion: ${String(vaultObj.schemaVersion)}`, {
      code: 'KB_VAULT_INVALID_FORMAT',
    });
  }
  if (vaultObj.kdf !== 'scrypt' || vaultObj.cipher !== 'aes-256-gcm') {
    throw new KeychainError('Unsupported vault KDF or cipher (required: scrypt + aes-256-gcm)', {
      code: 'KB_VAULT_INVALID_FORMAT',
    });
  }
  if (Object.prototype.hasOwnProperty.call(vaultObj, 'wrapKey')) {
    throw new KeychainError('Static on-disk wrap keys are strictly prohibited', {
      code: 'KB_VAULT_STATIC_KEY_FORBIDDEN',
    });
  }

  assertStrongScryptParams(vaultObj.params);

  if (
    typeof vaultObj.salt !== 'string' ||
    typeof vaultObj.iv !== 'string' ||
    typeof vaultObj.tag !== 'string' ||
    typeof vaultObj.ciphertext !== 'string'
  ) {
    throw new KeychainError('Vault missing required encrypted fields', {
      code: 'KB_VAULT_INVALID_FORMAT',
    });
  }

  const salt = Buffer.from(vaultObj.salt, 'base64');
  const iv = Buffer.from(vaultObj.iv, 'base64');
  const tag = Buffer.from(vaultObj.tag, 'base64');
  const ciphertext = Buffer.from(vaultObj.ciphertext, 'base64');

  if (salt.length < 16 || iv.length !== GCM_IV_BYTES || tag.length !== GCM_TAG_BYTES) {
    throw new KeychainError('Vault cryptographic field lengths are invalid', {
      code: 'KB_VAULT_INVALID_FORMAT',
    });
  }

  const { N, r, p } = vaultObj.params;
  const key = crypto.scryptSync(passphrase, salt, SCRYPT_KEY_LEN, {
    N,
    r,
    p,
    maxmem: SCRYPT_MAX_MEM,
  });

  let plaintextBuf = null;
  try {
    const aad = buildVaultAad(vaultObj);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, {
      authTagLength: GCM_TAG_BYTES,
    });
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    plaintextBuf = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const parsed = JSON.parse(plaintextBuf.toString('utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new KeychainError('Decrypted vault payload is not a JSON object', {
        code: 'KB_VAULT_INVALID_PAYLOAD',
      });
    }
    const safePayload = {};
    for (const key of Object.keys(parsed)) {
      Object.defineProperty(safePayload, key, {
        value: parsed[key],
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return safePayload;
  } catch (err) {
    if (err instanceof KeychainError) throw err;
    throw new KeychainError(
      'Failed to decrypt scrypt vault (wrong passphrase or tampered ciphertext)',
      {
        code: 'KB_VAULT_AUTH_FAILED',
        cause: err,
      }
    );
  } finally {
    key.fill(0);
    if (plaintextBuf) plaintextBuf.fill(0);
  }
}

export function readScryptVaultFile(vaultPath) {
  const { resolved, exists, stat } = assertNoSymlinkFile(vaultPath, 'Vault file');
  if (!exists) {
    return null;
  }
  if (!stat.isFile()) {
    throw new KeychainError('Vault path must be a regular file', {
      code: 'KB_VAULT_INVALID_PATH',
    });
  }
  if (process.platform !== 'win32') {
    const perms = stat.mode & 0o777;
    if ((perms & 0o077) !== 0) {
      throw new KeychainError(
        `Vault file permissions (${perms.toString(8).padStart(4, '0')}) must be 0600 (user-only)`,
        { code: 'KB_VAULT_INSECURE_PERMS' }
      );
    }
  }
  const raw = fs.readFileSync(resolved, 'utf8');
  try {
    return JSON.parse(raw);
  } catch (err) {
    throw new KeychainError('Vault file contains invalid JSON', {
      code: 'KB_VAULT_INVALID_FORMAT',
      cause: err,
    });
  }
}

export function writeScryptVaultFile(vaultPath, vaultObj) {
  const content = `${JSON.stringify(vaultObj, null, 2)}\n`;
  return atomicWriteFile0600(vaultPath, content);
}

function defaultReadProcVersion() {
  try {
    return fs.readFileSync('/proc/version', 'utf8');
  } catch {
    return '';
  }
}

function isWsl2Environment(platform, env, opts) {
  if (typeof opts.isWsl2 === 'boolean') return opts.isWsl2;
  if (platform !== 'linux') return false;
  if (env?.WSL_DISTRO_NAME || env?.WSL_INTEROP) return true;
  const procVersion =
    typeof opts.procVersion === 'string'
      ? opts.procVersion
      : typeof opts.readProcVersion === 'function'
        ? String(opts.readProcVersion() ?? '')
        : defaultReadProcVersion();
  return /microsoft/i.test(procVersion);
}

export function detectVaultBackend(opts = {}) {
  const platform = opts.platform ?? process.platform;
  const env = opts.env ?? process.env;

  if (platform === 'win32') {
    return Object.freeze({
      os: 'win32',
      backend: 'win32-credman',
      mechanism: 'Windows Credential Manager / GCM',
      requiresDaemonUnlock: false,
      oidcDeviceCodeFallback: false,
    });
  }

  if (platform === 'darwin') {
    return Object.freeze({
      os: 'darwin',
      backend: 'darwin-keychain',
      mechanism: 'macOS Keychain (security)',
      requiresDaemonUnlock: false,
      oidcDeviceCodeFallback: false,
    });
  }

  if (isWsl2Environment(platform, env, opts)) {
    const hasInterop =
      typeof opts.hasWslInterop === 'boolean'
        ? opts.hasWslInterop
        : Boolean(env?.WSL_INTEROP);
    return Object.freeze({
      os: 'wsl2',
      backend: hasInterop ? 'wsl2-interop' : 'wsl2-oidc-device-code',
      mechanism: hasInterop
        ? 'WSL2 Windows Credential Manager interop'
        : 'WSL2 OIDC Device-Code fallback (interop unavailable)',
      requiresDaemonUnlock: false,
      oidcDeviceCodeFallback: !hasInterop,
    });
  }

  if (platform === 'linux') {
    const hasSecretService =
      typeof opts.hasSecretService === 'boolean'
        ? opts.hasSecretService
        : Boolean(env?.DBUS_SESSION_BUS_ADDRESS);
    if (hasSecretService) {
      return Object.freeze({
        os: 'linux',
        backend: 'linux-secret-service',
        mechanism: 'Linux Secret Service (secret-tool)',
        requiresDaemonUnlock: false,
        oidcDeviceCodeFallback: false,
      });
    }
    return Object.freeze({
      os: 'linux',
      backend: 'linux-scrypt-vault',
      mechanism: 'Linux 0600 scrypt AES-256-GCM vault (daemon RAM unlock)',
      requiresDaemonUnlock: true,
      oidcDeviceCodeFallback: false,
    });
  }

  return Object.freeze({
    os: platform,
    backend: 'linux-scrypt-vault',
    mechanism: 'Fallback 0600 scrypt AES-256-GCM vault (daemon RAM unlock)',
    requiresDaemonUnlock: true,
    oidcDeviceCodeFallback: false,
  });
}

function runExecFile(execFileFn, bin, args, opts = {}) {
  const execOpts = {
    encoding: 'utf8',
    timeout: opts.timeoutMs ?? 10_000,
    maxBuffer: 1024 * 1024,
    shell: false,
    windowsHide: true,
    env: opts.env ?? process.env,
  };

  return new Promise((resolve, reject) => {
    const child = execFileFn(bin, args, execOpts, (err, stdout, stderr) => {
      if (err) {
        const wrapped = new KeychainError(`Keychain command '${bin}' failed: ${err.message}`, {
          code: 'KB_KEYCHAIN_EXEC_FAILED',
          cause: err,
        });
        wrapped.stderr = typeof stderr === 'string' ? stderr : String(stderr ?? '');
        reject(wrapped);
        return;
      }
      resolve({
        stdout: typeof stdout === 'string' ? stdout : String(stdout ?? ''),
        stderr: typeof stderr === 'string' ? stderr : String(stderr ?? ''),
      });
    });

    if (opts.stdin !== undefined && child && child.stdin && typeof child.stdin.end === 'function') {
      child.stdin.end(opts.stdin, 'utf8');
    }
  });
}

function quoteSecurityBatchArg(value) {
  return `"${String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

function buildWin32CredmanScript(operation) {
  const csharp = [
    'using System;',
    'using System.Runtime.InteropServices;',
    'using System.Text;',
    'public static class KbCred {',
    '  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]',
    '  public struct CREDENTIAL {',
    '    public uint Flags;',
    '    public uint Type;',
    '    public string TargetName;',
    '    public string Comment;',
    '    public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;',
    '    public uint CredentialBlobSize;',
    '    public IntPtr CredentialBlob;',
    '    public uint Persist;',
    '    public uint AttributeCount;',
    '    public IntPtr Attributes;',
    '    public string TargetAlias;',
    '    public string UserName;',
    '  }',
    '  [DllImport("Advapi32.dll", EntryPoint = "CredWriteW", CharSet = CharSet.Unicode, SetLastError = true)]',
    '  public static extern bool CredWrite(ref CREDENTIAL cred, uint flags);',
    '  [DllImport("Advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]',
    '  public static extern bool CredRead(string target, uint type, uint flags, out IntPtr credPtr);',
    '  [DllImport("Advapi32.dll", EntryPoint = "CredDeleteW", CharSet = CharSet.Unicode, SetLastError = true)]',
    '  public static extern bool CredDelete(string target, uint type, uint flags);',
    '  [DllImport("Advapi32.dll", EntryPoint = "CredFree", SetLastError = true)]',
    '  public static extern void CredFree(IntPtr buffer);',
    '  public static void Write(string target, string user, string secret) {',
    '    byte[] bytes = Encoding.Unicode.GetBytes(secret);',
    '    IntPtr blob = Marshal.AllocHGlobal(bytes.Length == 0 ? 1 : bytes.Length);',
    '    try {',
    '      if (bytes.Length > 0) Marshal.Copy(bytes, 0, blob, bytes.Length);',
    '      CREDENTIAL cred = new CREDENTIAL();',
    '      cred.Flags = 0;',
    '      cred.Type = 1;',
    '      cred.TargetName = target;',
    '      cred.Comment = null;',
    '      cred.CredentialBlobSize = (uint)bytes.Length;',
    '      cred.CredentialBlob = blob;',
    '      cred.Persist = 2;',
    '      cred.AttributeCount = 0;',
    '      cred.Attributes = IntPtr.Zero;',
    '      cred.TargetAlias = null;',
    '      cred.UserName = user;',
    '      if (!CredWrite(ref cred, 0)) {',
    '        throw new Exception("CredWriteW failed: " + Marshal.GetLastWin32Error());',
    '      }',
    '    } finally {',
    '      Marshal.FreeHGlobal(blob);',
    '    }',
    '  }',
    '  public static string Read(string target) {',
    '    IntPtr ptr;',
    '    if (!CredRead(target, 1, 0, out ptr)) {',
    '      int err = Marshal.GetLastWin32Error();',
    '      if (err == 1168) return null;',
    '      throw new Exception("CredReadW failed: " + err);',
    '    }',
    '    try {',
    '      CREDENTIAL cred = (CREDENTIAL)Marshal.PtrToStructure(ptr, typeof(CREDENTIAL));',
    '      if (cred.CredentialBlob == IntPtr.Zero || cred.CredentialBlobSize == 0) return "";',
    '      int size = (int)cred.CredentialBlobSize;',
    '      byte[] bytes = new byte[size];',
    '      Marshal.Copy(cred.CredentialBlob, bytes, 0, size);',
    '      return Encoding.Unicode.GetString(bytes);',
    '    } finally {',
    '      CredFree(ptr);',
    '    }',
    '  }',
    '  public static bool Delete(string target) {',
    '    if (!CredDelete(target, 1, 0)) {',
    '      int err = Marshal.GetLastWin32Error();',
    '      if (err == 1168) return false;',
    '      throw new Exception("CredDeleteW failed: " + err);',
    '    }',
    '    return true;',
    '  }',
    '}',
  ].join('\n');

  const lines = [
    '$ErrorActionPreference = "Stop"',
    "$code = @'",
    csharp,
    "'@",
    'Add-Type -TypeDefinition $code -Language CSharp',
    '$target = $env:KB_CRED_TARGET',
    'if (-not $target) { exit 2 }',
  ];

  if (operation === 'set') {
    lines.push('$account = $env:KB_CRED_ACCOUNT');
    lines.push('$secret = $env:KB_CRED_SECRET');
    lines.push('if (-not $account -or -not $secret) { exit 2 }');
    lines.push('[KbCred]::Write($target, $account, $secret)');
  } else if (operation === 'get') {
    lines.push('$secret = [KbCred]::Read($target)');
    lines.push('if ($null -eq $secret) { exit 0 }');
    lines.push('[Console]::OutputEncoding = [System.Text.Encoding]::UTF8');
    lines.push('[Console]::Out.Write($secret)');
    lines.push('[Console]::Out.Flush()');
  } else if (operation === 'delete') {
    lines.push('[KbCred]::Delete($target) | Out-Null');
  } else {
    throw new KeychainError(`Unsupported Windows credential operation: ${operation}`, {
      code: 'KB_KEYCHAIN_UNSUPPORTED',
    });
  }

  return `${lines.join('\n')}\n`;
}

export function createKeychainManager(opts = {}) {
  const kbHome = resolveKbHome(opts);
  const serviceName = opts.serviceName ?? 'knowledgebase-kb';
  const vaultPath = opts.vaultPath ?? path.join(kbHome, 'vault.scrypt.json');
  const execFileFn = typeof opts.execFile === 'function' ? opts.execFile : nodeExecFile;
  const daemonIpc = opts.daemonIpc ?? null;
  const mcpStdio = opts.mcpStdio === true;
  const env = opts.env ?? process.env;
  const detected = detectVaultBackend(opts);
  const ramEntries = new Map();
  let localUnlocked = false;

  async function callDaemon(method, params) {
    if (!DAEMON_IPC_METHODS.includes(method)) {
      throw new KeychainError(`Unsupported daemon IPC method '${method}'`, {
        code: 'KB_KEYCHAIN_INVALID_IPC',
      });
    }
    if (!daemonIpc || typeof daemonIpc.call !== 'function') {
      return { handled: false, result: null };
    }
    const result = await daemonIpc.call(method, params);
    return { handled: true, result };
  }

  async function setSecret(authRef, secret, callOpts = {}) {
    assertValidAuthRef(authRef);
    assertValidSecret(secret);

    switch (detected.backend) {
      case 'darwin-keychain': {
        // Use `security -i` stdin batch mode so the secret never appears in process argv
        const batchLine = `add-generic-password -U -s ${quoteSecurityBatchArg(serviceName)} -a ${quoteSecurityBatchArg(authRef)} -w ${quoteSecurityBatchArg(secret)}\n`;
        await runExecFile(execFileFn, opts.darwinBinary ?? '/usr/bin/security', ['-i'], {
          env,
          stdin: batchLine,
        });
        return { ok: true, backend: detected.backend, authRef };
      }

      case 'linux-secret-service': {
        // `secret-tool store` reads the secret from stdin; argv carries only labels/attributes
        await runExecFile(
          execFileFn,
          opts.linuxBinary ?? 'secret-tool',
          ['store', `--label=KB ${authRef}`, 'service', serviceName, 'account', authRef],
          { env, stdin: `${secret}\n` }
        );
        return { ok: true, backend: detected.backend, authRef };
      }

      case 'win32-credman':
      case 'wsl2-interop': {
        // Secret travels only via child env/stdin; argv carries no credential material.
        const bin = opts.win32Binary ?? 'powershell.exe';
        await runExecFile(
          execFileFn,
          bin,
          ['-NoProfile', '-NonInteractive', '-Command', '-'],
          {
            env: {
              ...env,
              KB_CRED_TARGET: `${serviceName}:${authRef}`,
              KB_CRED_ACCOUNT: authRef,
              KB_CRED_SECRET: secret,
            },
            stdin: buildWin32CredmanScript('set'),
          }
        );
        return { ok: true, backend: detected.backend, authRef };
      }

      case 'wsl2-oidc-device-code': {
        throw new KeychainError(
          'WSL2 Credential Manager interop is unavailable; authenticate via OIDC Device-Code flow',
          { code: 'KB_WSL2_OIDC_REQUIRED' }
        );
      }

      case 'linux-scrypt-vault': {
        const passphrase = callOpts.passphrase;
        if (!passphrase) {
          if (mcpStdio) {
            throw new KeychainError(
              'Interactive vault passphrase prompting over MCP stdio is prohibited; unlock via CLI',
              { code: 'KB_NO_MCP_STDIO_PROMPT' }
            );
          }
          throw new KeychainError('Passphrase required to encrypt scrypt vault entry', {
            code: 'KB_VAULT_PASSPHRASE_REQUIRED',
          });
        }
        const existingVault = readScryptVaultFile(vaultPath);
        const decoded = existingVault ? decryptScryptVault(existingVault, passphrase) : null;
        const entries = Object.create(null);
        if (decoded) {
          for (const key of Object.keys(decoded)) entries[key] = decoded[key];
        }
        if (Object.hasOwn(entries, authRef)) delete entries[authRef];
        entries[authRef] = secret;
        const encrypted = encryptScryptVault(entries, passphrase, callOpts);
        writeScryptVaultFile(vaultPath, encrypted);

        // Keep RAM cache / daemon RAM synchronized if already unlocked
        if (localUnlocked || daemonIpc) {
          ramEntries.set(authRef, secret);
          localUnlocked = true;
          await callDaemon(SECRET_UNLOCK_METHOD, { entries: { [authRef]: secret } });
        }
        return { ok: true, backend: detected.backend, authRef, vaultPath };
      }

      default:
        throw new KeychainError(`Unsupported keychain backend: ${detected.backend}`, {
          code: 'KB_KEYCHAIN_UNSUPPORTED',
        });
    }
  }

  async function getSecret(authRef) {
    assertValidAuthRef(authRef);

    switch (detected.backend) {
      case 'darwin-keychain': {
        const res = await runExecFile(
          execFileFn,
          opts.darwinBinary ?? '/usr/bin/security',
          ['find-generic-password', '-s', serviceName, '-a', authRef, '-w'],
          { env }
        );
        const value = res.stdout.replace(/\r?\n$/, '');
        if (!value) return null;
        return value;
      }

      case 'linux-secret-service': {
        const res = await runExecFile(
          execFileFn,
          opts.linuxBinary ?? 'secret-tool',
          ['lookup', 'service', serviceName, 'account', authRef],
          { env }
        );
        const value = res.stdout.replace(/\r?\n$/, '');
        if (!value) return null;
        return value;
      }

      case 'win32-credman':
      case 'wsl2-interop': {
        const bin = opts.win32Binary ?? 'powershell.exe';
        const res = await runExecFile(
          execFileFn,
          bin,
          ['-NoProfile', '-NonInteractive', '-Command', '-'],
          {
            env: {
              ...env,
              KB_CRED_TARGET: `${serviceName}:${authRef}`,
              KB_CRED_ACCOUNT: authRef,
            },
            stdin: buildWin32CredmanScript('get'),
          }
        );
        const value = res.stdout.replace(/\r?\n$/, '');
        return value.length > 0 ? value : null;
      }

      case 'wsl2-oidc-device-code': {
        throw new KeychainError(
          'WSL2 interop unavailable; obtain a short-lived token via OIDC Device-Code flow',
          { code: 'KB_WSL2_OIDC_REQUIRED' }
        );
      }

      case 'linux-scrypt-vault': {
        // RAM-only retrieval via kb-daemon IPC; NEVER prompts over MCP stdio
        const ipcRes = await callDaemon(SECRET_GET_METHOD, { authRef });
        if (ipcRes.handled) {
          if (ipcRes.result && typeof ipcRes.result.secret === 'string') {
            return ipcRes.result.secret;
          }
          if (typeof ipcRes.result === 'string') {
            return ipcRes.result;
          }
          return null;
        }
        if (!localUnlocked) {
          throw new KeychainError(
            'scrypt vault is locked; unlock interactively via CLI into kb-daemon RAM first',
            { code: 'KB_VAULT_LOCKED' }
          );
        }
        return ramEntries.has(authRef) ? ramEntries.get(authRef) : null;
      }

      default:
        throw new KeychainError(`Unsupported keychain backend: ${detected.backend}`, {
          code: 'KB_KEYCHAIN_UNSUPPORTED',
        });
    }
  }

  async function deleteSecret(authRef, callOpts = {}) {
    assertValidAuthRef(authRef);

    switch (detected.backend) {
      case 'darwin-keychain': {
        await runExecFile(
          execFileFn,
          opts.darwinBinary ?? '/usr/bin/security',
          ['delete-generic-password', '-s', serviceName, '-a', authRef],
          { env }
        );
        return { ok: true, backend: detected.backend, authRef };
      }

      case 'linux-secret-service': {
        await runExecFile(
          execFileFn,
          opts.linuxBinary ?? 'secret-tool',
          ['clear', 'service', serviceName, 'account', authRef],
          { env }
        );
        return { ok: true, backend: detected.backend, authRef };
      }

      case 'win32-credman':
      case 'wsl2-interop': {
        const bin = opts.win32Binary ?? 'powershell.exe';
        await runExecFile(
          execFileFn,
          bin,
          ['-NoProfile', '-NonInteractive', '-Command', '-'],
          {
            env: {
              ...env,
              KB_CRED_TARGET: `${serviceName}:${authRef}`,
            },
            stdin: buildWin32CredmanScript('delete'),
          }
        );
        return { ok: true, backend: detected.backend, authRef };
      }

      case 'linux-scrypt-vault': {
        const passphrase = callOpts.passphrase;
        if (!passphrase) {
          throw new KeychainError('Passphrase required to update scrypt vault', {
            code: 'KB_VAULT_PASSPHRASE_REQUIRED',
          });
        }
        const existingVault = readScryptVaultFile(vaultPath);
        if (!existingVault) return { ok: true, backend: detected.backend, authRef, existed: false };
        const decoded = decryptScryptVault(existingVault, passphrase);
        const entries = Object.create(null);
        for (const key of Object.keys(decoded)) entries[key] = decoded[key];
        const existed = Object.hasOwn(entries, authRef);
        if (existed) delete entries[authRef];
        const encrypted = encryptScryptVault(entries, passphrase, callOpts);
        writeScryptVaultFile(vaultPath, encrypted);
        ramEntries.delete(authRef);
        if (localUnlocked || daemonIpc) {
          await callDaemon(SECRET_LOCK_METHOD, {});
          if (Object.keys(entries).length > 0) {
            await callDaemon(SECRET_UNLOCK_METHOD, { entries });
          } else {
            localUnlocked = false;
          }
        }
        return { ok: true, backend: detected.backend, authRef, existed };
      }

      default:
        return { ok: false, backend: detected.backend, authRef };
    }
  }

  async function unlockVault(passphrase) {
    if (mcpStdio) {
      throw new KeychainError(
        'Interactive scrypt vault unlock over MCP stdio is prohibited; run CLI unlock instead',
        { code: 'KB_NO_MCP_STDIO_PROMPT' }
      );
    }
    assertValidPassphrase(passphrase);
    const vaultObj = readScryptVaultFile(vaultPath);
    if (!vaultObj) {
      throw new KeychainError(`scrypt vault file does not exist: ${vaultPath}`, {
        code: 'KB_VAULT_NOT_FOUND',
      });
    }
    const entries = decryptScryptVault(vaultObj, passphrase);

    ramEntries.clear();
    for (const [k, v] of Object.entries(entries)) {
      if (typeof v === 'string') {
        ramEntries.set(k, v);
      }
    }
    localUnlocked = true;

    const ipcRes = await callDaemon(SECRET_UNLOCK_METHOD, { entries });
    return {
      ok: true,
      unlockedCount: ramEntries.size,
      storedInDaemonRam: ipcRes.handled,
    };
  }

  async function lockVault() {
    ramEntries.clear();
    localUnlocked = false;
    const ipcRes = await callDaemon(SECRET_LOCK_METHOD, {});
    return {
      ok: true,
      clearedDaemonRam: ipcRes.handled,
    };
  }

  function isUnlocked() {
    return localUnlocked;
  }

  function checkHygiene() {
    const issues = [];
    const resolvedHome = path.resolve(kbHome);
    if (fs.existsSync(resolvedHome)) {
      let entries;
      try {
        entries = fs.readdirSync(resolvedHome);
      } catch {
        entries = [];
      }
      for (const name of entries) {
        if (PLAINTEXT_SECRET_FILENAMES.includes(name.toLowerCase())) {
          issues.push(`Prohibited plaintext secret file detected in kbHome: ${name}`);
        }
      }
    }

    const vaultCheck = assertNoSymlinkFileSafe(vaultPath);
    if (vaultCheck.error) {
      issues.push(vaultCheck.error);
    } else if (vaultCheck.exists) {
      if (!vaultCheck.stat.isFile()) {
        issues.push('scrypt vault path is not a regular file');
      } else {
        if (process.platform !== 'win32') {
          const perms = vaultCheck.stat.mode & 0o777;
          if ((perms & 0o077) !== 0) {
            issues.push(
              `scrypt vault permissions ${perms.toString(8).padStart(4, '0')} must be 0600`
            );
          }
        }
        try {
          const parsed = JSON.parse(fs.readFileSync(vaultCheck.resolved, 'utf8'));
          if (parsed.kdf !== 'scrypt' || parsed.cipher !== 'aes-256-gcm') {
            issues.push('scrypt vault file does not use required scrypt + aes-256-gcm');
          }
          if (Object.prototype.hasOwnProperty.call(parsed, 'wrapKey')) {
            issues.push('scrypt vault contains prohibited static wrapKey');
          }
          assertStrongScryptParams(parsed.params);
        } catch (err) {
          issues.push(`scrypt vault file validation failed: ${err.message}`);
        }
      }
    }

    return {
      ok: issues.length === 0,
      backend: detected,
      vaultPath: path.resolve(vaultPath),
      vaultExists: vaultCheck.exists,
      issues,
    };
  }

  return Object.freeze({
    backend: detected,
    vaultPath: path.resolve(vaultPath),
    detectBackend: () => detected,
    setSecret,
    getSecret,
    deleteSecret,
    unlockVault,
    lockVault,
    isUnlocked,
    checkHygiene,
  });
}

function assertNoSymlinkFileSafe(filePath) {
  try {
    return { ...assertNoSymlinkFile(filePath, 'scrypt vault'), error: null };
  } catch (err) {
    return { resolved: path.resolve(filePath), exists: true, stat: null, error: err.message };
  }
}
