import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

import { POSIX_SUN_PATH_MAX_BYTES, daemonPaths } from '../core/constants.mjs';

export const MAX_UNIX_SOCKET_PATH_BYTES = 104;
export const WINDOWS_PIPE_PREFIX = '\\\\.\\pipe\\kb-daemon-';
export const DEFAULT_MAX_FRAME_BYTES = 1024 * 1024;

export const WINDOWS_PIPE_ACL_EXEC_OPTIONS = Object.freeze({
  shell: false,
  windowsHide: true,
});

const MAX_PS_STDOUT_BYTES = 1024 * 1024;

if (POSIX_SUN_PATH_MAX_BYTES !== MAX_UNIX_SOCKET_PATH_BYTES) {
  throw new Error('POSIX sun_path constant mismatch');
}

const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true });

const FORBIDDEN_TCP_OPTION_KEYS = Object.freeze([
  'host',
  'hostname',
  'port',
  'family',
  'localAddress',
  'localPort',
  'lookup',
  'ipv6Only',
]);

const FORBIDDEN_ENVELOPE_HEADER_RE =
  /^(?:host|origin|x-forwarded-host|x-forwarded-for|sec-websocket-origin|sec-fetch-site|referer)$/i;

const ALLOWED_REQUEST_ENVELOPE_KEYS = new Set(['id', 'v', 'token', 'method', 'params']);

const HTTP_REQUEST_LINE_RE =
  /^(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE)\s+\S+/i;
const RAW_HTTP_HEADER_LINE_RE = /^(?:Host|Origin)\s*:/i;

// SIDs that must NEVER appear in a kb-daemon Named Pipe DACL, regardless of options.
const BROAD_WINDOWS_SIDS = new Set([
  'S-1-1-0', // Everyone
  'S-1-2-0', // Local
  'S-1-5-7', // Anonymous
  'S-1-5-11', // Authenticated Users
  'S-1-5-32-545', // BUILTIN\Users
  'S-1-5-32-546', // BUILTIN\Guests
]);

// Privileged local principals that the default process-token DACL of a pipe normally grants.
// They are permitted by default (callers may opt out with an explicit `false`), but never required.
export const WINDOWS_LOCAL_SYSTEM_SID = 'S-1-5-18';
export const WINDOWS_BUILTIN_ADMINISTRATORS_SID = 'S-1-5-32-544';

function resolveSidOpt(value, name) {
  if (value === undefined) return true;
  if (typeof value !== 'boolean') {
    throw new DaemonSecurityError(
      `Windows Named Pipe ACL option '${name}' must be a boolean when provided`,
      { code: 'KB_DAEMON_PIPE_ACL_INVALID' }
    );
  }
  return value;
}

const UNAVAILABLE_SOCKET_CODES = new Set([
  'ENOENT',
  'ECONNREFUSED',
  'ECONNRESET',
  'EPIPE',
  'ETIMEDOUT',
]);

export class DaemonSecurityError extends Error {
  constructor(message, { code = 'KB_DAEMON_SECURITY_ERROR', cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'DaemonSecurityError';
    this.code = code;
    this.isSecurityError = true;
  }
}

export class DaemonUnavailableError extends Error {
  constructor(message, { code = 'KB_DAEMON_UNAVAILABLE', cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'DaemonUnavailableError';
    this.code = code;
    this.isUnavailableError = true;
  }
}

export class DaemonRequestError extends Error {
  constructor(message, { code = 'KB_DAEMON_REQUEST_ERROR', cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'DaemonRequestError';
    this.code = code;
  }
}

export function isDaemonSecurityError(err) {
  return Boolean(
    err &&
      (err instanceof DaemonSecurityError ||
        err.isSecurityError === true ||
        err.name === 'DaemonSecurityError')
  );
}

export function isDaemonUnavailableError(err) {
  return Boolean(
    err &&
      !isDaemonSecurityError(err) &&
      (err instanceof DaemonUnavailableError ||
        err.isUnavailableError === true ||
        err.name === 'DaemonUnavailableError')
  );
}

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function assertSafePathString(value, label) {
  if (typeof value !== 'string') {
    throw new DaemonSecurityError(`${label} must be a string`, {
      code: 'KB_DAEMON_INVALID_PATH',
    });
  }
  if (value.includes('\0') || value.includes('\r') || value.includes('\n')) {
    throw new DaemonSecurityError(`${label} must not contain control or null bytes`, {
      code: 'KB_DAEMON_INVALID_PATH',
    });
  }
  if (value.trim().length === 0) {
    throw new DaemonSecurityError(`${label} must be a non-empty string`, {
      code: 'KB_DAEMON_INVALID_PATH',
    });
  }
  return value;
}

export function resolveCurrentUid(opts = {}) {
  const uid =
    opts.uid !== undefined
      ? opts.uid
      : typeof process.getuid === 'function'
        ? process.getuid()
        : 0;

  if (!Number.isInteger(uid) || uid < 0) {
    throw new DaemonSecurityError(`Invalid POSIX UID: ${String(uid)}`, {
      code: 'KB_DAEMON_INVALID_UID',
    });
  }
  return uid;
}

export function assertZeroTcpOptions(opts = {}) {
  if (typeof opts === 'number') {
    throw new DaemonSecurityError(
      'Numeric TCP port listener or connection is strictly prohibited for kb-daemon IPC',
      { code: 'KB_DAEMON_TCP_PROHIBITED' }
    );
  }
  if (typeof opts === 'string') {
    if (/^(?:tcp|http|https|ws|wss):\/\//i.test(opts.trim())) {
      throw new DaemonSecurityError(
        'Network URI transport is strictly prohibited for kb-daemon IPC',
        { code: 'KB_DAEMON_TCP_PROHIBITED' }
      );
    }
    return;
  }
  if (!isPlainObject(opts)) {
    return;
  }
  for (const key of FORBIDDEN_TCP_OPTION_KEYS) {
    if (opts[key] !== undefined) {
      throw new DaemonSecurityError(
        `Network TCP option '${key}' is strictly prohibited for kb-daemon IPC`,
        { code: 'KB_DAEMON_TCP_PROHIBITED' }
      );
    }
  }
  if (typeof opts.socketPath === 'string' && /^(?:tcp|http|https|ws|wss):\/\//i.test(opts.socketPath)) {
    throw new DaemonSecurityError(
      'Network URI socketPath is strictly prohibited for kb-daemon IPC',
      { code: 'KB_DAEMON_TCP_PROHIBITED' }
    );
  }
}

export function validateUnixSocketPath(socketPath) {
  const raw = assertSafePathString(socketPath, 'Unix socket path');
  const rawByteLen = Buffer.byteLength(raw, 'utf8');
  if (rawByteLen > MAX_UNIX_SOCKET_PATH_BYTES) {
    throw new DaemonSecurityError(
      `POSIX Unix socket path exceeds ${MAX_UNIX_SOCKET_PATH_BYTES} bytes (${rawByteLen} bytes)`,
      { code: 'KB_DAEMON_SOCKET_PATH_TOO_LONG' }
    );
  }

  const resolved = path.resolve(raw);
  const resolvedByteLen = Buffer.byteLength(resolved, 'utf8');
  if (resolvedByteLen > MAX_UNIX_SOCKET_PATH_BYTES) {
    throw new DaemonSecurityError(
      `Resolved POSIX Unix socket path exceeds ${MAX_UNIX_SOCKET_PATH_BYTES} bytes (${resolvedByteLen} bytes)`,
      { code: 'KB_DAEMON_SOCKET_PATH_TOO_LONG' }
    );
  }

  return resolved;
}

export function resolveDaemonEndpoint(opts = {}) {
  assertZeroTcpOptions(opts);

  const pathOpts = {
    home: opts.kbHome ?? opts.home,
    homedir: opts.homedir,
    tmpRoot: opts.tmpRoot,
    uid: opts.uid,
    platform: opts.platform,
    username: opts.username,
    env: opts.env,
    instance: opts.instance,
  };

  let basePaths;
  try {
    basePaths = daemonPaths(pathOpts);
  } catch (err) {
    if (err instanceof RangeError && /104|socket path exceeds/i.test(err.message)) {
      throw new DaemonSecurityError(err.message, {
        code: 'KB_DAEMON_SOCKET_PATH_TOO_LONG',
        cause: err,
      });
    }
    throw err;
  }

  if (basePaths.platform === 'win32') {
    const pipePath =
      opts.pipePath !== undefined
        ? opts.pipePath
        : opts.socketPath !== undefined
          ? opts.socketPath
          : basePaths.pipePath;
    validateWindowsPipePath(pipePath);
    return Object.freeze({
      ...basePaths,
      socketPath: pipePath,
      pipePath,
      tokenFile: opts.tokenFile ?? basePaths.tokenFile,
      pidFile: opts.pidFile ?? basePaths.pidFile,
    });
  }

  const socketPath =
    opts.socketPath !== undefined
      ? validateUnixSocketPath(opts.socketPath)
      : validateUnixSocketPath(basePaths.socketPath);
  const dir =
    opts.socketDir !== undefined
      ? path.resolve(assertSafePathString(opts.socketDir, 'socketDir'))
      : opts.socketPath !== undefined
        ? path.dirname(socketPath)
        : path.resolve(basePaths.dir);

  return Object.freeze({
    ...basePaths,
    dir,
    socketPath,
    tokenFile: opts.tokenFile ? path.resolve(opts.tokenFile) : basePaths.tokenFile,
    pidFile: opts.pidFile ? path.resolve(opts.pidFile) : basePaths.pidFile,
  });
}

export function verifySafeSocketDir(dir, opts = {}) {
  const safeDir = assertSafePathString(dir, 'Socket directory');
  const currentUid = resolveCurrentUid(opts);

  // Normalize with path.resolve BEFORE lstatSync to block trailing-'/' symlink bypasses.
  const resolvedDir = path.resolve(safeDir);

  let stat;
  try {
    stat = fs.lstatSync(resolvedDir);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      throw new DaemonUnavailableError(`Daemon socket directory does not exist: ${resolvedDir}`, {
        code: 'ENOENT',
        cause: err,
      });
    }
    throw err;
  }

  if (stat.isSymbolicLink()) {
    throw new DaemonSecurityError('Socket directory must not be a symbolic link', {
      code: 'KB_DAEMON_SOCKET_DIR_SYMLINK',
    });
  }
  if (!stat.isDirectory()) {
    throw new DaemonSecurityError('Socket directory path is not a directory', {
      code: 'KB_DAEMON_SOCKET_DIR_NOT_DIR',
    });
  }
  if (stat.uid !== currentUid) {
    throw new DaemonSecurityError(
      `Socket directory UID mismatch (expected ${currentUid}, found ${stat.uid})`,
      { code: 'KB_DAEMON_SOCKET_DIR_UID_MISMATCH' }
    );
  }
  const mode = stat.mode & 0o777;
  if (mode !== 0o700) {
    throw new DaemonSecurityError(
      `Socket directory mode must be 0700 (found 0${mode.toString(8)})`,
      { code: 'KB_DAEMON_SOCKET_DIR_MODE_INVALID' }
    );
  }

  return resolvedDir;
}

export function ensureSafeSocketDir(dir, opts = {}) {
  const safeDir = assertSafePathString(dir, 'Socket directory');
  const currentUid = resolveCurrentUid(opts);
  const resolvedDir = path.resolve(safeDir);

  let existingStat = null;
  try {
    existingStat = fs.lstatSync(resolvedDir);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') {
      throw err;
    }
  }

  if (existingStat !== null) {
    return verifySafeSocketDir(resolvedDir, { ...opts, uid: currentUid });
  }

  // The parent (tmpRoot, /tmp in production) may be absent in isolated setups;
  // create it recursively, but the leaf socket directory itself strictly.
  const parentDir = path.dirname(resolvedDir);
  if (parentDir && parentDir !== resolvedDir) {
    fs.mkdirSync(parentDir, { recursive: true });
  }
  try {
    fs.mkdirSync(resolvedDir, { recursive: false, mode: 0o700 });
  } catch (err) {
    if (err && err.code === 'EEXIST') {
      throw new DaemonSecurityError('Concurrent socket directory creation race detected', {
        code: 'KB_DAEMON_SOCKET_DIR_RACE',
        cause: err,
      });
    }
    throw err;
  }

  const createdStat = fs.lstatSync(resolvedDir);
  if (createdStat.isSymbolicLink() || !createdStat.isDirectory() || createdStat.uid !== currentUid) {
    throw new DaemonSecurityError('Created socket directory failed post-mkdir lstat check', {
      code: 'KB_DAEMON_SOCKET_DIR_RACE',
    });
  }

  fs.chmodSync(resolvedDir, 0o700);
  return verifySafeSocketDir(resolvedDir, { ...opts, uid: currentUid });
}

export function verifySafeSocketFile(socketPath, opts = {}) {
  const resolvedSocket = validateUnixSocketPath(socketPath);
  const currentUid = resolveCurrentUid(opts);

  if (opts.skipParentCheck !== true) {
    verifySafeSocketDir(path.dirname(resolvedSocket), { ...opts, uid: currentUid });
  }

  let stat;
  try {
    stat = fs.lstatSync(resolvedSocket);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      throw new DaemonUnavailableError(`Daemon socket file does not exist: ${resolvedSocket}`, {
        code: 'ENOENT',
        cause: err,
      });
    }
    throw err;
  }

  if (stat.isSymbolicLink()) {
    throw new DaemonSecurityError('Daemon Unix socket file must not be a symbolic link', {
      code: 'KB_DAEMON_SOCKET_SYMLINK',
    });
  }
  if (!stat.isSocket()) {
    throw new DaemonSecurityError('Daemon Unix socket path is not a domain socket', {
      code: 'KB_DAEMON_SOCKET_NOT_SOCKET',
    });
  }
  if (stat.uid !== currentUid) {
    throw new DaemonSecurityError(
      `Daemon Unix socket UID mismatch (expected ${currentUid}, found ${stat.uid})`,
      { code: 'KB_DAEMON_SOCKET_UID_MISMATCH' }
    );
  }
  const mode = stat.mode & 0o777;
  if (mode !== 0o600) {
    throw new DaemonSecurityError(
      `Daemon Unix socket mode must be 0600 (found 0${mode.toString(8)})`,
      { code: 'KB_DAEMON_SOCKET_MODE_INVALID' }
    );
  }

  return resolvedSocket;
}

export function hardenBoundSocketFile(socketPath, opts = {}) {
  const resolvedSocket = validateUnixSocketPath(socketPath);
  const currentUid = resolveCurrentUid(opts);

  verifySafeSocketDir(path.dirname(resolvedSocket), { ...opts, uid: currentUid });

  const preStat = fs.lstatSync(resolvedSocket);
  if (preStat.isSymbolicLink()) {
    throw new DaemonSecurityError('Bound Unix socket file must not be a symbolic link', {
      code: 'KB_DAEMON_SOCKET_SYMLINK',
    });
  }
  if (!preStat.isSocket()) {
    throw new DaemonSecurityError('Bound Unix socket path is not a domain socket', {
      code: 'KB_DAEMON_SOCKET_NOT_SOCKET',
    });
  }
  if (preStat.uid !== currentUid) {
    throw new DaemonSecurityError(
      `Bound Unix socket UID mismatch (expected ${currentUid}, found ${preStat.uid})`,
      { code: 'KB_DAEMON_SOCKET_UID_MISMATCH' }
    );
  }

  fs.chmodSync(resolvedSocket, 0o600);
  return verifySafeSocketFile(resolvedSocket, { ...opts, uid: currentUid, skipParentCheck: true });
}

// Ownership proof for cleanup: a daemon may only unlink the socket file it actually bound.
// libuv unlinks a bound pipe path itself on close, so the only case where the daemon's own unlink
// matters is a bind that FAILED because another listener owns the path — which must be preserved.
export function captureBoundSocketIdentity(socketPath) {
  const resolvedSocket = validateUnixSocketPath(socketPath);
  let stat;
  try {
    stat = fs.lstatSync(resolvedSocket);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
  if (!stat.isSocket()) return null;
  return Object.freeze({ path: resolvedSocket, dev: stat.dev, ino: stat.ino });
}

export function boundSocketIdentityMatches(socketPath, identity) {
  if (!isPlainObject(identity) || typeof identity.dev !== 'number' || typeof identity.ino !== 'number') {
    return false;
  }
  const resolvedSocket = validateUnixSocketPath(socketPath);
  if (identity.path !== undefined && identity.path !== resolvedSocket) {
    return false;
  }
  let stat;
  try {
    stat = fs.lstatSync(resolvedSocket);
  } catch (err) {
    if (err && err.code === 'ENOENT') return false;
    throw err;
  }
  if (stat.isSymbolicLink() || !stat.isSocket()) return false;
  return stat.dev === identity.dev && stat.ino === identity.ino;
}

export function validateWindowsPipePath(pipePath) {
  if (typeof pipePath !== 'string') {
    throw new DaemonSecurityError('Windows Named Pipe path must be a string', {
      code: 'KB_DAEMON_PIPE_INVALID_PREFIX',
    });
  }
  if (pipePath.includes('\0') || pipePath.includes('\r') || pipePath.includes('\n')) {
    throw new DaemonSecurityError('Windows Named Pipe path must not contain control characters', {
      code: 'KB_DAEMON_PIPE_INVALID_PREFIX',
    });
  }
  if (!pipePath.startsWith(WINDOWS_PIPE_PREFIX)) {
    throw new DaemonSecurityError(
      `Windows Named Pipe path must start with '${WINDOWS_PIPE_PREFIX}'`,
      { code: 'KB_DAEMON_PIPE_INVALID_PREFIX' }
    );
  }

  const suffix = pipePath.slice(WINDOWS_PIPE_PREFIX.length);
  if (suffix.length === 0 || suffix.length > 200 || !/^[A-Za-z0-9._-]+$/.test(suffix) || suffix.includes('..')) {
    throw new DaemonSecurityError(
      'Windows Named Pipe suffix contains invalid or traversal characters',
      { code: 'KB_DAEMON_PIPE_INVALID_PREFIX' }
    );
  }

  return pipePath;
}

export function buildWindowsPipeAclCommand(pipePath, opts = {}) {
  validateWindowsPipePath(pipePath);
  const env = opts.env ?? process.env;
  const systemRoot = env?.SystemRoot || 'C:\\Windows';
  const executable = path.win32.join(
    systemRoot,
    'System32',
    'WindowsPowerShell',
    'v1.0',
    'powershell.exe'
  );

  // Named pipes are kernel objects, not filesystem entries: a file/directory ACL API cannot read
  // their security descriptor. The helper therefore (1) proves existence by enumerating the live
  // pipe namespace, (2) opens the pipe as a client (GENERIC_READ implies READ_CONTROL, which
  // PipeStream.GetAccessControl() needs to read the kernel object's owner/DACL via SE_KERNEL_OBJECT),
  // and (3) always emits single-line JSON, including on error, so the caller never parses stderr.
  // `@(...)` keeps `entries` a JSON array even for 0 or 1 rules (ConvertTo-Json unwraps bare arrays).
  const script = [
    '$ErrorActionPreference = "Stop"',
    '$pipePath = $env:KB_PIPE_PATH',
    '$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()',
    '$currentSid = $identity.User.Value',
    '$isElevatedAdmin = (New-Object System.Security.Principal.WindowsPrincipal($identity)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)',
    '$sepIdx = $pipePath.LastIndexOf(\'\\\')',
    '$pipeDir = $pipePath.Substring(0, $sepIdx + 1)',
    '$pipeName = $pipePath.Substring($sepIdx + 1)',
    'try {',
    '  $found = $false',
    '  foreach ($entry in [System.IO.Directory]::GetFiles($pipeDir)) {',
    '    if ($entry.Substring($entry.LastIndexOf(\'\\\') + 1) -eq $pipeName) { $found = $true; break }',
    '  }',
    '  if (-not $found) { @{ missing = $true } | ConvertTo-Json -Compress; exit 0 }',
    '  $client = New-Object System.IO.Pipes.NamedPipeClientStream(\'.\', $pipeName, [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::Asynchronous)',
    '  try {',
    '    $client.Connect(2000)',
    '    $acl = $client.GetAccessControl()',
    '    $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value',
    '    $rules = @()',
    '    foreach ($r in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {',
    '      $rules += @{ sid = $r.IdentityReference.Value; type = $r.AccessControlType.ToString().ToLowerInvariant() }',
    '    }',
    '    @{ currentSid = $currentSid; isElevatedAdmin = $isElevatedAdmin; ownerSid = $ownerSid; entries = @($rules) } | ConvertTo-Json -Depth 5 -Compress',
    '  } finally {',
    '    $client.Dispose()',
    '  }',
    '} catch {',
    '  @{ ok = $false; reason = $_.Exception.Message } | ConvertTo-Json -Depth 5 -Compress',
    '}',
  ]
    .join('; ')
    // Keep block delimiters clean: no empty statements right after '{' or right before '}'.
    .replace(/\{; /g, '{ ')
    .replace(/;\s+\}/g, ' }');

  const timeoutMs =
    typeof opts.timeoutMs === 'number' &&
    Number.isFinite(opts.timeoutMs) &&
    opts.timeoutMs > 0
      ? Math.min(Math.ceil(opts.timeoutMs), 60_000)
      : 15000;

  return Object.freeze({
    executable,
    args: Object.freeze(['-NoProfile', '-NonInteractive', '-Command', script]),
    options: Object.freeze({
      ...WINDOWS_PIPE_ACL_EXEC_OPTIONS,
      encoding: 'utf8',
      timeout: timeoutMs,
      stdio: Object.freeze(['ignore', 'pipe', 'pipe']),
      env: { ...env, KB_PIPE_PATH: pipePath },
    }),
  });
}

export function buildWindowsPipeHardenCommand(pipePath, opts = {}) {
  validateWindowsPipePath(pipePath);
  const allowSystemSid = resolveSidOpt(opts.allowSystemSid, 'allowSystemSid');
  const allowAdministratorsSid = resolveSidOpt(opts.allowAdministratorsSid, 'allowAdministratorsSid');
  const baseEnv = opts.env ? { ...process.env, ...opts.env } : { ...process.env };
  const systemRoot = baseEnv.SystemRoot || 'C:\\Windows';
  const executable = path.win32.join(
    systemRoot,
    'System32',
    'WindowsPowerShell',
    'v1.0',
    'powershell.exe'
  );

  // libuv creates Windows named pipes with the process token's default DACL, which can grant
  // Everyone (S-1-1-0). Replace it with an explicit PROTECTED DACL granting FullControl strictly
  // to the current user SID (plus SYSTEM / elevated Administrators when enabled), via
  // CreateFileW(READ_CONTROL | WRITE_DAC) + SetSecurityInfo(SE_KERNEL_OBJECT).
  const csharp = [
    'using System;',
    'using System.Runtime.InteropServices;',
    'public static class KbPipeAcl {',
    '[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]',
    'public static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);',
    '[DllImport("kernel32.dll", SetLastError = true)]',
    'public static extern bool CloseHandle(IntPtr h);',
    '[DllImport("advapi32.dll", SetLastError = true)]',
    'public static extern uint SetSecurityInfo(IntPtr handle, int objType, uint secInfo, IntPtr owner, IntPtr group, byte[] dacl, IntPtr sacl);',
    '}',
  ].join(' ');

  const scriptTemplate = [
    '$ErrorActionPreference = "Stop"',
    '$pipePath = $env:KB_PIPE_PATH',
    '$allowSystem = ($env:KB_PIPE_ALLOW_SYSTEM -ne "0")',
    '$allowAdmins = ($env:KB_PIPE_ALLOW_ADMINS -ne "0")',
    '$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()',
    '$currentSid = $identity.User.Value',
    '$isElevatedAdmin = (New-Object System.Security.Principal.WindowsPrincipal($identity)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)',
    'try {',
    '  if (-not ("KbPipeAcl" -as [type])) { Add-Type -Language CSharp -TypeDefinition \'__KB_PIPE_ACL_CSHARP__\' }',
    '  $dacl = New-Object System.Security.AccessControl.DiscretionaryAcl($false, $false, 4)',
    '  $full = [int][System.IO.Pipes.PipeAccessRights]::FullControl',
    '  $allow = [System.Security.AccessControl.AccessControlType]::Allow',
    '  $noneInh = [System.Security.AccessControl.InheritanceFlags]::None',
    '  $noneProp = [System.Security.AccessControl.PropagationFlags]::None',
    '  $dacl.AddAccess($allow, (New-Object System.Security.Principal.SecurityIdentifier($currentSid)), $full, $noneInh, $noneProp)',
    '  if ($allowSystem) { $dacl.AddAccess($allow, (New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")), $full, $noneInh, $noneProp) }',
    '  if ($allowAdmins -and $isElevatedAdmin) { $dacl.AddAccess($allow, (New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")), $full, $noneInh, $noneProp) }',
    '  $daclBytes = New-Object byte[] $dacl.BinaryLength',
    '  $dacl.GetBinaryForm($daclBytes, 0)',
    '  $h = [IntPtr]::Zero',
    '  $e = 0',
    '  for ($attempt = 0; $attempt -lt 6; $attempt++) {',
    '    $h = [KbPipeAcl]::CreateFileW($pipePath, 0x00060000, 3, [IntPtr]::Zero, 3, 0x40000000, [IntPtr]::Zero)',
    '    if ($h -ne [IntPtr]::Zero -and $h -ne ([IntPtr](-1))) { break }',
    '    $e = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()',
    '    if ($e -ne 231 -or $attempt -eq 5) { break }',
    '    Start-Sleep -Milliseconds 100',
    '  }',
    '  if ($h -eq [IntPtr]::Zero -or $h -eq ([IntPtr](-1))) { @{ ok = $false; reason = "CreateFileW failed with Win32 error $e" } | ConvertTo-Json -Depth 5 -Compress; exit 0 }',
    '  try {',
    '    $rc = [KbPipeAcl]::SetSecurityInfo($h, 6, ([uint32]2147483652), [IntPtr]::Zero, [IntPtr]::Zero, $daclBytes, [IntPtr]::Zero)',
    '    if ($rc -ne 0) { @{ ok = $false; reason = "SetSecurityInfo failed with Win32 error $rc" } | ConvertTo-Json -Depth 5 -Compress; exit 0 }',
    '    $sids = @($currentSid)',
    '    if ($allowSystem) { $sids += "S-1-5-18" }',
    '    if ($allowAdmins -and $isElevatedAdmin) { $sids += "S-1-5-32-544" }',
    '    @{ ok = $true; currentSid = $currentSid; isElevatedAdmin = $isElevatedAdmin; allowedSids = @($sids) } | ConvertTo-Json -Depth 5 -Compress',
    '  } finally {',
    '    [void][KbPipeAcl]::CloseHandle($h)',
    '  }',
    '} catch {',
    '  @{ ok = $false; reason = $_.Exception.Message } | ConvertTo-Json -Depth 5 -Compress',
    '}',
  ]
    .join('; ')
    .replace(/\{; /g, '{ ')
    .replace(/;\s+\}/g, ' }');

  // Splice C# source after PowerShell delimiter normalization so the trailing C# `; }` is preserved.
  const script = scriptTemplate.replace('__KB_PIPE_ACL_CSHARP__', () => csharp);

  return Object.freeze({
    executable,
    args: Object.freeze(['-NoProfile', '-NonInteractive', '-Command', script]),
    options: Object.freeze({
      ...WINDOWS_PIPE_ACL_EXEC_OPTIONS,
      encoding: 'utf8',
      timeout: 15000,
      stdio: Object.freeze(['ignore', 'pipe', 'pipe']),
      env: {
        ...baseEnv,
        KB_PIPE_PATH: pipePath,
        KB_PIPE_ALLOW_SYSTEM: allowSystemSid ? '1' : '0',
        KB_PIPE_ALLOW_ADMINS: allowAdministratorsSid ? '1' : '0',
      },
    }),
  });
}

function evaluateWindowsPipeHardenResult(pipePath, rawResult) {
  if (rawResult === true) {
    return { ok: true, pipePath };
  }
  if (!isPlainObject(rawResult) || rawResult.ok !== true) {
    const reason = isPlainObject(rawResult) && rawResult.reason ? `: ${String(rawResult.reason)}` : '';
    throw new DaemonSecurityError(`Windows Named Pipe ACL hardening failed${reason}`, {
      code: 'KB_DAEMON_PIPE_ACL_INVALID',
    });
  }
  return {
    ok: true,
    pipePath,
    currentSid: rawResult.currentSid ?? null,
    isElevatedAdmin: rawResult.isElevatedAdmin === true,
    allowedSids: Array.isArray(rawResult.allowedSids) ? rawResult.allowedSids : [],
  };
}

function runWindowsPowerShellCommand(cmd, { errorMessage, invalidJsonMessage }) {
  // Spawn asynchronously with stdin ignored so Node's event loop stays alive while PowerShell
  // connects to this process's own named pipe (preventing synchronous self-deadlock).
  return new Promise((resolve, reject) => {
    let settled = false;
    let timedOut = false;
    let stdoutBytes = 0;
    const stdoutChunks = [];
    let child;
    let timer = null;

    const timeoutMs =
      typeof cmd.options?.timeout === 'number' &&
      Number.isFinite(cmd.options.timeout) &&
      cmd.options.timeout > 0
        ? cmd.options.timeout
        : 15000;

    const cleanupChild = () => {
      try {
        child.kill('SIGKILL');
      } catch {
        // Ignore if process already exited
      }
      try {
        child.stdout?.destroy();
      } catch {
        // Ignore
      }
      try {
        child.stderr?.destroy();
      } catch {
        // Ignore
      }
      try {
        child.unref?.();
      } catch {
        // Ignore
      }
    };

    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      if (err) reject(err);
      else resolve(value);
    };

    try {
      child = spawn(cmd.executable, cmd.args, {
        ...WINDOWS_PIPE_ACL_EXEC_OPTIONS,
        stdio: ['ignore', 'pipe', 'pipe'],
        env: cmd.options?.env,
      });
    } catch (err) {
      finish(
        new DaemonSecurityError(errorMessage, {
          code: 'KB_DAEMON_PIPE_ACL_INVALID',
          cause: err,
        })
      );
      return;
    }

    timer = setTimeout(() => {
      timedOut = true;
      // Tear down pipes immediately so a grandchild (e.g. csc.exe) holding inherited handles
      // cannot keep this promise pending past the timeout.
      cleanupChild();
      finish(
        new DaemonSecurityError(`${errorMessage} (timed out after ${timeoutMs} ms)`, {
          code: 'KB_DAEMON_PIPE_ACL_INVALID',
        })
      );
    }, timeoutMs);
    timer.unref?.();

    child.stdout.on('data', (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      stdoutBytes += buf.length;
      if (stdoutBytes > MAX_PS_STDOUT_BYTES) {
        cleanupChild();
        finish(
          new DaemonSecurityError(errorMessage, {
            code: 'KB_DAEMON_PIPE_ACL_INVALID',
          })
        );
        return;
      }
      stdoutChunks.push(buf);
    });

    // Drain stderr without retaining unbounded data so the child never stalls on a full pipe buffer.
    child.stderr.on('data', () => {});

    child.once('error', (err) => {
      finish(
        new DaemonSecurityError(errorMessage, {
          code: 'KB_DAEMON_PIPE_ACL_INVALID',
          cause: err,
        })
      );
    });

    child.once('close', (code, signal) => {
      if (settled) return;
      if (timedOut || code !== 0) {
        const suffix = signal ? ` (signal ${signal})` : ` (exit ${String(code)})`;
        finish(
          new DaemonSecurityError(`${errorMessage}${suffix}`, {
            code: 'KB_DAEMON_PIPE_ACL_INVALID',
          })
        );
        return;
      }
      const stdout = Buffer.concat(stdoutChunks).toString('utf8').trim();
      let parsed;
      try {
        parsed = JSON.parse(stdout);
      } catch (err) {
        finish(
          new DaemonSecurityError(invalidJsonMessage, {
            code: 'KB_DAEMON_PIPE_ACL_INVALID',
            cause: err,
          })
        );
        return;
      }
      finish(null, parsed);
    });
  });
}

export function hardenWindowsPipeAcl(pipePath, opts = {}) {
  validateWindowsPipePath(pipePath);
  resolveSidOpt(opts.allowSystemSid, 'allowSystemSid');
  resolveSidOpt(opts.allowAdministratorsSid, 'allowAdministratorsSid');

  if (typeof opts.aclHardener === 'function') {
    const hardened = opts.aclHardener(pipePath, opts);
    if (hardened && typeof hardened.then === 'function') {
      return hardened.then((resolved) => evaluateWindowsPipeHardenResult(pipePath, resolved));
    }
    return evaluateWindowsPipeHardenResult(pipePath, hardened);
  }

  const platform = opts.platform ?? process.platform;
  if (platform !== 'win32' || process.platform !== 'win32') {
    throw new DaemonSecurityError(
      'Windows Named Pipe ACL hardening requires a win32 host or an explicit aclHardener',
      { code: 'KB_DAEMON_PIPE_ACL_UNVERIFIABLE' }
    );
  }

  const cmd = buildWindowsPipeHardenCommand(pipePath, opts);
  return runWindowsPowerShellCommand(cmd, {
    errorMessage: 'Failed to harden Windows Named Pipe ACL',
    invalidJsonMessage: 'Invalid JSON output from Windows Named Pipe ACL hardening helper',
  }).then((parsed) => evaluateWindowsPipeHardenResult(pipePath, parsed));
}

function evaluateWindowsPipeAclResult(pipePath, rawResult, opts = {}) {
  if (rawResult === false || rawResult === null || rawResult === undefined) {
    throw new DaemonSecurityError('Windows Named Pipe ACL verification rejected pipe', {
      code: 'KB_DAEMON_PIPE_ACL_INVALID',
    });
  }

  if (rawResult === true) {
    if (opts.currentSid !== undefined && typeof opts.currentSid !== 'string') {
      throw new DaemonSecurityError('Invalid expected currentSid for Windows Named Pipe ACL', {
        code: 'KB_DAEMON_PIPE_ACL_INVALID',
      });
    }
    return { ok: true, pipePath, ownerSid: opts.currentSid ?? null };
  }

  if (!isPlainObject(rawResult)) {
    throw new DaemonSecurityError('Invalid Windows Named Pipe ACL result object', {
      code: 'KB_DAEMON_PIPE_ACL_INVALID',
    });
  }

  if (rawResult.missing === true) {
    throw new DaemonUnavailableError(`Windows Named Pipe does not exist: ${pipePath}`, {
      code: 'ENOENT',
    });
  }

  if (rawResult.ok === false) {
    throw new DaemonSecurityError(
      rawResult.reason
        ? `Windows Named Pipe ACL rejected: ${String(rawResult.reason)}`
        : 'Windows Named Pipe ACL rejected',
      { code: 'KB_DAEMON_PIPE_ACL_INVALID' }
    );
  }

  const allowSystemSid = resolveSidOpt(opts.allowSystemSid, 'allowSystemSid');
  const allowAdministratorsSid = resolveSidOpt(opts.allowAdministratorsSid, 'allowAdministratorsSid');

  const expectedSid = opts.currentSid ?? rawResult.currentSid;
  if (typeof expectedSid !== 'string' || expectedSid.trim().length === 0) {
    throw new DaemonSecurityError('Missing current user SID during Windows Named Pipe ACL check', {
      code: 'KB_DAEMON_PIPE_ACL_INVALID',
    });
  }

  // Only accept BUILTIN\Administrators (S-1-5-32-544) as pipe owner when the caller's process token
  // is strictly verified to be elevated in the Administrators role (UAC-filtered / standard tokens fail closed).
  const isElevatedAdmin =
    rawResult.isElevatedAdmin === true ||
    (rawResult.isElevatedAdmin === undefined && opts.isElevatedAdmin === true);
  const ownerSid = rawResult.ownerSid;
  const ownerAllowed =
    ownerSid === undefined ||
    ownerSid === expectedSid ||
    (ownerSid === WINDOWS_BUILTIN_ADMINISTRATORS_SID &&
      allowAdministratorsSid &&
      isElevatedAdmin);
  if (!ownerAllowed) {
    throw new DaemonSecurityError(
      `Windows Named Pipe owner SID mismatch (expected ${expectedSid}, found ${String(ownerSid)})`,
      { code: 'KB_DAEMON_PIPE_ACL_INVALID' }
    );
  }

  const allowedSids = [];
  if (Array.isArray(rawResult.allowedSids)) {
    for (const sid of rawResult.allowedSids) {
      if (typeof sid !== 'string' || sid.trim().length === 0) {
        throw new DaemonSecurityError('Malformed SID entry in Named Pipe allowedSids', {
          code: 'KB_DAEMON_PIPE_ACL_INVALID',
        });
      }
      allowedSids.push(sid.trim());
    }
  }

  if (Array.isArray(rawResult.entries)) {
    for (const entry of rawResult.entries) {
      if (!isPlainObject(entry) || typeof entry.sid !== 'string' || entry.sid.trim().length === 0) {
        throw new DaemonSecurityError('Malformed ACL rule entry in Named Pipe inspection', {
          code: 'KB_DAEMON_PIPE_ACL_INVALID',
        });
      }
      const accessKind = String(entry.type ?? entry.access ?? 'allow').toLowerCase();
      if (accessKind === 'allow') {
        allowedSids.push(entry.sid.trim());
      }
    }
  }

  if (allowedSids.length === 0) {
    if (rawResult.ok === true && ownerSid === expectedSid) {
      return { ok: true, pipePath, ownerSid: expectedSid };
    }
    throw new DaemonSecurityError('Windows Named Pipe ACL contains zero allow entries', {
      code: 'KB_DAEMON_PIPE_ACL_INVALID',
    });
  }

  // Default: the current user plus the local SYSTEM and BUILTIN\Administrators principals that the
  // default token DACL grants. Callers opt into strict user-only mode with an explicit `false`.
  const permittedSet = new Set([expectedSid]);
  if (allowSystemSid) {
    permittedSet.add(WINDOWS_LOCAL_SYSTEM_SID);
  }
  if (allowAdministratorsSid) {
    permittedSet.add(WINDOWS_BUILTIN_ADMINISTRATORS_SID);
  }
  const permittedList = [...permittedSet].join("', '");
  for (const sid of allowedSids) {
    if (BROAD_WINDOWS_SIDS.has(sid) || !permittedSet.has(sid)) {
      throw new DaemonSecurityError(
        `Windows Named Pipe ACL grants unauthorized access to SID '${sid}' (permitted SIDs: '${permittedList}')`,
        { code: 'KB_DAEMON_PIPE_ACL_INVALID' }
      );
    }
  }

  // Require the DACL to grant access to the caller (or BUILTIN\Administrators when the caller is
  // verified elevated admin and owns the pipe as S-1-5-32-544), rejecting SYSTEM-only DACLs.
  const hasCallerAccess =
    allowedSids.includes(expectedSid) ||
    (isElevatedAdmin &&
      allowAdministratorsSid &&
      ownerSid === WINDOWS_BUILTIN_ADMINISTRATORS_SID &&
      allowedSids.includes(WINDOWS_BUILTIN_ADMINISTRATORS_SID));
  if (!hasCallerAccess) {
    throw new DaemonSecurityError(
      `Windows Named Pipe ACL does not grant access to current user SID '${expectedSid}'`,
      { code: 'KB_DAEMON_PIPE_ACL_INVALID' }
    );
  }

  return { ok: true, pipePath, ownerSid: ownerSid ?? expectedSid };
}

export function verifyWindowsPipeAcl(pipePath, opts = {}) {
  validateWindowsPipePath(pipePath);

  if (typeof opts.aclChecker === 'function') {
    const checked = opts.aclChecker(pipePath, opts);
    if (checked && typeof checked.then === 'function') {
      return checked.then((resolved) => evaluateWindowsPipeAclResult(pipePath, resolved, opts));
    }
    return evaluateWindowsPipeAclResult(pipePath, checked, opts);
  }

  // Without an injected checker the PowerShell helper must actually run, so BOTH the configured
  // endpoint platform and the real host must be win32; a simulated pipe endpoint on a POSIX host
  // can never be verified and must fail closed instead of spawning a doomed helper.
  const platform = opts.platform ?? process.platform;
  if (platform !== 'win32' || process.platform !== 'win32') {
    throw new DaemonSecurityError(
      'Windows Named Pipe ACL check requires a win32 host or an explicit aclChecker',
      { code: 'KB_DAEMON_PIPE_ACL_UNVERIFIABLE' }
    );
  }

  const cmd = buildWindowsPipeAclCommand(pipePath, opts);
  return runWindowsPowerShellCommand(cmd, {
    errorMessage: 'Failed to query Windows Named Pipe ACL',
    invalidJsonMessage: 'Invalid JSON output from Windows Named Pipe ACL helper',
  }).then((parsed) => evaluateWindowsPipeAclResult(pipePath, parsed, opts));
}

function assertNoPrototypePollution(value, depth = 0) {
  if (depth > 32) {
    throw new DaemonSecurityError('IPC JSON payload exceeds maximum nesting depth', {
      code: 'KB_DAEMON_PROTOCOL_VIOLATION',
    });
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertNoPrototypePollution(value[i], depth + 1);
    }
    return;
  }
  if (isPlainObject(value)) {
    if (
      Object.prototype.hasOwnProperty.call(value, '__proto__') ||
      Object.prototype.hasOwnProperty.call(value, 'constructor') ||
      Object.prototype.hasOwnProperty.call(value, 'prototype')
    ) {
      throw new DaemonSecurityError('Prohibited prototype property in IPC frame', {
        code: 'KB_DAEMON_PROTOCOL_VIOLATION',
      });
    }
    for (const key of Object.keys(value)) {
      assertNoPrototypePollution(value[key], depth + 1);
    }
  }
}

export function validateIpcRequestEnvelope(frame) {
  if (!isPlainObject(frame)) {
    throw new DaemonSecurityError('IPC request frame must be a JSON object', {
      code: 'KB_DAEMON_PROTOCOL_VIOLATION',
    });
  }

  assertNoPrototypePollution(frame);

  for (const key of Object.keys(frame)) {
    if (FORBIDDEN_ENVELOPE_HEADER_RE.test(key)) {
      throw new DaemonSecurityError(
        `Unexpected '${key}' header/field is strictly prohibited on local daemon IPC`,
        { code: 'KB_DAEMON_FORBIDDEN_HEADER' }
      );
    }
  }

  if (frame.headers !== undefined) {
    if (isPlainObject(frame.headers)) {
      for (const hKey of Object.keys(frame.headers)) {
        if (FORBIDDEN_ENVELOPE_HEADER_RE.test(hKey)) {
          throw new DaemonSecurityError(
            `Unexpected HTTP/browser '${hKey}' header is strictly prohibited on local daemon IPC`,
            { code: 'KB_DAEMON_FORBIDDEN_HEADER' }
          );
        }
      }
    }
    throw new DaemonSecurityError(
      'HTTP headers object is strictly prohibited on framed local daemon IPC',
      { code: 'KB_DAEMON_FORBIDDEN_HEADER' }
    );
  }

  for (const key of Object.keys(frame)) {
    if (!ALLOWED_REQUEST_ENVELOPE_KEYS.has(key)) {
      throw new DaemonSecurityError(`Unexpected IPC envelope field '${key}'`, {
        code: 'KB_DAEMON_PROTOCOL_VIOLATION',
      });
    }
  }

  if (frame.v !== undefined && frame.v !== 1) {
    throw new DaemonSecurityError(`Unsupported IPC protocol version: ${String(frame.v)}`, {
      code: 'KB_DAEMON_PROTOCOL_VIOLATION',
    });
  }

  if (
    frame.id !== undefined &&
    frame.id !== null &&
    typeof frame.id !== 'string' &&
    (typeof frame.id !== 'number' || !Number.isFinite(frame.id))
  ) {
    throw new DaemonSecurityError('IPC request id must be a string, finite number, or null', {
      code: 'KB_DAEMON_PROTOCOL_VIOLATION',
    });
  }

  if (typeof frame.method !== 'string' || frame.method.length === 0) {
    throw new DaemonSecurityError('IPC request method must be a non-empty string', {
      code: 'KB_DAEMON_PROTOCOL_VIOLATION',
    });
  }

  if (frame.params !== undefined && !isPlainObject(frame.params)) {
    throw new DaemonSecurityError('IPC request params must be a plain object when provided', {
      code: 'KB_DAEMON_PROTOCOL_VIOLATION',
    });
  }

  return frame;
}

export function encodeIpcFrame(message, opts = {}) {
  const maxFrameBytes = opts.maxFrameBytes ?? DEFAULT_MAX_FRAME_BYTES;
  if (!Number.isInteger(maxFrameBytes) || maxFrameBytes < 64) {
    throw new RangeError('maxFrameBytes must be an integer >= 64');
  }
  if (!isPlainObject(message)) {
    throw new DaemonSecurityError('IPC frame must be a plain JSON object', {
      code: 'KB_DAEMON_PROTOCOL_VIOLATION',
    });
  }

  assertNoPrototypePollution(message);

  const json = JSON.stringify(message);
  if (typeof json !== 'string' || json.includes('\n') || json.includes('\r')) {
    throw new DaemonSecurityError('IPC frame failed strict single-line NDJSON serialization', {
      code: 'KB_DAEMON_PROTOCOL_VIOLATION',
    });
  }

  const buf = Buffer.from(`${json}\n`, 'utf8');
  if (buf.length > maxFrameBytes) {
    throw new DaemonSecurityError(
      `IPC frame exceeds maximum size limit of ${maxFrameBytes} bytes (${buf.length} bytes)`,
      { code: 'KB_DAEMON_FRAME_TOO_LARGE' }
    );
  }

  return buf;
}

function parseSingleLineBuffer(lineBuf, maxFrameBytes) {
  if (lineBuf.length > maxFrameBytes) {
    throw new DaemonSecurityError(
      `IPC frame exceeds maximum size limit of ${maxFrameBytes} bytes (${lineBuf.length} bytes)`,
      { code: 'KB_DAEMON_FRAME_TOO_LARGE' }
    );
  }

  if (
    lineBuf.length >= 3 &&
    lineBuf[0] === 0xef &&
    lineBuf[1] === 0xbb &&
    lineBuf[2] === 0xbf
  ) {
    throw new DaemonSecurityError('UTF-8 BOM is prohibited in NDJSON IPC frames', {
      code: 'KB_DAEMON_PROTOCOL_VIOLATION',
    });
  }

  let text;
  try {
    text = UTF8_FATAL_DECODER.decode(lineBuf);
  } catch (err) {
    throw new DaemonSecurityError('Invalid UTF-8 byte sequence in IPC frame', {
      code: 'KB_DAEMON_PROTOCOL_VIOLATION',
      cause: err,
    });
  }

  const trimmedForHttpCheck = text.replace(/\r$/, '').trim();
  if (
    HTTP_REQUEST_LINE_RE.test(trimmedForHttpCheck) ||
    RAW_HTTP_HEADER_LINE_RE.test(trimmedForHttpCheck)
  ) {
    throw new DaemonSecurityError(
      'HTTP request or Host/Origin header is strictly prohibited on local daemon IPC',
      { code: 'KB_DAEMON_FORBIDDEN_HEADER' }
    );
  }

  if (text.includes('\r')) {
    throw new DaemonSecurityError('CR/CRLF line endings are prohibited in NDJSON IPC frames', {
      code: 'KB_DAEMON_PROTOCOL_VIOLATION',
    });
  }

  if (text.length === 0) {
    throw new DaemonSecurityError('Empty line is prohibited in strict NDJSON IPC protocol', {
      code: 'KB_DAEMON_PROTOCOL_VIOLATION',
    });
  }

  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    throw new DaemonSecurityError('Malformed JSON in NDJSON IPC frame', {
      code: 'KB_DAEMON_PROTOCOL_VIOLATION',
      cause: err,
    });
  }

  if (!isPlainObject(parsed)) {
    throw new DaemonSecurityError('NDJSON IPC frame must decode to a JSON object', {
      code: 'KB_DAEMON_PROTOCOL_VIOLATION',
    });
  }

  assertNoPrototypePollution(parsed);
  return parsed;
}

export function createFrameParser(opts = {}) {
  const maxFrameBytes = opts.maxFrameBytes ?? DEFAULT_MAX_FRAME_BYTES;
  if (!Number.isInteger(maxFrameBytes) || maxFrameBytes < 64) {
    throw new RangeError('maxFrameBytes must be an integer >= 64');
  }
  const onFrame = opts.onFrame;
  const onError = opts.onError;

  let chunks = [];
  let totalBuffered = 0;
  let aborted = false;

  function fail(err) {
    aborted = true;
    chunks = [];
    totalBuffered = 0;
    if (typeof onError === 'function') {
      onError(err);
    } else {
      throw err;
    }
  }

  return {
    push(chunk) {
      if (aborted) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      if (buf.length === 0) return;

      let offset = 0;
      while (offset < buf.length && !aborted) {
        const newlineIdx = buf.indexOf(0x0a, offset);
        if (newlineIdx === -1) {
          const remainder = buf.subarray(offset);
          if (totalBuffered + remainder.length > maxFrameBytes) {
            fail(
              new DaemonSecurityError(
                `Unframed IPC stream exceeds maximum frame size of ${maxFrameBytes} bytes`,
                { code: 'KB_DAEMON_FRAME_TOO_LARGE' }
              )
            );
            return;
          }
          chunks.push(remainder);
          totalBuffered += remainder.length;
          break;
        }

        const slice = buf.subarray(offset, newlineIdx);
        offset = newlineIdx + 1;

        const lineLength = totalBuffered + slice.length;
        if (lineLength > maxFrameBytes) {
          fail(
            new DaemonSecurityError(
              `IPC frame exceeds maximum size limit of ${maxFrameBytes} bytes (${lineLength} bytes)`,
              { code: 'KB_DAEMON_FRAME_TOO_LARGE' }
            )
          );
          return;
        }

        const fullLine =
          chunks.length === 0
            ? slice
            : Buffer.concat([...chunks, slice], lineLength);
        chunks = [];
        totalBuffered = 0;

        let parsed;
        try {
          parsed = parseSingleLineBuffer(fullLine, maxFrameBytes);
        } catch (err) {
          fail(err);
          return;
        }

        if (typeof onFrame === 'function') {
          onFrame(parsed);
        }
      }
    },

    end() {
      if (aborted) return;
      if (totalBuffered > 0) {
        const trailing = Buffer.concat(chunks, totalBuffered);
        chunks = [];
        totalBuffered = 0;
        try {
          // Inspect trailing bytes so raw HTTP without trailing LF still classifies Host/Origin accurately.
          parseSingleLineBuffer(trailing, maxFrameBytes);
        } catch (err) {
          if (isDaemonSecurityError(err) && err.code === 'KB_DAEMON_FORBIDDEN_HEADER') {
            fail(err);
            return;
          }
        }
        fail(
          new DaemonSecurityError('Truncated NDJSON IPC frame without trailing LF', {
            code: 'KB_DAEMON_PROTOCOL_VIOLATION',
          })
        );
      }
    },
  };
}

export function createIpcNetServer(opts = {}) {
  assertZeroTcpOptions(opts);
  const endpointPath = assertSafePathString(opts.endpointPath, 'IPC endpointPath');
  if (endpointPath.startsWith('\\\\.\\pipe\\')) {
    validateWindowsPipePath(endpointPath);
  } else {
    validateUnixSocketPath(endpointPath);
  }

  const maxFrameBytes = opts.maxFrameBytes ?? DEFAULT_MAX_FRAME_BYTES;
  const onRequest = opts.onRequest;
  if (typeof onRequest !== 'function') {
    throw new TypeError('createIpcNetServer requires an onRequest handler');
  }

  const activeSockets = new Set();

  const server = net.createServer({ allowHalfOpen: false }, (socket) => {
    activeSockets.add(socket);
    socket.on('close', () => {
      activeSockets.delete(socket);
    });
    socket.on('error', (err) => {
      if (typeof opts.onSocketError === 'function') {
        opts.onSocketError(err);
      }
    });

    const writeResponseAndMaybeClose = (responseObj, closeAfter = false) => {
      if (socket.destroyed || !socket.writable) return;
      let encoded;
      try {
        encoded = encodeIpcFrame(responseObj, { maxFrameBytes });
      } catch {
        encoded = encodeIpcFrame(
          {
            id: responseObj?.id ?? null,
            ok: false,
            error: {
              code: 'KB_DAEMON_FRAME_TOO_LARGE',
              message: 'Response payload exceeds maximum IPC frame size',
            },
          },
          { maxFrameBytes }
        );
      }
      if (closeAfter) {
        socket.end(encoded);
      } else {
        socket.write(encoded);
      }
    };

    const parser = createFrameParser({
      maxFrameBytes,
      onError(err) {
        const code = err?.code ?? 'KB_DAEMON_PROTOCOL_VIOLATION';
        writeResponseAndMaybeClose(
          {
            id: null,
            ok: false,
            error: {
              code,
              message: err?.message ?? 'IPC framing error',
            },
          },
          true
        );
      },
      onFrame(frame) {
        Promise.resolve()
          .then(async () => {
            validateIpcRequestEnvelope(frame);
            return await onRequest(frame, socket);
          })
          .then((outcome) => {
            if (!outcome) return;
            const response = outcome.response ?? outcome;
            const closeSocket = outcome.closeSocket === true;
            const afterWrite = outcome.afterWrite;
            if (socket.destroyed || !socket.writable) {
              if (typeof afterWrite === 'function') afterWrite();
              return;
            }
            const encoded = encodeIpcFrame(response, { maxFrameBytes });
            if (closeSocket) {
              socket.end(encoded, () => {
                if (typeof afterWrite === 'function') afterWrite();
              });
            } else {
              socket.write(encoded, () => {
                if (typeof afterWrite === 'function') afterWrite();
              });
            }
          })
          .catch((err) => {
            const code = err?.code ?? 'KB_DAEMON_PROTOCOL_VIOLATION';
            const closeOnSecurity = isDaemonSecurityError(err);
            writeResponseAndMaybeClose(
              {
                id: isPlainObject(frame) && frame.id !== undefined ? frame.id : null,
                ok: false,
                error: {
                  code,
                  message: err?.message ?? 'IPC request failed',
                },
              },
              closeOnSecurity
            );
          });
      },
    });

    socket.on('data', (chunk) => {
      parser.push(chunk);
    });
    socket.on('end', () => {
      parser.end();
    });
  });

  async function listen() {
    await new Promise((resolve, reject) => {
      const onError = (err) => {
        server.removeListener('listening', onListening);
        reject(err);
      };
      const onListening = () => {
        server.removeListener('error', onError);
        resolve();
      };
      server.once('error', onError);
      server.once('listening', onListening);
      server.listen({
        path: endpointPath,
        readableAll: false,
        writableAll: false,
      });
    });

    const boundAddress = server.address();
    if (typeof boundAddress !== 'string') {
      await close();
      throw new DaemonSecurityError(
        'Non-IPC socket address detected after listen; TCP listeners are prohibited',
        { code: 'KB_DAEMON_TCP_PROHIBITED' }
      );
    }
    return boundAddress;
  }

  async function close() {
    for (const sock of activeSockets) {
      try {
        sock.destroy();
      } catch {
        // Ignore socket teardown error
      }
    }
    activeSockets.clear();

    if (!server.listening) {
      return;
    }

    await new Promise((resolve) => {
      server.close(() => resolve());
    });
  }

  return {
    server,
    listen,
    close,
    get listening() {
      return server.listening;
    },
    address() {
      return server.address();
    },
  };
}

export function sendIpcRequest(opts = {}) {
  assertZeroTcpOptions(opts);
  const endpointPath = assertSafePathString(opts.endpointPath, 'IPC endpointPath');
  if (endpointPath.startsWith('\\\\.\\pipe\\')) {
    validateWindowsPipePath(endpointPath);
  } else {
    validateUnixSocketPath(endpointPath);
  }

  const maxFrameBytes = opts.maxFrameBytes ?? DEFAULT_MAX_FRAME_BYTES;
  const timeoutMs = opts.timeoutMs;
  if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new RangeError('timeoutMs must be a positive finite number');
  }

  const encodedFrame = encodeIpcFrame(opts.requestFrame, { maxFrameBytes });

  return new Promise((resolve, reject) => {
    let settled = false;
    let socket = null;

    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (socket && !socket.destroyed) {
        socket.destroy();
      }
      if (err) {
        reject(err);
      } else {
        resolve(value);
      }
    };

    const timer = setTimeout(() => {
      finish(
        new DaemonUnavailableError(`Daemon IPC request timed out after ${timeoutMs} ms`, {
          code: 'KB_DAEMON_TIMEOUT',
        })
      );
    }, timeoutMs);
    timer.unref?.();

    const parser = createFrameParser({
      maxFrameBytes,
      onError(err) {
        finish(err);
      },
      onFrame(responseFrame) {
        finish(null, responseFrame);
      },
    });

    try {
      socket = net.createConnection({ path: endpointPath });
    } catch (err) {
      finish(
        new DaemonUnavailableError(`Failed to connect to daemon IPC endpoint: ${err.message}`, {
          code: err?.code ?? 'KB_DAEMON_UNAVAILABLE',
          cause: err,
        })
      );
      return;
    }

    socket.once('connect', () => {
      if (settled) return;
      if (socket.remoteAddress !== undefined || socket.remotePort !== undefined) {
        finish(
          new DaemonSecurityError('Network TCP remote socket detected; strictly prohibited', {
            code: 'KB_DAEMON_TCP_PROHIBITED',
          })
        );
        return;
      }
      socket.write(encodedFrame);
    });

    socket.on('data', (chunk) => {
      parser.push(chunk);
    });

    socket.once('error', (err) => {
      if (err && UNAVAILABLE_SOCKET_CODES.has(err.code)) {
        finish(
          new DaemonUnavailableError(`Daemon IPC connection unavailable (${err.code})`, {
            code: err.code,
            cause: err,
          })
        );
        return;
      }
      finish(err);
    });

    socket.once('close', () => {
      if (!settled) {
        finish(
          new DaemonUnavailableError('Daemon IPC socket closed before sending response', {
            code: 'KB_DAEMON_UNAVAILABLE',
          })
        );
      }
    });
  });
}
