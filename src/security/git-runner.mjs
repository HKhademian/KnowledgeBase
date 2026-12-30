import { execFile as nodeExecFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { tlsOptions } from '../core/constants.mjs';
import { extractOrigin } from './ssrf-guard.mjs';

const SUBMODULE_COMMANDS = new Set(['clone', 'fetch', 'pull', 'checkout']);

const REVISION_FIRST_SUBCOMMANDS = new Set([
  'rev-parse',
  'rev-list',
  'show',
  'log',
  'checkout',
  'diff',
  'reset',
]);

const FORBIDDEN_CONFIG_SECTIONS = new Set([
  'protocol',
  'submodule',
  'include',
  'includeif',
  'filter',
  'credential',
  'url',
  'alias',
]);

const ALLOWED_SUBCOMMANDS = new Set([
  'clone',
  'fetch',
  'pull',
  'push',
  'ls-remote',
  'checkout',
  'rev-parse',
  'rev-list',
  'show',
  'show-ref',
  'symbolic-ref',
  'log',
  'status',
  'diff',
  'ls-tree',
  'cat-file',
  'branch',
  'tag',
  'init',
  'add',
  'commit',
  'rm',
  'mv',
  'reset',
  'merge-base',
]);

// Strict option allowlist (exact flag match only — no abbreviated or arbitrary flags)
const ALLOWED_BOOLEAN_FLAGS = new Set([
  '--bare',
  '--single-branch',
  '--tags',
  '--no-tags',
  '--prune',
  '--quiet',
  '-q',
  '--heads',
  '--refs',
  '--porcelain',
  '--ff-only',
  '--atomic',
  '--dry-run',
  '--no-recurse-submodules',
  '--mirror',
  '--all',
  '--no-checkout',
  '--no-hardlinks',
  '--verify',
  '--name-only',
  '--short',
  '--abbrev-ref',
]);

// Strict value-taking option allowlist (supports `--flag value` and `--flag=value`)
const ALLOWED_VALUE_FLAGS = new Set([
  '--depth',
  '-b',
  '--branch',
  '-o',
  '--origin',
]);

const FALSY_GIT_BOOLS = new Set(['false', '0', 'off', 'no']);

export class GitRunnerError extends Error {
  constructor(message, { code = 'KB_GIT_RUNNER_ERROR', cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'GitRunnerError';
    this.code = code;
  }
}

function assertSafeArgValue(arg, transport) {
  if (typeof arg !== 'string') {
    throw new GitRunnerError('Git argument must be a string', {
      code: 'KB_GIT_INVALID_ARG',
    });
  }
  if (/[\x00-\x1f\x7f]/.test(arg)) {
    throw new GitRunnerError('Git argument must not contain ASCII control characters', {
      code: 'KB_GIT_INVALID_ARG',
    });
  }

  const trimmed = arg.replace(/^[\s\x00-\x20]+/, '');

  // Reject ext:: remote helper transport always
  if (/^ext::/i.test(trimmed)) {
    throw new GitRunnerError('Git ext:: protocol is prohibited', {
      code: 'KB_GIT_EXT_PROTOCOL_FORBIDDEN',
    });
  }

  // Reject all <transport>:: remote-helper prefixes (e.g. http::, https::, git::, fd::)
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*::/.test(trimmed)) {
    throw new GitRunnerError('Git remote-helper <transport>:: prefix is prohibited', {
      code: 'KB_GIT_REMOTE_HELPER_FORBIDDEN',
    });
  }

  // Reject any file: URI (including file:// and single-slash file:/...) on git-remote
  if (/^file:/i.test(trimmed) && transport !== 'git-local') {
    throw new GitRunnerError(
      'file:// URI is prohibited on git-remote transport (protocol.file.allow=never)',
      { code: 'KB_GIT_FILE_PROTOCOL_FORBIDDEN' }
    );
  }

  // Reject SCP-style user:pass@ credentials (plain git@host:org/repo.git has no ':' before '@')
  if (!/^[A-Za-z]:[\\/]/.test(trimmed) && /^[^/\s:@]+:[^/\s@]*@/.test(trimmed)) {
    throw new GitRunnerError(
      'Embedded user:pass@ credentials are prohibited in Git arguments',
      { code: 'KB_GIT_URL_USERINFO' }
    );
  }

  // Reject URL userinfo (user:pass@ or user@) in scheme:// URLs and single-slash special schemes
  const schemeIdx = trimmed.indexOf('://');
  if (schemeIdx !== -1) {
    const scheme = trimmed.slice(0, schemeIdx).toLowerCase();
    const afterSchemeRaw = trimmed.slice(schemeIdx + 3);
    const afterScheme = scheme === 'file' ? afterSchemeRaw : afterSchemeRaw.replace(/^[\\/]+/, '');
    const authorityEnd = afterScheme.search(/[/?#\\]/);
    const authority = authorityEnd === -1 ? afterScheme : afterScheme.slice(0, authorityEnd);
    if (authority.includes('@')) {
      throw new GitRunnerError(
        'URL userinfo (user:pass@) is prohibited in Git arguments; use origin-pinned GIT_ASKPASS',
        { code: 'KB_GIT_URL_USERINFO' }
      );
    }
    try {
      const parsed = new URL(trimmed);
      if (parsed.username !== '' || parsed.password !== '') {
        throw new GitRunnerError(
          'URL userinfo (user:pass@) is prohibited in Git arguments; use origin-pinned GIT_ASKPASS',
          { code: 'KB_GIT_URL_USERINFO' }
        );
      }
    } catch (err) {
      if (err instanceof GitRunnerError) throw err;
    }
    return;
  }

  // Check single-slash / no-slash special and Git transport schemes (e.g. https:/alice:pw@host/repo)
  const specialSchemeMatch = /^(https?|ssh|git|ftp|ftps):/i.exec(trimmed);
  if (specialSchemeMatch) {
    const afterColon = trimmed.slice(specialSchemeMatch[0].length);
    const stripped = afterColon.replace(/^[\\/]+/, '');
    const authorityEnd = stripped.search(/[/?#\\]/);
    const authority = authorityEnd === -1 ? stripped : stripped.slice(0, authorityEnd);
    if (authority.includes('@')) {
      throw new GitRunnerError(
        'URL userinfo (user:pass@) is prohibited in Git arguments; use origin-pinned GIT_ASKPASS',
        { code: 'KB_GIT_URL_USERINFO' }
      );
    }
    try {
      const parsed = new URL(trimmed);
      if (parsed.username !== '' || parsed.password !== '') {
        throw new GitRunnerError(
          'URL userinfo (user:pass@) is prohibited in Git arguments; use origin-pinned GIT_ASKPASS',
          { code: 'KB_GIT_URL_USERINFO' }
        );
      }
    } catch (err) {
      if (err instanceof GitRunnerError) throw err;
    }
  }
}

function checkConfigOverrideFlag(arg, nextArg) {
  const lower = arg.toLowerCase();
  let isConfigFlag = false;
  let cfgVal = '';

  if (arg === '-c') {
    isConfigFlag = true;
    cfgVal = String(nextArg ?? '');
  } else if (arg.startsWith('-c') && arg.length > 2) {
    // Attached -ckey=val (e.g. -ccore.hooksPath=/tmp/evil, -chttp.extraHeader=...)
    isConfigFlag = true;
    cfgVal = arg.slice(2);
  } else if (lower === '--config' || lower === '--config-env') {
    isConfigFlag = true;
    cfgVal = String(nextArg ?? '');
  } else if (lower.startsWith('--config=')) {
    isConfigFlag = true;
    cfgVal = arg.slice('--config='.length);
  } else if (lower.startsWith('--config-env=')) {
    isConfigFlag = true;
    cfgVal = arg.slice('--config-env='.length);
  }

  if (!isConfigFlag) return;

  if (/http\.extraheader/i.test(cfgVal)) {
    throw new GitRunnerError(
      'Passing -c http.extraHeader in Git argv is prohibited; use origin-pinned GIT_ASKPASS',
      { code: 'KB_GIT_EXTRA_HEADER_FORBIDDEN' }
    );
  }
  throw new GitRunnerError(
    `Caller-supplied Git config override '${arg}' is prohibited; locked security flags cannot be weakened`,
    { code: 'KB_GIT_CONFIG_OVERRIDE_FORBIDDEN' }
  );
}

function assertValidOptionValue(flagName, value, transport) {
  assertSafeArgValue(value, transport);
  if (value.length === 0 || value.startsWith('-')) {
    throw new GitRunnerError(
      `Invalid value '${value}' for Git option '${flagName}' (flag injection)`,
      { code: 'KB_GIT_FLAG_INJECTION' }
    );
  }
  if (flagName === '--depth' && !/^[1-9][0-9]*$/.test(value)) {
    throw new GitRunnerError(`Git option '--depth' requires a positive integer (got '${value}')`, {
      code: 'KB_GIT_INVALID_ARG',
    });
  }
}

export function buildHardenedGitArgs(args, opts = {}) {
  if (!Array.isArray(args) || args.length === 0) {
    throw new GitRunnerError('buildHardenedGitArgs requires a non-empty args array', {
      code: 'KB_GIT_INVALID_ARG',
    });
  }

  const transport = opts.transport ?? 'git-remote';
  if (transport !== 'git-remote' && transport !== 'git-local') {
    throw new GitRunnerError(`Invalid Git transport '${String(transport)}'`, {
      code: 'KB_GIT_INVALID_TRANSPORT',
    });
  }

  const subcommand = args[0];
  if (typeof subcommand !== 'string' || subcommand.length === 0) {
    throw new GitRunnerError(
      `First Git argument must be a subcommand (got '${String(subcommand)}')`,
      { code: 'KB_GIT_FLAG_INJECTION' }
    );
  }
  if (subcommand.startsWith('-')) {
    checkConfigOverrideFlag(subcommand, args[1]);
    throw new GitRunnerError(
      `First Git argument must be a subcommand (got '${subcommand}')`,
      { code: 'KB_GIT_FLAG_INJECTION' }
    );
  }
  assertSafeArgValue(subcommand, transport);
  if (!ALLOWED_SUBCOMMANDS.has(subcommand)) {
    throw new GitRunnerError(`Git subcommand '${subcommand}' is not allowlisted`, {
      code: 'KB_GIT_FLAG_INJECTION',
    });
  }

  const lockedPrefix = [
    '-c',
    'core.hooksPath=/dev/null',
    '-c',
    'core.fsmonitor=false',
    '-c',
    'core.symlinks=false',
    '-c',
    'core.askPass=',
    '-c',
    'protocol.ext.allow=never',
    '-c',
    transport === 'git-local' ? 'protocol.file.allow=user' : 'protocol.file.allow=never',
    '-c',
    'http.followRedirects=false',
    '-c',
    'credential.helper=',
  ];

  // Optional custom CA bundle validated via shared tlsOptions
  if (opts.caFile || opts.tls?.caFile) {
    const validatedTls = tlsOptions(opts.tls ?? { caFile: opts.caFile });
    if (validatedTls.caFile) {
      lockedPrefix.push('-c', `http.sslCAInfo=${validatedTls.caFile}`);
    }
  }

  const rest = args.slice(1);
  const sepIdx = rest.indexOf('--');
  const beforeSep = sepIdx === -1 ? rest : rest.slice(0, sepIdx);
  const afterSep = sepIdx === -1 ? [] : rest.slice(sepIdx + 1);

  const optionArgs = [];
  const inferredPositional = [];
  let hasNoRecurseFlag = false;

  for (let i = 0; i < beforeSep.length; i += 1) {
    const token = beforeSep[i];
    assertSafeArgValue(token, transport);

    if (token === '--no-recurse-submodules') {
      hasNoRecurseFlag = true;
      optionArgs.push(token);
      continue;
    }

    if (token.startsWith('-')) {
      checkConfigOverrideFlag(token, beforeSep[i + 1]);

      // Exact allowlisted boolean flag
      if (ALLOWED_BOOLEAN_FLAGS.has(token)) {
        optionArgs.push(token);
        continue;
      }

      // Exact allowlisted two-token value flag (e.g. --depth 1, -b main)
      if (ALLOWED_VALUE_FLAGS.has(token)) {
        if (i + 1 >= beforeSep.length) {
          throw new GitRunnerError(`Git option '${token}' requires a value`, {
            code: 'KB_GIT_INVALID_ARG',
          });
        }
        const value = beforeSep[i + 1];
        assertValidOptionValue(token, value, transport);
        optionArgs.push(token, value);
        i += 1;
        continue;
      }

      // Exact allowlisted --flag=value form (long flags only)
      const eqIdx = token.indexOf('=');
      if (eqIdx > 2 && token.startsWith('--')) {
        const flagName = token.slice(0, eqIdx);
        const value = token.slice(eqIdx + 1);
        if (ALLOWED_VALUE_FLAGS.has(flagName)) {
          assertValidOptionValue(flagName, value, transport);
          optionArgs.push(token);
          continue;
        }
      }

      // Reject every non-allowlisted option (including --upload-pack, abbreviated flags, -C<dir>, etc.)
      throw new GitRunnerError(`Prohibited or non-allowlisted Git flag '${token}' rejected`, {
        code: 'KB_GIT_FLAG_INJECTION',
      });
    }

    // Non-option arguments before '--' (placed after '--' on URI/path subcommands, or before '--' as validated revisions on revision-first subcommands)
    inferredPositional.push(token);
  }

  const explicitAfterSep = [
    ...afterSep,
    ...(Array.isArray(opts.positional) ? opts.positional : []),
  ];

  const cmdArgs = [subcommand];
  if (SUBMODULE_COMMANDS.has(subcommand) && !hasNoRecurseFlag) {
    cmdArgs.push('--no-recurse-submodules');
  }
  cmdArgs.push(...optionArgs);

  if (REVISION_FIRST_SUBCOMMANDS.has(subcommand)) {
    for (const rev of inferredPositional) {
      assertSafeArgValue(rev, transport);
      if (rev.startsWith('-')) {
        throw new GitRunnerError(
          `Leading '-' in revision Git argument '${rev}' rejected (flag injection)`,
          { code: 'KB_GIT_FLAG_INJECTION' }
        );
      }
    }
    for (const pos of explicitAfterSep) {
      assertSafeArgValue(pos, transport);
      if (pos.startsWith('-')) {
        throw new GitRunnerError(
          `Leading '-' in positional Git argument '${pos}' rejected (flag injection)`,
          { code: 'KB_GIT_FLAG_INJECTION' }
        );
      }
    }

    if (inferredPositional.length > 0) {
      const useEndOfOptions = subcommand !== 'rev-parse' || optionArgs.includes('--verify');
      if (useEndOfOptions) {
        cmdArgs.push('--end-of-options');
      }
      cmdArgs.push(...inferredPositional);
    }

    if (sepIdx !== -1 || explicitAfterSep.length > 0 || opts.forceSeparator === true) {
      cmdArgs.push('--', ...explicitAfterSep);
    }
  } else {
    const positionalArgs = [...inferredPositional, ...explicitAfterSep];

    for (const pos of positionalArgs) {
      assertSafeArgValue(pos, transport);
      if (pos.startsWith('-')) {
        throw new GitRunnerError(
          `Leading '-' in positional Git argument '${pos}' rejected (flag injection)`,
          { code: 'KB_GIT_FLAG_INJECTION' }
        );
      }
    }

    if (sepIdx !== -1 || positionalArgs.length > 0 || opts.forceSeparator === true) {
      cmdArgs.push('--', ...positionalArgs);
    }
  }

  return [...lockedPrefix, ...cmdArgs];
}

export function buildAskpassEnv(origin, token, opts = {}) {
  const pinnedOrigin = extractOrigin(origin);
  if (typeof token !== 'string' || token.length === 0 || /[\0\r\n]/.test(token)) {
    throw new GitRunnerError('GIT_ASKPASS token must be a non-empty single-line string', {
      code: 'KB_GIT_INVALID_TOKEN',
    });
  }

  const username =
    typeof opts.username === 'string' && opts.username.length > 0 && !/[\0\r\n]/.test(opts.username)
      ? opts.username
      : 'x-access-token';

  const baseTmp = opts.tmpDir ?? os.tmpdir();
  const tempDir = fs.mkdtempSync(path.join(baseTmp, 'kb-askpass-'));
  if (process.platform !== 'win32') {
    fs.chmodSync(tempDir, 0o700);
  }

  const jsHelperPath = path.join(tempDir, 'askpass-helper.mjs');
  const helperCode = [
    "const prompt = process.argv[2] ?? '';",
    "const pinned = process.env.KB_ASKPASS_ORIGIN ?? '';",
    "const token = process.env.KB_ASKPASS_TOKEN ?? '';",
    "const username = process.env.KB_ASKPASS_USERNAME ?? 'x-access-token';",
    "const match = prompt.match(/https?:\\/\\/[^\\s'\"<>]+/i);",
    'if (!match || !pinned) { process.exit(1); }',
    'let promptedOrigin;',
    'try {',
    '  const parsed = new URL(match[0]);',
    '  promptedOrigin = parsed.origin;',
    '} catch {',
    '  process.exit(1);',
    '}',
    'if (promptedOrigin !== pinned) { process.exit(1); }',
    'if (/^\\s*username\\b/i.test(prompt)) {',
    '  process.stdout.write(username + "\\n");',
    '  process.exit(0);',
    '}',
    'if (/^\\s*password\\b/i.test(prompt)) {',
    '  process.stdout.write(token + "\\n");',
    '  process.exit(0);',
    '}',
    'process.exit(1);',
    '',
  ].join('\n');

  fs.writeFileSync(jsHelperPath, helperCode, { encoding: 'utf8', mode: 0o700 });

  let scriptPath;
  if (process.platform === 'win32') {
    scriptPath = path.join(tempDir, 'askpass.cmd');
    const cmdWrapper = `@echo off\r\n"${process.execPath}" "${jsHelperPath}" %*\r\n`;
    fs.writeFileSync(scriptPath, cmdWrapper, { encoding: 'utf8', mode: 0o700 });
  } else {
    scriptPath = path.join(tempDir, 'askpass.sh');
    const escapedNode = process.execPath.replace(/'/g, "'\\''");
    const escapedJs = jsHelperPath.replace(/'/g, "'\\''");
    const shWrapper = `#!/bin/sh\nexec '${escapedNode}' '${escapedJs}' "$1"\n`;
    fs.writeFileSync(scriptPath, shWrapper, { encoding: 'utf8', mode: 0o700 });
    fs.chmodSync(scriptPath, 0o700);
  }

  let cleaned = false;
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    try {
      fs.rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup
    }
  };

  return {
    origin: pinnedOrigin,
    scriptPath,
    tempDir,
    env: {
      GIT_ASKPASS: scriptPath,
      GIT_TERMINAL_PROMPT: '0',
      GCM_INTERACTIVE: 'never',
      KB_ASKPASS_ORIGIN: pinnedOrigin,
      KB_ASKPASS_TOKEN: token,
      KB_ASKPASS_USERNAME: username,
    },
    cleanup,
  };
}

export async function runHardenedGit(args, opts = {}) {
  const hardenedArgs = buildHardenedGitArgs(args, opts);
  const gitBinary = typeof opts.gitBinary === 'string' && opts.gitBinary.length > 0 ? opts.gitBinary : 'git';
  const execFileFn = typeof opts.execFile === 'function' ? opts.execFile : nodeExecFile;

  let askpass = null;
  if (opts.auth) {
    askpass = buildAskpassEnv(opts.auth.origin, opts.auth.token, {
      username: opts.auth.username,
      tmpDir: opts.auth.tmpDir,
    });
  }

  const childEnv = {
    ...(opts.env ?? process.env),
    GIT_TERMINAL_PROMPT: '0',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    ...(askpass ? askpass.env : {}),
  };

  // Never inherit ambient GIT_ASKPASS/SSH_ASKPASS when no explicit auth was supplied
  if (!askpass) {
    delete childEnv.GIT_ASKPASS;
    delete childEnv.SSH_ASKPASS;
    delete childEnv.KB_ASKPASS_TOKEN;
    delete childEnv.KB_ASKPASS_ORIGIN;
  }

  const execOpts = {
    cwd: opts.cwd,
    env: childEnv,
    timeout: opts.timeoutMs ?? 30_000,
    maxBuffer: opts.maxBuffer ?? 16 * 1024 * 1024,
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
  };

  try {
    const result = await new Promise((resolve, reject) => {
      execFileFn(gitBinary, hardenedArgs, execOpts, (err, stdout, stderr) => {
        if (err) {
          const wrapped = new GitRunnerError(`Git command failed: ${err.message}`, {
            code: 'KB_GIT_EXEC_FAILED',
            cause: err,
          });
          wrapped.stdout = stdout ?? '';
          wrapped.stderr = stderr ?? '';
          wrapped.args = hardenedArgs;
          reject(wrapped);
          return;
        }
        resolve({
          stdout: typeof stdout === 'string' ? stdout : String(stdout ?? ''),
          stderr: typeof stderr === 'string' ? stderr : String(stderr ?? ''),
          args: hardenedArgs,
        });
      });
    });
    return result;
  } finally {
    if (askpass) {
      askpass.cleanup();
    }
  }
}

export function assertRepoPathContained(repoRoot, relPath) {
  if (typeof repoRoot !== 'string' || repoRoot.trim().length === 0 || repoRoot.includes('\0')) {
    throw new GitRunnerError('repoRoot must be a non-empty path without null bytes', {
      code: 'KB_GIT_PATH_ESCAPE',
    });
  }
  if (typeof relPath !== 'string' || relPath.length === 0 || relPath.includes('\0')) {
    throw new GitRunnerError('relPath must be a non-empty path without null bytes', {
      code: 'KB_GIT_PATH_ESCAPE',
    });
  }
  if (relPath.startsWith('/') || relPath.includes('\\') || /^[A-Za-z]:/.test(relPath)) {
    throw new GitRunnerError(`Path '${relPath}' must be a relative POSIX path inside repo root`, {
      code: 'KB_GIT_PATH_ESCAPE',
    });
  }

  const resolvedRoot = path.resolve(repoRoot);
  let rootStat;
  try {
    rootStat = fs.lstatSync(resolvedRoot);
  } catch (err) {
    throw new GitRunnerError(`Repository root does not exist: ${err.message}`, {
      code: 'KB_GIT_REPO_NOT_FOUND',
      cause: err,
    });
  }
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new GitRunnerError('Repository root must be a real directory, not a symlink', {
      code: 'KB_GIT_SYMLINK_FORBIDDEN',
    });
  }

  const realRoot = fs.realpathSync(resolvedRoot);
  const segments = relPath.split('/').filter((s) => s.length > 0);
  if (segments.length === 0) {
    throw new GitRunnerError('relPath resolves to empty relative segments', {
      code: 'KB_GIT_PATH_ESCAPE',
    });
  }

  // Reject any explicit traversal segments and verify every existing component is not a symlink
  let cursor = realRoot;
  for (const seg of segments) {
    if (seg === '..' || seg === '.') {
      throw new GitRunnerError(`Path traversal segment '${seg}' rejected`, {
        code: 'KB_GIT_PATH_ESCAPE',
      });
    }
    cursor = path.join(cursor, seg);
    let stat;
    try {
      stat = fs.lstatSync(cursor);
    } catch (err) {
      throw new GitRunnerError(`Target path '${relPath}' does not exist inside repo`, {
        code: 'KB_GIT_PATH_NOT_FOUND',
        cause: err,
      });
    }
    if (stat.isSymbolicLink()) {
      throw new GitRunnerError(`Symlink detected at '${relPath}'; symlinks are prohibited`, {
        code: 'KB_GIT_SYMLINK_FORBIDDEN',
      });
    }
  }

  const realTarget = fs.realpathSync(cursor);
  const rootPrefix = realRoot.endsWith(path.sep) ? realRoot : `${realRoot}${path.sep}`;
  if (realTarget !== realRoot && !realTarget.startsWith(rootPrefix)) {
    throw new GitRunnerError(`Canonical path escapes repository root`, {
      code: 'KB_GIT_PATH_ESCAPE',
    });
  }

  return {
    realRoot,
    realPath: realTarget,
  };
}

function assertSafeGitConfigEntry(section, key, hasValue, rawValue) {
  const sec = section.toLowerCase();
  const k = key.toLowerCase();
  const val = rawValue.toLowerCase();

  if (FORBIDDEN_CONFIG_SECTIONS.has(sec)) {
    throw new GitRunnerError(
      `Unsafe Git config section '${section}' detected in repo config`,
      { code: 'KB_GIT_UNSAFE_CONFIG' }
    );
  }

  if (sec === 'core') {
    if (k === 'fsmonitor' || k === 'symlinks') {
      if (hasValue && FALSY_GIT_BOOLS.has(val)) return;
      throw new GitRunnerError(
        `Unsafe Git config directive 'core.${key}' detected in repo config`,
        { code: 'KB_GIT_UNSAFE_CONFIG' }
      );
    }
    if (k === 'hookspath') {
      if (hasValue && val === '/dev/null') return;
      throw new GitRunnerError(
        `Unsafe Git config directive 'core.${key}' detected in repo config`,
        { code: 'KB_GIT_UNSAFE_CONFIG' }
      );
    }
    if (
      k === 'sshcommand' ||
      k === 'gitproxy' ||
      k === 'askpass' ||
      k === 'pager' ||
      k === 'editor'
    ) {
      throw new GitRunnerError(
        `Unsafe Git config directive 'core.${key}' detected in repo config`,
        { code: 'KB_GIT_UNSAFE_CONFIG' }
      );
    }
    return;
  }

  if (
    sec === 'remote' &&
    (k === 'uploadpack' ||
      k === 'receivepack' ||
      k === 'vcs' ||
      k === 'proxy' ||
      k === 'proxyauthmethod')
  ) {
    throw new GitRunnerError(
      `Unsafe Git config directive 'remote.*.${key}' detected in repo config`,
      { code: 'KB_GIT_UNSAFE_CONFIG' }
    );
  }

  if (sec === 'http') {
    if (k === 'extraheader' || k === 'proxy' || k === 'proxyauthmethod') {
      throw new GitRunnerError(
        `Unsafe Git config directive 'http.${key}' detected in repo config`,
        { code: 'KB_GIT_UNSAFE_CONFIG' }
      );
    }
    if (k === 'followredirects') {
      if (hasValue && FALSY_GIT_BOOLS.has(val)) return;
      throw new GitRunnerError(
        `Unsafe Git config directive 'http.${key}' detected in repo config`,
        { code: 'KB_GIT_UNSAFE_CONFIG' }
      );
    }
    if (k === 'sslverify') {
      if (hasValue && val === 'true') return;
      throw new GitRunnerError(
        `Unsafe Git config directive 'http.${key}' detected in repo config`,
        { code: 'KB_GIT_UNSAFE_CONFIG' }
      );
    }
    return;
  }

  if (sec === 'diff' && k === 'textconv') {
    throw new GitRunnerError(
      `Unsafe Git config directive 'diff.*.textconv' detected in repo config`,
      { code: 'KB_GIT_UNSAFE_CONFIG' }
    );
  }
}

function parseGitConfigEntries(content) {
  const entries = [];
  const len = content.length;
  let i = 0;
  let currentSection = '';

  const skipLineComment = () => {
    while (i < len && content[i] !== '\n') {
      i += 1;
    }
  };

  while (i < len) {
    // Skip whitespace and newlines
    while (i < len && (content[i] === ' ' || content[i] === '\t' || content[i] === '\r' || content[i] === '\n')) {
      i += 1;
    }
    if (i >= len) break;

    const ch = content[i];
    if (ch === '#' || ch === ';') {
      skipLineComment();
      continue;
    }

    // Section header: [section] or [section "subsection"] or [section.subsection]
    if (ch === '[') {
      i += 1;
      // Skip leading spaces inside '['
      while (i < len && (content[i] === ' ' || content[i] === '\t')) {
        i += 1;
      }
      const secStart = i;
      while (i < len && /[A-Za-z0-9-]/.test(content[i])) {
        i += 1;
      }
      const sectionName = content.slice(secStart, i);
      if (!sectionName) {
        throw new GitRunnerError('Malformed section header in Git config', {
          code: 'KB_GIT_UNSAFE_CONFIG',
        });
      }

      // Advance to closing ']', respecting quoted subsections
      let inSubQuote = false;
      let closed = false;
      while (i < len) {
        const c = content[i];
        if (c === '\n') break;
        if (inSubQuote) {
          if (c === '\\' && i + 1 < len) {
            i += 2;
            continue;
          }
          if (c === '"') {
            inSubQuote = false;
          }
        } else if (c === '"') {
          inSubQuote = true;
        } else if (c === ']') {
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) {
        throw new GitRunnerError('Unterminated section header in Git config', {
          code: 'KB_GIT_UNSAFE_CONFIG',
        });
      }

      currentSection = sectionName.toLowerCase();
      // Reject inherently forbidden sections immediately even if empty
      if (FORBIDDEN_CONFIG_SECTIONS.has(currentSection)) {
        throw new GitRunnerError(
          `Unsafe Git config section '${sectionName}' detected in repo config`,
          { code: 'KB_GIT_UNSAFE_CONFIG' }
        );
      }
      // Continue immediately after ']' so inline directives like `[core] fsmonitor = ...` are parsed
      continue;
    }

    // Variable entry inside currentSection
    const keyStart = i;
    while (i < len && /[A-Za-z0-9-]/.test(content[i])) {
      i += 1;
    }
    const key = content.slice(keyStart, i);
    if (!key) {
      // Unrecognized token — fail closed
      throw new GitRunnerError('Malformed directive in Git config', {
        code: 'KB_GIT_UNSAFE_CONFIG',
      });
    }

    // Skip horizontal whitespace between key and '=' or EOL
    while (i < len && (content[i] === ' ' || content[i] === '\t')) {
      i += 1;
    }

    if (i >= len || content[i] === '\n' || content[i] === '\r' || content[i] === '#' || content[i] === ';' || content[i] === '[') {
      // Valueless boolean key (treated as true in Git config)
      if (i < len && (content[i] === '#' || content[i] === ';')) {
        skipLineComment();
      }
      entries.push({ section: currentSection, key, hasValue: false, value: '' });
      continue;
    }

    if (content[i] !== '=') {
      throw new GitRunnerError(`Malformed Git config entry near key '${key}'`, {
        code: 'KB_GIT_UNSAFE_CONFIG',
      });
    }

    // Consume '=' and skip leading unquoted horizontal whitespace
    i += 1;
    while (i < len && (content[i] === ' ' || content[i] === '\t')) {
      i += 1;
    }

    // Parse value (handling quotes, escapes, line continuations, and inline comments)
    let inQuotes = false;
    let rawVal = '';
    let trimmedEnd = 0;
    while (i < len) {
      const c = content[i];
      if (c === '\\') {
        if (i + 1 < len && content[i + 1] === '\n') {
          i += 2;
          continue;
        }
        if (i + 2 < len && content[i + 1] === '\r' && content[i + 2] === '\n') {
          i += 3;
          continue;
        }
        if (i + 1 < len) {
          const esc = content[i + 1];
          if (esc === 'n') rawVal += '\n';
          else if (esc === 't') rawVal += '\t';
          else if (esc === 'b') rawVal += '\b';
          else rawVal += esc;
          trimmedEnd = rawVal.length;
          i += 2;
          continue;
        }
      }
      if (c === '"') {
        inQuotes = !inQuotes;
        i += 1;
        continue;
      }
      if (!inQuotes) {
        if (c === '\n') {
          i += 1;
          break;
        }
        if (c === '\r') {
          i += 1;
          continue;
        }
        if (c === '#' || c === ';') {
          skipLineComment();
          break;
        }
      }
      rawVal += c;
      if (inQuotes || (c !== ' ' && c !== '\t')) {
        trimmedEnd = rawVal.length;
      }
      i += 1;
    }

    entries.push({ section: currentSection, key, hasValue: true, value: rawVal.slice(0, trimmedEnd) });
  }

  return entries;
}

function inspectGitConfigFile(configPath) {
  let content;
  try {
    const stat = fs.lstatSync(configPath);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new GitRunnerError('Git config file must be a regular file, not a symlink', {
        code: 'KB_GIT_SYMLINK_FORBIDDEN',
      });
    }
    content = fs.readFileSync(configPath, 'utf8');
  } catch (err) {
    if (err instanceof GitRunnerError) throw err;
    if (err && err.code === 'ENOENT') return;
    throw err;
  }

  const entries = parseGitConfigEntries(content);
  for (const entry of entries) {
    assertSafeGitConfigEntry(entry.section, entry.key, entry.hasValue, entry.value);
  }
}

function inspectGitHooksDir(hooksDir) {
  let entries;
  try {
    const stat = fs.lstatSync(hooksDir);
    if (stat.isSymbolicLink()) {
      throw new GitRunnerError('Git hooks directory must not be a symlink', {
        code: 'KB_GIT_SYMLINK_FORBIDDEN',
      });
    }
    if (!stat.isDirectory()) return;
    entries = fs.readdirSync(hooksDir);
  } catch (err) {
    if (err instanceof GitRunnerError) throw err;
    if (err && err.code === 'ENOENT') return;
    throw err;
  }

  for (const name of entries) {
    const full = path.join(hooksDir, name);
    const st = fs.lstatSync(full);
    if (st.isSymbolicLink()) {
      throw new GitRunnerError(`Symlink hook '${name}' detected in hooks directory`, {
        code: 'KB_GIT_HOOKS_FORBIDDEN',
      });
    }
    if (!name.endsWith('.sample')) {
      throw new GitRunnerError(`Active Git hook '${name}' is prohibited`, {
        code: 'KB_GIT_HOOKS_FORBIDDEN',
      });
    }
  }
}

function lstatIfExists(targetPath) {
  try {
    return fs.lstatSync(targetPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
}

export function rejectUnsafeGitRepo(repoDir) {
  if (typeof repoDir !== 'string' || repoDir.trim().length === 0 || repoDir.includes('\0')) {
    throw new GitRunnerError('repoDir must be a non-empty path', {
      code: 'KB_GIT_INVALID_ARG',
    });
  }

  // Normalize BEFORE lstatSync so trailing slashes cannot dereference a symlink on POSIX
  const resolvedRepoDir = path.resolve(repoDir);
  const rootStat = fs.lstatSync(resolvedRepoDir);
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new GitRunnerError('Repository directory must be a real directory, not a symlink', {
      code: 'KB_GIT_SYMLINK_FORBIDDEN',
    });
  }

  const realRoot = fs.realpathSync(resolvedRepoDir);
  const dotGitPath = path.join(realRoot, '.git');
  const dotGitStat = lstatIfExists(dotGitPath);
  let gitMetaDir = null;

  if (dotGitStat !== null) {
    if (dotGitStat.isSymbolicLink()) {
      throw new GitRunnerError('.git must not be a symlink', {
        code: 'KB_GIT_SYMLINK_FORBIDDEN',
      });
    }
    if (!dotGitStat.isDirectory()) {
      throw new GitRunnerError('.git must be a directory; gitfile indirection is prohibited', {
        code: 'KB_GIT_UNSAFE_CONFIG',
      });
    }
    gitMetaDir = dotGitPath;

    // Reject .git/modules directory or file/symlink (submodule metadata)
    const dotGitModules = lstatIfExists(path.join(dotGitPath, 'modules'));
    if (dotGitModules !== null) {
      throw new GitRunnerError('Git .git/modules directory is prohibited', {
        code: 'KB_GIT_SUBMODULE_FORBIDDEN',
      });
    }
  } else {
    const bareHead = lstatIfExists(path.join(realRoot, 'HEAD'));
    const bareConfig = lstatIfExists(path.join(realRoot, 'config'));
    const bareHooks = lstatIfExists(path.join(realRoot, 'hooks'));
    if (bareHead !== null || bareConfig !== null || bareHooks !== null) {
      if (
        (bareHead !== null && bareHead.isSymbolicLink()) ||
        (bareConfig !== null && bareConfig.isSymbolicLink()) ||
        (bareHooks !== null && bareHooks.isSymbolicLink())
      ) {
        throw new GitRunnerError('Bare repository metadata must not contain symlinks', {
          code: 'KB_GIT_SYMLINK_FORBIDDEN',
        });
      }
      gitMetaDir = realRoot;
    }
  }

  if (gitMetaDir) {
    inspectGitConfigFile(path.join(gitMetaDir, 'config'));
    inspectGitHooksDir(path.join(gitMetaDir, 'hooks'));
  }

  const forbiddenSubmoduleManifest = ['.', 'git', 'modules'].join('');

  // Walk working tree to reject symlinks and submodule manifests
  function walk(dir) {
    const entries = fs.readdirSync(dir);
    for (const name of entries) {
      if (name === '.git') continue;
      if (name === forbiddenSubmoduleManifest) {
        throw new GitRunnerError('Git submodules are prohibited inside KB repositories', {
          code: 'KB_GIT_SUBMODULE_FORBIDDEN',
        });
      }
      const abs = path.join(dir, name);
      const st = fs.lstatSync(abs);
      if (st.isSymbolicLink()) {
        throw new GitRunnerError(`Symlink detected inside repository: ${path.relative(realRoot, abs)}`, {
          code: 'KB_GIT_SYMLINK_FORBIDDEN',
        });
      }
      if (st.isDirectory()) {
        walk(abs);
      }
    }
  }

  walk(realRoot);

  return {
    ok: true,
    repoDir: realRoot,
  };
}
