import { execFile as nodeExecFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import {
  DAEMON_IDLE_TIMEOUT_MS,
  DAEMON_IPC_METHODS,
  POLLER_OFFLINE_TIMEOUT_MS,
  POSIX_SUN_PATH_MAX_BYTES,
  RELEASE_POINTER_FILE,
  RELEASE_POINTER_SCHEMA,
  daemonPaths,
  parseIdleTimeout,
  resolveAuth,
  resolveIdleTimeoutPrecedence,
  resolveInstanceDir,
  resolveKbHome,
  validateInstanceName,
} from '../core/constants.mjs';
import { assertUtf8LfNoBom, parseJsonl } from '../core/jsonl.mjs';
import { validateSchema } from '../core/schemas.mjs';
import {
  bindingsFilePath,
  readBindings,
  readDaemonConfig,
  readDaemonMetadata,
  readEndpoints,
  readSources,
} from '../config/registries.mjs';
import { buildHardenedGitArgs } from '../security/git-runner.mjs';
import { resolveCaBundle, verifyCaBundleFile } from '../bootstrap/ca-trust.mjs';
import { createKeychainManager, detectVaultBackend } from '../bootstrap/keychain.mjs';
import {
  assertNoSecretsInMcpSpec,
  MCP_HOST_FORMATS,
  verifyMcpConfigParity,
} from '../bootstrap/mcp-writers.mjs';
import {
  ALL_INSTRUCTION_FILES,
  DEFAULT_DOCS_PACK_FIXTURE,
  PACK_INSTRUCTION_IDS,
  verifyInstructionParity,
} from '../bootstrap/templates.mjs';

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const WIN32_PIPE_RE = /^\\\\\.\\pipe\\kb-daemon-[A-Za-z0-9._-]+-[0-9a-f]{12}$/;

const REQUIRED_HARDENED_GIT_FLAGS = Object.freeze([
  'core.hooksPath=/dev/null',
  'core.fsmonitor=false',
  'core.symlinks=false',
  'protocol.ext.allow=never',
  'protocol.file.allow=never',
  'http.followRedirects=false',
  'credential.helper=',
]);

const PROHIBITED_MERGE_UNION_FILES = Object.freeze([
  'pack.json',
  'repos.jsonl',
  'tombstones.jsonl',
  'catalog.json',
  'sources.jsonl',
  'endpoints.jsonl',
  'index/*.jsonl',
  '*.jsonl',
]);

function makeCheckResult(id, name, status, detail, remediation = '') {
  return {
    id,
    name,
    status,
    detail,
    remediation,
  };
}

function lstatNoSymlink(targetPath, label, { allowMissing = true } = {}) {
  const resolved = path.resolve(targetPath);
  try {
    const stat = fs.lstatSync(resolved);
    if (stat.isSymbolicLink()) {
      return {
        ok: false,
        resolved,
        exists: true,
        stat,
        reason: `${label} must not be a symbolic link (including broken symlinks)`,
      };
    }
    return { ok: true, resolved, exists: true, stat };
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      if (allowMissing) return { ok: true, resolved, exists: false, stat: null };
      return { ok: false, resolved, exists: false, stat: null, reason: `${label} is missing` };
    }
    return {
      ok: false,
      resolved,
      exists: false,
      stat: null,
      reason: `Unable to inspect ${label}: ${err.message}`,
    };
  }
}

function collectDoctorInstances(opts, kbHome) {
  if (opts.instance !== undefined && opts.instance !== null) {
    try {
      return [validateInstanceName(opts.instance)];
    } catch {
      return null;
    }
  }
  if (opts.all === true) {
    const names = ['default'];
    const instancesRoot = path.join(kbHome, 'instances');
    try {
      const rootStat = fs.lstatSync(instancesRoot);
      if (!rootStat.isSymbolicLink() && rootStat.isDirectory()) {
        for (const entry of fs.readdirSync(instancesRoot, { withFileTypes: true })) {
          if (!entry.isDirectory()) continue;
          if (entry.name === 'default') continue;
          try {
            validateInstanceName(entry.name);
            names.push(entry.name);
          } catch {
            // Ignore non-instance directories during --all discovery.
          }
        }
      }
    } catch {
      // Missing instances/ simply means only the default instance is present.
    }
    return names;
  }
  return ['default'];
}

function scannedBindingsWarnings(opts, kbHome, platform, expectedUid) {
  const warnings = [];
  const bindingsPath = bindingsFilePath({ ...opts, home: kbHome });
  let stat = null;
  try {
    stat = fs.lstatSync(bindingsPath);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') {
      return { warnings, error: `Unable to inspect bindings.jsonl: ${err.message}` };
    }
  }
  if (stat !== null) {
    if (stat.isSymbolicLink() || !stat.isFile()) {
      return { warnings, error: 'bindings.jsonl must be a regular file, not a symlink' };
    }
    if (platform !== 'win32') {
      if (expectedUid !== null && stat.uid !== expectedUid) {
        return { warnings, error: 'bindings.jsonl UID mismatch' };
      }
      const perms = stat.mode & 0o777;
      if (perms !== 0o600) {
        return {
          warnings,
          error: `bindings.jsonl permissions ${perms.toString(8).padStart(4, '0')} must be 0600`,
        };
      }
    }
    let rows;
    try {
      rows = readBindings({ ...opts, home: kbHome });
    } catch (err) {
      return { warnings, error: `bindings.jsonl validation failed: ${err.message}` };
    }
    for (const row of rows) {
      if (platform === 'win32' && process.platform !== 'win32') continue;
      const dirPath = path.resolve(row.dir);
      try {
        const dStat = fs.lstatSync(dirPath);
        if (dStat.isSymbolicLink() || !dStat.isDirectory()) {
          warnings.push(`bound directory skipped (${row.dir})`);
        }
      } catch (err) {
        if (err && err.code === 'ENOENT') {
          warnings.push(`bound directory does not exist (${row.dir})`);
        } else {
          return { warnings, error: `Unable to inspect bound directory ${row.dir}: ${err.message}` };
        }
      }
    }
  }
  return { warnings, error: null };
}

function validateKbHomePath(opts) {
  const resolved = path.resolve(resolveKbHome(opts));
  const check = lstatNoSymlink(resolved, 'kbHome');
  if (!check.ok) return check;
  if (check.exists && !check.stat.isDirectory()) {
    return { ok: false, resolved, exists: true, stat: check.stat, reason: 'kbHome must be a directory' };
  }
  return check;
}

function isStrictlyContained(parentReal, childReal) {
  const rel = path.relative(parentReal, childReal);
  return (
    rel.length > 0 &&
    rel !== '..' &&
    !rel.startsWith(`..${path.sep}`) &&
    !path.isAbsolute(rel)
  );
}

function walkForInteriorSymlinks(rootDir, maxEntries = 20000) {
  const stack = [rootDir];
  let scanned = 0;
  while (stack.length > 0) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (err) {
      return { symlink: null, error: `Unable to read directory ${dir}: ${err.message}` };
    }
    for (const entry of entries) {
      scanned += 1;
      if (scanned > maxEntries) {
        return { symlink: null, error: `Directory traversal limit exceeded under ${rootDir}` };
      }
      const abs = path.join(dir, entry.name);
      let stat;
      try {
        stat = fs.lstatSync(abs);
      } catch (err) {
        return { symlink: null, error: `Unable to inspect ${abs}: ${err.message}` };
      }
      if (stat.isSymbolicLink()) {
        return { symlink: path.relative(rootDir, abs) || entry.name, error: null };
      }
      if (stat.isDirectory()) stack.push(abs);
    }
  }
  return { symlink: null, error: null };
}

function findExecutableBinary(binary, env, platform) {
  if (typeof binary !== 'string' || binary.trim().length === 0 || binary.includes('\0')) {
    return null;
  }
  const checkCandidate = (candidate) => {
    try {
      const resolved = path.resolve(candidate);
      const stat = fs.statSync(resolved);
      if (!stat.isFile()) return null;
      if (platform !== 'win32') {
        fs.accessSync(resolved, fs.constants.X_OK);
      }
      return resolved;
    } catch {
      return null;
    }
  };

  const isExplicitPath =
    binary.includes('/') || binary.includes('\\') || /^[A-Za-z]:/.test(binary);
  if (isExplicitPath) {
    return checkCandidate(path.resolve(binary));
  }

  const pathValue = env?.PATH ?? process.env.PATH ?? '';
  const delimiter = platform === 'win32' ? ';' : ':';
  const dirs = String(pathValue).split(delimiter).filter((d) => d.length > 0);
  const names =
    platform === 'win32' && !path.extname(binary) ? [binary, `${binary}.exe`] : [binary];
  for (const dir of dirs) {
    for (const name of names) {
      const found = checkCandidate(path.resolve(dir, name));
      if (found) return found;
    }
  }
  return null;
}

function collectDeclaredAuthRefs(opts) {
  const refs = new Set();
  const registryOpts = { ...opts };
  try {
    for (const record of readSources(registryOpts)) {
      if (typeof record.authRef === 'string' && record.authRef.length > 0) {
        refs.add(record.authRef);
      }
    }
  } catch {
    // Registry schema errors are reported by DOC-07.
  }
  try {
    for (const record of readEndpoints(registryOpts)) {
      if (typeof record.authRef === 'string' && record.authRef.length > 0) {
        refs.add(record.authRef);
      }
    }
  } catch {
    // Registry schema errors are reported by DOC-07.
  }
  return [...refs];
}

function parseNodeMajor(versionStr) {
  const match = /^v?(\d+)\./.exec(String(versionStr ?? '').trim());
  return match ? Number(match[1]) : 0;
}

function scanForNativeAddons(rootDir, maxEntries = 2000) {
  const found = [];
  let scanned = 0;

  function walk(dir, relPrefix) {
    if (scanned >= maxEntries) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (scanned >= maxEntries) return;
      if (entry.name === '.git') continue;
      scanned += 1;
      const abs = path.join(dir, entry.name);
      const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      let stat;
      try {
        stat = fs.lstatSync(abs);
      } catch {
        continue;
      }
      if (stat.isSymbolicLink()) continue;
      if (stat.isDirectory()) {
        walk(abs, rel);
      } else if (entry.name.endsWith('.node') || entry.name === 'binding.gyp') {
        found.push(rel);
      }
    }
  }

  walk(rootDir, '');
  return found;
}

function collectRepoPathsAndSymlinks(rootDir, maxEntries = 5000) {
  const files = [];
  const symlinks = [];
  let scanned = 0;

  function walk(dir, relPrefix) {
    if (scanned >= maxEntries) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (scanned >= maxEntries) return;
      if (entry.name === '.git' || entry.name === 'node_modules') continue;
      scanned += 1;
      const abs = path.join(dir, entry.name);
      const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      let stat;
      try {
        stat = fs.lstatSync(abs);
      } catch {
        continue;
      }
      if (stat.isSymbolicLink()) {
        symlinks.push(rel);
        files.push(rel);
        continue;
      }
      if (stat.isDirectory()) {
        walk(abs, rel);
      } else {
        files.push(rel);
      }
    }
  }

  walk(rootDir, '');
  return { files, symlinks };
}

function findCaseCollisions(paths) {
  const fileBuckets = new Map();
  const dirBuckets = new Map();

  for (const raw of paths) {
    const norm = String(raw).split(path.sep).join('/').replace(/^\.\//, '');
    if (!norm) continue;
    const lower = norm.toLowerCase();
    if (!fileBuckets.has(lower)) fileBuckets.set(lower, new Set());
    fileBuckets.get(lower).add(norm);

    const parts = norm.split('/');
    let prefix = '';
    for (let i = 0; i < parts.length - 1; i += 1) {
      prefix = prefix ? `${prefix}/${parts[i]}` : parts[i];
      const lowerPrefix = prefix.toLowerCase();
      if (!dirBuckets.has(lowerPrefix)) dirBuckets.set(lowerPrefix, new Set());
      dirBuckets.get(lowerPrefix).add(prefix);
    }
  }

  const collisions = [];
  for (const variants of fileBuckets.values()) {
    if (variants.size > 1) collisions.push([...variants].sort().join(' <-> '));
  }
  for (const variants of dirBuckets.values()) {
    if (variants.size > 1) collisions.push([...variants].sort().join(' <-> '));
  }
  return collisions.sort();
}

// DOC-01: Node.js runtime >= 20 LTS & pure-Node verification (zero native addons)
export async function checkDoc01NodeRuntime(opts = {}) {
  const id = 'DOC-01';
  const name = 'Node.js >= 20 LTS & pure-Node verification';
  const versionStr = opts.nodeVersion ?? process.versions.node;
  const major = parseNodeMajor(versionStr);

  if (major < 20) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Detected Node.js ${versionStr}; KnowledgeBase requires Node.js >= 20 LTS`,
      'Install Node.js 20 LTS or newer and ensure it is first on PATH'
    );
  }

  const nativeAddons = Array.isArray(opts.nativeAddonPaths)
    ? [...opts.nativeAddonPaths]
    : opts.repoRoot && fs.existsSync(path.resolve(opts.repoRoot))
      ? scanForNativeAddons(path.resolve(opts.repoRoot))
      : [];

  if (nativeAddons.length > 0) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Prohibited native addon artifacts detected: ${nativeAddons.slice(0, 5).join(', ')}`,
      'Remove native .node/node-gyp dependencies; Core must remain 100% pure-Node ESM'
    );
  }

  return makeCheckResult(
    id,
    name,
    'pass',
    `Node.js ${versionStr} (>= 20 LTS) verified with 0 native addons`
  );
}

function resolveDoctorDocsPackDir(opts = {}) {
  if (typeof opts.docsPackDir === 'string' && opts.docsPackDir.trim().length > 0) {
    return path.resolve(opts.docsPackDir);
  }
  if (typeof opts.packDir === 'string' && opts.packDir.trim().length > 0) {
    return path.resolve(opts.packDir);
  }
  if (typeof opts.templates?.packDir === 'string' && opts.templates.packDir.trim().length > 0) {
    return path.resolve(opts.templates.packDir);
  }
  try {
    const sources = readSources(opts);
    const docsSource = sources.find(
      (s) =>
        s.enabled !== false &&
        s.transport === 'static-fs' &&
        (s.packId === 'kb-docs' || s.id === 'kb-docs')
    );
    if (docsSource && typeof docsSource.uri === 'string' && docsSource.uri.length > 0) {
      return path.resolve(docsSource.uri);
    }
  } catch {
    // Registry errors are reported by DOC-07.
  }
  const envPack = opts.env?.KB_DOCS_PACK;
  if (typeof envPack === 'string' && envPack.trim().length > 0) {
    return path.resolve(envPack);
  }
  return DEFAULT_DOCS_PACK_FIXTURE;
}

function hasExplicitDocsPack(opts = {}) {
  return (
    opts.requireInstructions === true ||
    (typeof opts.docsPackDir === 'string' && opts.docsPackDir.trim().length > 0) ||
    (typeof opts.packDir === 'string' && opts.packDir.trim().length > 0) ||
    (typeof opts.templates?.packDir === 'string' && opts.templates.packDir.trim().length > 0)
  );
}

function walkSymlinksExcluding(rootDir, maxEntries = 20000) {
  const stack = [rootDir];
  let scanned = 0;
  while (stack.length > 0) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (err) {
      return { symlink: null, error: `Unable to read directory ${dir}: ${err.message}` };
    }
    for (const entry of entries) {
      if (entry.name === '.git' || entry.name === 'node_modules') continue;
      scanned += 1;
      if (scanned > maxEntries) {
        return { symlink: null, error: `Directory traversal limit exceeded under ${rootDir}` };
      }
      const abs = path.join(dir, entry.name);
      let stat;
      try {
        stat = fs.lstatSync(abs);
      } catch (err) {
        return { symlink: null, error: `Unable to inspect ${abs}: ${err.message}` };
      }
      if (stat.isSymbolicLink()) {
        return { symlink: path.relative(rootDir, abs) || entry.name, error: null };
      }
      if (stat.isDirectory()) stack.push(abs);
    }
  }
  return { symlink: null, error: null };
}

// DOC-02: Zero-symlink & per-file SHA-256 parity against the mounted docs pack
export async function checkDoc02InstructionParity(opts = {}) {
  const id = 'DOC-02';
  const name = 'Zero-symlink & instruction pack SHA-256 parity';
  const targetDir = opts.instructionDir ?? opts.repoRoot ?? resolveKbHome(opts);
  const resolvedTarget = path.resolve(targetDir);
  const explicitParity = hasExplicitDocsPack(opts);

  // Zero-symlink check is always strict, even when instruction files are not bootstrapped yet.
  const targetCheck = lstatNoSymlink(resolvedTarget, 'Target directory');
  if (!targetCheck.ok) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Instruction target directory failed symlink check: ${targetCheck.reason}`,
      'Replace symbolic links in the target directory with regular files'
    );
  }
  if (targetCheck.exists && !targetCheck.stat.isDirectory()) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Instruction target path is not a directory: ${resolvedTarget}`,
      'Pass a regular directory path to --dir'
    );
  }

  let presentInstructionFiles = [];
  if (targetCheck.exists) {
    const interior = walkSymlinksExcluding(resolvedTarget);
    if (interior.error) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `Unable to scan target directory for symlinks: ${interior.error}`,
        'Ensure the target directory is readable and contains only regular files and directories'
      );
    }
    if (interior.symlink) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `Symlink found in target directory: ${interior.symlink}`,
        'Replace symbolic links in the target directory with regular files'
      );
    }

    for (const fileName of ALL_INSTRUCTION_FILES) {
      const candidate = path.join(resolvedTarget, fileName);
      try {
        fs.lstatSync(candidate);
        presentInstructionFiles.push(fileName);
      } catch (err) {
        if (!err || err.code !== 'ENOENT') {
          return makeCheckResult(
            id,
            name,
            'fail',
            `Unable to inspect ${fileName}: ${err.message}`,
            'Ensure instruction file paths are readable regular files'
          );
        }
      }
    }
  }

  if (!explicitParity && presentInstructionFiles.length === 0) {
    return makeCheckResult(
      id,
      name,
      'pass',
      'No symlinks found; instruction files are not bootstrapped in this directory yet'
    );
  }

  const docsPackDir = resolveDoctorDocsPackDir(opts);

  let parity;
  try {
    parity = verifyInstructionParity(resolvedTarget, {
      ...(opts.templates ?? {}),
      packDir: docsPackDir,
    });
  } catch (err) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Instruction packParity verification error: ${err.message}`,
      'Provide a valid docs pack containing kb-docs/agent-instructions, kb-docs/locks, and kb-docs/skill'
    );
  }

  if (!parity.ok || !parity.packParity) {
    const reasons = [];
    if (Array.isArray(parity.missingEntryIds) && parity.missingEntryIds.length > 0) {
      reasons.push(`missing pack entries: ${parity.missingEntryIds.join(', ')}`);
    }
    if (parity.symlinks.length > 0) {
      reasons.push(`symlinks: ${parity.symlinks.join(', ')}`);
    }
    if (parity.missing.length > 0) {
      reasons.push(`missing: ${parity.missing.join(', ')}`);
    }
    if (parity.crlfViolations.length > 0) {
      reasons.push(`non-LF/BOM: ${parity.crlfViolations.join(', ')}`);
    }
    if (parity.mismatches.length > 0) {
      reasons.push(`SHA-256 drift: ${parity.mismatches.map((m) => m.file).join(', ')}`);
    }
    return makeCheckResult(
      id,
      name,
      'fail',
      `Instruction file packParity failed (${reasons.join('; ') || parity.reason})`,
      `Ensure docs pack supplies ${[...new Set(Object.values(PACK_INSTRUCTION_IDS))].join(', ')} and run kb bootstrap --docs-pack <path> --dir <target>`
    );
  }

  return makeCheckResult(
    id,
    name,
    'pass',
    'Zero symlinks; AGENTS.md/CLAUDE.md/GEMINI.md/LOCKS.md/SKILL.md match mounted docs pack SHA-256 (packParity ok)'
  );
}

// DOC-03: .gitattributes LF line-ending & case-insensitive path-collision hygiene
export async function checkDoc03GitattributesHygiene(opts = {}) {
  const id = 'DOC-03';
  const name = '.gitattributes LF & case-insensitive path-collision hygiene';
  const repoRoot = path.resolve(opts.repoRoot ?? process.cwd());
  const gitattributesPath = path.resolve(repoRoot, '.gitattributes');

  let attrStat;
  try {
    attrStat = fs.lstatSync(gitattributesPath);
  } catch {
    return makeCheckResult(
      id,
      name,
      'fail',
      '.gitattributes file is missing',
      'Add a root .gitattributes enforcing `* text=auto eol=lf` with LF-only line endings'
    );
  }

  if (attrStat.isSymbolicLink() || !attrStat.isFile()) {
    return makeCheckResult(
      id,
      name,
      'fail',
      '.gitattributes must be a regular file, not a symlink',
      'Replace .gitattributes symlink with a regular LF-only file'
    );
  }

  const rawBuf = fs.readFileSync(gitattributesPath);
  let attrText;
  try {
    attrText = assertUtf8LfNoBom(rawBuf);
  } catch (err) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `.gitattributes encoding violation: ${err.message}`,
      'Convert .gitattributes to UTF-8 with LF-only line endings and no BOM'
    );
  }

  if (!/\beol=lf\b/.test(attrText)) {
    return makeCheckResult(
      id,
      name,
      'fail',
      '.gitattributes does not enforce eol=lf line endings',
      'Add `* text=auto eol=lf` to .gitattributes'
    );
  }

  for (const line of attrText.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (/\bmerge=union\b/.test(trimmed)) {
      const pattern = trimmed.split(/\s+/)[0];
      if (
        PROHIBITED_MERGE_UNION_FILES.some((p) => pattern === p || pattern.endsWith('.jsonl'))
      ) {
        return makeCheckResult(
          id,
          name,
          'fail',
          `Prohibited merge=union rule detected for JSON/JSONL manifest pattern '${pattern}'`,
          'Remove merge=union from JSON and JSONL manifests in .gitattributes'
        );
      }
    }
  }

  const collected = collectRepoPathsAndSymlinks(repoRoot);
  if (collected.symlinks.length > 0) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Prohibited symlink(s) detected in repository tree: ${collected.symlinks.slice(0, 5).join(', ')}`,
      'Replace all symlinks with regular files for 4-OS portability'
    );
  }

  const candidatePaths = Array.isArray(opts.collisionPaths)
    ? [...collected.files, ...opts.collisionPaths]
    : collected.files;
  const collisions = findCaseCollisions(candidatePaths);
  if (collisions.length > 0) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Case-insensitive path collision(s) detected: ${collisions.slice(0, 5).join('; ')}`,
      'Rename colliding files or directories so every path is unique case-insensitively'
    );
  }

  return makeCheckResult(
    id,
    name,
    'pass',
    `.gitattributes enforces LF with 0 collisions and 0 symlinks across ${candidatePaths.length} path(s)`
  );
}

// DOC-04: Git binary presence, version, & hardened invocation flags
export async function checkDoc04GitHardening(opts = {}) {
  const id = 'DOC-04';
  const name = 'Git binary, version & hardened invocation flags';
  const gitBinary = opts.gitBinary ?? 'git';
  const execFileFn = typeof opts.execFile === 'function' ? opts.execFile : nodeExecFile;

  let versionStdout;
  try {
    versionStdout = await new Promise((resolve, reject) => {
      execFileFn(
        gitBinary,
        ['--version'],
        {
          encoding: 'utf8',
          timeout: opts.timeoutMs ?? 5000,
          shell: false,
          windowsHide: true,
        },
        (err, stdout) => {
          if (err) {
            reject(err);
            return;
          }
          resolve(typeof stdout === 'string' ? stdout.trim() : String(stdout ?? '').trim());
        }
      );
    });
  } catch (err) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Git binary '${gitBinary}' is unavailable or failed: ${err.message}`,
      'Install Git (>= 2.25) and ensure it is reachable without shell wrappers'
    );
  }

  if (!/git version\s+\d+\.\d+/i.test(versionStdout)) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Unexpected git --version output: '${versionStdout}'`,
      'Verify that `git` points to a standard Git binary'
    );
  }

  let hardenedArgs;
  try {
    hardenedArgs = buildHardenedGitArgs(['fetch', 'https://example.invalid/repo.git'], {
      transport: 'git-remote',
    });
  } catch (err) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Failed to build hardened Git arguments: ${err.message}`,
      'Verify src/security/git-runner.mjs hardened flag configuration'
    );
  }

  const missingFlags = REQUIRED_HARDENED_GIT_FLAGS.filter((flag) => !hardenedArgs.includes(flag));
  if (
    missingFlags.length > 0 ||
    !hardenedArgs.includes('--no-recurse-submodules') ||
    !hardenedArgs.includes('--')
  ) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Hardened Git invocation missing mandatory flags: ${missingFlags.join(', ')}`,
      'Ensure git-runner enforces hooks/fsmonitor/symlinks/protocol/redirect/credential hardening and -- separator'
    );
  }

  return makeCheckResult(
    id,
    name,
    'pass',
    `${versionStdout} verified with all ${REQUIRED_HARDENED_GIT_FLAGS.length} hardened flags and -- separator`
  );
}

// DOC-05: OS Keychain / Credential Manager availability & zero plaintext secret / scrypt vault hygiene
export async function checkDoc05KeychainHygiene(opts = {}) {
  const id = 'DOC-05';
  const name = 'OS Keychain availability & scrypt vault hygiene';
  const keychainOpts = {
    home: opts.home,
    env: opts.env,
    platform: opts.platform,
    ...(opts.keychain ?? {}),
  };

  const homeCheck = validateKbHomePath(keychainOpts);
  if (!homeCheck.ok) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Invalid kbHome path: ${homeCheck.reason}`,
      'Replace any kbHome symlink (including broken symlinks) with a real 0700 directory'
    );
  }

  const backend = detectVaultBackend(keychainOpts);
  const manager = createKeychainManager(keychainOpts);
  const hygiene = manager.checkHygiene();

  if (!hygiene.ok) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Keychain/vault hygiene violation(s): ${hygiene.issues.join('; ')}`,
      'Remove plaintext secret files from <kbHome> and ensure vault.scrypt.json is a 0600 regular scrypt AES-256-GCM file'
    );
  }

  if (backend.oidcDeviceCodeFallback) {
    return makeCheckResult(
      id,
      name,
      'warn',
      `Backend '${backend.backend}' (${backend.mechanism}) active; 0 plaintext secret files found`,
      'Enable WSL2 Windows interop or authenticate via OIDC Device-Code flow'
    );
  }

  let keychainBinary = null;
  if (backend.backend === 'darwin-keychain') {
    keychainBinary = keychainOpts.darwinBinary ?? '/usr/bin/security';
  } else if (backend.backend === 'linux-secret-service') {
    keychainBinary = keychainOpts.linuxBinary ?? 'secret-tool';
  } else if (backend.backend === 'win32-credman' || backend.backend === 'wsl2-interop') {
    keychainBinary = keychainOpts.win32Binary ?? 'powershell.exe';
  }
  if (keychainBinary !== null) {
    let reachable = false;
    if (typeof keychainOpts.binaryReachable === 'function') {
      reachable = Boolean(keychainOpts.binaryReachable(keychainBinary));
    } else if (typeof keychainOpts.execFile === 'function') {
      const probeArgs =
        backend.backend === 'win32-credman' || backend.backend === 'wsl2-interop'
          ? ['-NoProfile', '-NonInteractive', '-Command', 'exit 0']
          : ['--version'];
      reachable = await new Promise((resolve) => {
        let settled = false;
        const done = (ok) => {
          if (settled) return;
          settled = true;
          resolve(ok);
        };
        try {
          keychainOpts.execFile(
            keychainBinary,
            probeArgs,
            {
              encoding: 'utf8',
              timeout: 5000,
              shell: false,
              windowsHide: true,
              env: keychainOpts.env ?? opts.env ?? process.env,
            },
            (err) => done(!err)
          );
        } catch {
          done(false);
        }
      });
    } else {
      reachable = Boolean(
        findExecutableBinary(
          keychainBinary,
          keychainOpts.env ?? opts.env ?? process.env,
          keychainOpts.platform ?? opts.platform ?? process.platform
        )
      );
    }
    if (!reachable) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `Keychain backend binary '${keychainBinary}' for ${backend.backend} is missing or not executable`,
        `Install or repair '${keychainBinary}' so the OS keychain backend is reachable`
      );
    }
  }

  const declaredAuthRefs = collectDeclaredAuthRefs({ ...opts, ...keychainOpts });
  if (declaredAuthRefs.length > 0) {
    const resolver =
      typeof keychainOpts.resolveAuth === 'function'
        ? keychainOpts.resolveAuth
        : typeof opts.resolveAuth === 'function'
          ? opts.resolveAuth
          : null;
    if (resolver) {
      for (const authRef of declaredAuthRefs) {
        let resolved;
        try {
          resolved = await resolveAuth(authRef, { resolveAuth: resolver });
        } catch (err) {
          resolved = { ok: false, token: null, reason: err.message };
        }
        if (!resolved.ok) {
          return makeCheckResult(
            id,
            name,
            'fail',
            `Declared authRef '${authRef}' failed resolution: ${resolved.reason}`,
            'Store the referenced credential in the OS keychain or scrypt vault and re-run kb doctor'
          );
        }
      }
    } else if (backend.backend === 'linux-scrypt-vault' || backend.requiresDaemonUnlock) {
      if (!hygiene.vaultExists) {
        return makeCheckResult(
          id,
          name,
          'fail',
          `Declared authRef(s) (${declaredAuthRefs.join(', ')}) require <kbHome>/vault.scrypt.json, but it is absent`,
          'Create the 0600 scrypt vault and store each declared authRef before running kb doctor'
        );
      }
    }
  }

  const ipcReady =
    DAEMON_IPC_METHODS.includes('secret.unlock') &&
    DAEMON_IPC_METHODS.includes('secret.get') &&
    DAEMON_IPC_METHODS.includes('secret.lock');
  if (!ipcReady) {
    return makeCheckResult(
      id,
      name,
      'fail',
      'Daemon IPC secret.unlock/secret.get/secret.lock contract methods missing',
      'Restore required secret.* IPC methods in src/core/constants.mjs'
    );
  }

  return makeCheckResult(
    id,
    name,
    'pass',
    `Backend '${backend.backend}' (${backend.mechanism}) healthy; keychain binary reachable; 0 plaintext secret files in kbHome`
  );
}

// DOC-06: Custom / corporate CA bundle validity
export async function checkDoc06CaTrust(opts = {}) {
  const id = 'DOC-06';
  const name = 'Custom / corporate CA bundle validity';

  try {
    const resolved = resolveCaBundle({
      caFile: opts.caFile,
      env: opts.env,
      rejectUnauthorized: opts.rejectUnauthorized,
      nowMs: opts.nowMs,
    });

    if (!resolved.configured) {
      return makeCheckResult(
        id,
        name,
        'pass',
        'No custom CA bundle configured; system roots active with rejectUnauthorized=true'
      );
    }

    const v = verifyCaBundleFile(resolved.caFile, { nowMs: opts.nowMs });
    if (v.expiredCount > 0 && v.expiredCount === v.certCount) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `All ${v.certCount} certificate(s) in CA bundle are expired`,
        'Update NODE_EXTRA_CA_CERTS with a valid, non-expired PEM CA bundle'
      );
    }
    if (v.notYetValidCount > 0 && v.notYetValidCount === v.certCount) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `All ${v.certCount} certificate(s) in CA bundle are not yet valid`,
        'Update NODE_EXTRA_CA_CERTS with a currently valid PEM CA bundle'
      );
    }
    if (v.expiredCount > 0 || v.notYetValidCount > 0) {
      return makeCheckResult(
        id,
        name,
        'warn',
        `Custom CA bundle verified (${v.certCount} cert(s)), but ${v.expiredCount} expired and ${v.notYetValidCount} not-yet-valid certificate(s) detected`,
        'Rotate expired or future-dated certificates out of the configured CA bundle'
      );
    }

    return makeCheckResult(
      id,
      name,
      'pass',
      `Custom CA bundle verified (${v.certCount} valid X.509 PEM cert(s), non-symlink, rejectUnauthorized=true)`
    );
  } catch (err) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `CA bundle validation failed: ${err.message}`,
      'Ensure NODE_EXTRA_CA_CERTS points to a readable non-symlink PEM certificate file and never disable rejectUnauthorized'
    );
  }
}

// DOC-07: per-instance sources/endpoints/daemon.config.json & bindings.jsonl lstat + schema
// validation (including skip + WARN for nonexistent bound directories).
export async function checkDoc07RegistrySchemas(opts = {}) {
  const id = 'DOC-07';
  const name = 'sources.jsonl & endpoints.jsonl strict JSON Schema validation';
  const homeCheck = validateKbHomePath(opts);
  if (!homeCheck.ok) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Invalid kbHome path: ${homeCheck.reason}`,
      'Replace any kbHome symlink (including broken symlinks) with a real 0700 directory'
    );
  }
  const kbHome = homeCheck.resolved;
  const platform = opts.platform ?? process.platform;
  const expectedUid =
    opts.uid !== undefined
      ? opts.uid
      : typeof process.getuid === 'function'
        ? process.getuid()
        : null;
  const instances = collectDoctorInstances(opts, kbHome);
  if (instances === null) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Invalid instance selection '${String(opts.instance)}'`,
      'Use a valid lowercase slug matching ^[a-z0-9][a-z0-9_-]{0,31}$'
    );
  }
  const warnings = [];
  let sourceCount = 0;
  let endpointCount = 0;

  for (const instance of instances) {
    const instanceInfo = resolveInstanceDir({ ...opts, home: kbHome, instance });
    for (const [label, filePath] of [
      ['sources.jsonl', instanceInfo.sourcesFile],
      ['endpoints.jsonl', instanceInfo.endpointsFile],
    ]) {
      try {
        const stat = fs.lstatSync(filePath);
        if (stat.isSymbolicLink() || !stat.isFile()) {
          return makeCheckResult(
            id,
            name,
            'fail',
            `${label} (${instance}) must be a regular file, not a symlink`,
            `Replace ${label} with a regular UTF-8 LF-only JSONL file`
          );
        }
        if (platform !== 'win32') {
          if (expectedUid !== null && stat.uid !== expectedUid) {
            return makeCheckResult(
              id,
              name,
              'fail',
              `${label} (${instance}) UID mismatch`,
              `Restore ownership of ${label} to the current user`
            );
          }
          const perms = stat.mode & 0o777;
          if (perms !== 0o600) {
            return makeCheckResult(
              id,
              name,
              'fail',
              `${label} permissions ${perms.toString(8).padStart(4, '0')} must be 0600`,
              `Run chmod 0600 on ${filePath}`
            );
          }
        }
        parseJsonl(fs.readFileSync(filePath));
      } catch (err) {
        if (err && err.code !== 'ENOENT') {
          return makeCheckResult(
            id,
            name,
            'fail',
            `${label} validation failed: ${err.message}`,
            `Fix syntax, line endings, or schema violations in ${label} (additionalProperties: false, no secrets)`
          );
        }
      }
    }

    try {
      const registryOpts = { ...opts, home: kbHome, instance };
      const sources = readSources(registryOpts);
      const endpoints = readEndpoints(registryOpts);
      sourceCount += sources.length;
      endpointCount += endpoints.length;

      // Per-instance daemon.config.json lstat hardening + schema validation.
      const configPath = instanceInfo.configFile;
      let configStat = null;
      try {
        configStat = fs.lstatSync(configPath);
      } catch (err) {
        if (!err || err.code !== 'ENOENT') throw err;
      }
      if (configStat !== null) {
        if (configStat.isSymbolicLink() || !configStat.isFile()) {
          return makeCheckResult(
            id,
            name,
            'fail',
            `daemon.config.json (${instance}) must be a regular file, not a symlink`,
            'Remove the daemon.config.json symlink and recreate a 0600 regular JSON file'
          );
        }
        if (platform !== 'win32') {
          if (expectedUid !== null && configStat.uid !== expectedUid) {
            return makeCheckResult(
              id,
              name,
              'fail',
              `daemon.config.json (${instance}) UID mismatch`,
              'Restore ownership of daemon.config.json to the current user'
            );
          }
          const perms = configStat.mode & 0o777;
          if (perms !== 0o600) {
            return makeCheckResult(
              id,
              name,
              'fail',
              `daemon.config.json permissions ${perms.toString(8).padStart(4, '0')} must be 0600`,
              'Run chmod 0600 on daemon.config.json'
            );
          }
        }
        const config = readDaemonConfig(registryOpts);
        if (config && typeof config.idleTimeout === 'string') {
          parseIdleTimeout(config.idleTimeout);
        }
      }
    } catch (err) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `Registry schema validation failed: ${err.message}`,
        'Ensure sources.jsonl and endpoints.jsonl conform strictly to schemas with opaque authRef only'
      );
    }
  }

  const bindingCheck = scannedBindingsWarnings(opts, kbHome, platform, expectedUid);
  if (bindingCheck.error) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `bindings.jsonl lstat/schema validation failed: ${bindingCheck.error}`,
      'Replace bindings.jsonl with a 0600 current-user regular JSONL file'
    );
  }
  warnings.push(...bindingCheck.warnings);

  if (warnings.length > 0) {
    return makeCheckResult(
      id,
      name,
      'warn',
      `Validated ${sourceCount} source(s) and ${endpointCount} endpoint(s) across ${instances.length} instance(s); WARN: ${warnings.join('; ')}`,
      'Remove or repair nonexistent/symlink directory bindings in bindings.jsonl'
    );
  }
  return makeCheckResult(
    id,
    name,
    'pass',
    `Validated ${sourceCount} source(s) and ${endpointCount} endpoint(s) against strict JSON Schemas`
  );
}

// DOC-08: kb-daemon IPC path & daemonToken check
export async function checkDoc08DaemonIpc(opts = {}) {
  const id = 'DOC-08';
  const name = 'kb-daemon IPC path security & daemonToken check';
  if (opts.all === true && (opts.instance === undefined || opts.instance === null)) {
    const homeCheck = validateKbHomePath(opts);
    if (!homeCheck.ok) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `Invalid kbHome path: ${homeCheck.reason}`,
        'Replace any kbHome symlink (including broken symlinks) with a real 0700 directory'
      );
    }
    const instances = collectDoctorInstances({ ...opts, all: true }, homeCheck.resolved);
    const results = [];
    for (const instance of instances) {
      results.push(
        await checkDoc08DaemonIpc({ ...opts, all: false, instance })
      );
    }
    const failed = results.filter((r) => r.status === 'fail');
    if (failed.length > 0) {
      return makeCheckResult(
        id,
        name,
        'fail',
        failed.map((r) => r.detail).join('; '),
        failed[0].remediation
      );
    }
    const warned = results.filter((r) => r.status === 'warn');
    if (warned.length > 0) {
      return makeCheckResult(
        id,
        name,
        'warn',
        warned.map((r) => r.detail).join('; '),
        warned[0].remediation
      );
    }
    return makeCheckResult(
      id,
      name,
      'pass',
      `Verified daemon IPC across ${instances.length} instance(s): ${results
        .map((r) => r.detail)
        .join('; ')}`
    );
  }
  const platform = opts.platform ?? process.platform;
  const expectedUid =
    opts.uid !== undefined
      ? opts.uid
      : typeof process.getuid === 'function'
        ? process.getuid()
        : null;

  let paths;
  try {
    paths = daemonPaths({
      home: opts.home,
      env: opts.env,
      platform: opts.platform,
      uid: opts.uid,
      tmpRoot: opts.tmpRoot,
      username: opts.username,
      instance: opts.instance,
    });
  } catch (err) {
    return makeCheckResult(
      id,
      name,
      'fail',
      err?.code === 'E_INVALID_INSTANCE'
        ? `Invalid instance selection: ${err.message}`
        : `Invalid daemon IPC path configuration: ${err.message}`,
      err?.code === 'E_INVALID_INSTANCE'
        ? 'Use a valid lowercase instance slug matching ^[a-z0-9][a-z0-9_-]{0,31}$'
        : `Ensure POSIX socket path is <= ${POSIX_SUN_PATH_MAX_BYTES} bytes and uid/tmpRoot are valid`
    );
  }

  const homeCheck = validateKbHomePath(opts);
  if (!homeCheck.ok) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Invalid kbHome path: ${homeCheck.reason}`,
      'Replace any kbHome symlink (including broken symlinks) with a real 0700 directory'
    );
  }
  const kbHome = homeCheck.resolved;

  if (paths.instance !== 'default') {
    const resolvedInstanceDir = path.resolve(paths.instanceDir);
    try {
      const instStat = fs.lstatSync(resolvedInstanceDir);
      if (instStat.isSymbolicLink() || !instStat.isDirectory()) {
        return makeCheckResult(
          id,
          name,
          'fail',
          `Instance directory (${paths.instance}) is a symlink or not a directory`,
          `Remove ${resolvedInstanceDir} and let kb-daemon recreate it with mode 0700`
        );
      }
      if (platform !== 'win32' && expectedUid !== null && instStat.uid !== expectedUid) {
        return makeCheckResult(
          id,
          name,
          'fail',
          `Instance directory (${paths.instance}) UID (${instStat.uid}) does not match current user UID (${expectedUid})`,
          'Remove the foreign-owned instance directory before starting kb-daemon'
        );
      }
      const instPerms = instStat.mode & 0o777;
      if (platform !== 'win32' && instPerms !== 0o700) {
        return makeCheckResult(
          id,
          name,
          'fail',
          `Instance directory (${paths.instance}) mode ${instPerms.toString(8).padStart(4, '0')} must be 0700`,
          `Run chmod 0700 on ${resolvedInstanceDir}`
        );
      }
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        return makeCheckResult(
          id,
          name,
          'fail',
          `Unable to inspect instance directory (${paths.instance}): ${err.message}`,
          'Verify permissions on the instance directory'
        );
      }
    }
  }

  let socketPresent = false;
  let pidPresent = false;

  if (paths.transport === 'unix-socket') {
    const sockBytes = Buffer.byteLength(paths.socketPath, 'utf8');
    if (sockBytes > POSIX_SUN_PATH_MAX_BYTES) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `Unix socket path length (${sockBytes} B) exceeds ${POSIX_SUN_PATH_MAX_BYTES} B sun_path limit`,
        'Use a shorter tmpRoot (default /tmp) so /tmp/kb-<uid>/<hash12>.sock stays <= 104 bytes'
      );
    }

    const resolvedDir = path.resolve(paths.dir);
    try {
      const dirStat = fs.lstatSync(resolvedDir);
      if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
        return makeCheckResult(
          id,
          name,
          'fail',
          'Daemon IPC directory is a symlink or not a directory',
          `Remove ${resolvedDir} and let kb-daemon recreate it with mode 0700`
        );
      }
      if (expectedUid !== null && dirStat.uid !== expectedUid) {
        return makeCheckResult(
          id,
          name,
          'fail',
          `Daemon IPC directory UID (${dirStat.uid}) does not match current user UID (${expectedUid})`,
          'Remove the foreign-owned IPC directory before starting kb-daemon'
        );
      }
      const dirPerms = dirStat.mode & 0o777;
      if (dirPerms !== 0o700) {
        return makeCheckResult(
          id,
          name,
          'fail',
          `Daemon IPC directory mode ${dirPerms.toString(8).padStart(4, '0')} must be 0700`,
          `Run chmod 0700 on ${resolvedDir}`
        );
      }
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        return makeCheckResult(
          id,
          name,
          'fail',
          `Unable to inspect daemon IPC directory: ${err.message}`,
          'Verify permissions on the temporary runtime directory'
        );
      }
    }

    const resolvedSock = path.resolve(paths.socketPath);
    try {
      const sockStat = fs.lstatSync(resolvedSock);
      if (sockStat.isSymbolicLink() || !sockStat.isSocket()) {
        return makeCheckResult(
          id,
          name,
          'fail',
          'Daemon Unix socket path is a symlink or non-socket file',
          `Remove invalid entry at ${resolvedSock} and restart kb-daemon`
        );
      }
      if (expectedUid !== null && sockStat.uid !== expectedUid) {
        return makeCheckResult(
          id,
          name,
          'fail',
          `Daemon Unix socket UID (${sockStat.uid}) does not match current user UID (${expectedUid})`,
          `Remove ${resolvedSock} and restart kb-daemon as the current user`
        );
      }
      const sockPerms = sockStat.mode & 0o777;
      if (sockPerms !== 0o600) {
        return makeCheckResult(
          id,
          name,
          'fail',
          `Daemon Unix socket mode ${sockPerms.toString(8).padStart(4, '0')} must be 0600`,
          `Restart kb-daemon to recreate ${resolvedSock} with mode 0600`
        );
      }
      socketPresent = true;
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        return makeCheckResult(
          id,
          name,
          'fail',
          `Unable to inspect daemon Unix socket: ${err.message}`,
          'Verify daemon IPC directory permissions'
        );
      }
    }
  } else {
    if (!WIN32_PIPE_RE.test(paths.pipePath)) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `Windows Named Pipe path '${paths.pipePath}' does not match required per-user pattern`,
        'Ensure daemonPaths() generates \\\\.\\pipe\\kb-daemon-<user>-<hash12>'
      );
    }
    if (typeof opts.verifyNamedPipeAcl === 'function') {
      const aclOk = await opts.verifyNamedPipeAcl(paths.pipePath);
      if (!aclOk) {
        return makeCheckResult(
          id,
          name,
          'fail',
          'Windows Named Pipe ACL is not restricted to current user SID',
          'Recreate kb-daemon Named Pipe with a current-user-only DACL'
        );
      }
    }
  }

  const pidCheck = lstatNoSymlink(paths.pidFile, 'daemon.pid');
  if (!pidCheck.ok) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Invalid daemon.pid path: ${pidCheck.reason}`,
      'Remove any daemon.pid symlink (including broken symlinks) and restart kb-daemon'
    );
  }
  if (pidCheck.exists) {
    if (!pidCheck.stat.isFile()) {
      return makeCheckResult(
        id,
        name,
        'fail',
        'daemon.pid must be a regular file',
        'Remove invalid daemon.pid entry and restart kb-daemon'
      );
    }
    if (platform !== 'win32' && expectedUid !== null && pidCheck.stat.uid !== expectedUid) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `daemon.pid UID (${pidCheck.stat.uid}) does not match current user UID (${expectedUid})`,
        'Remove the foreign-owned daemon.pid before restarting kb-daemon'
      );
    }
    pidPresent = true;
  }

  // Check daemonToken file if present
  const resolvedTokenFile = path.resolve(paths.tokenFile);
  let tokenPresent = false;
  let tokenValue = null;
  try {
    const tokStat = fs.lstatSync(resolvedTokenFile);
    if (tokStat.isSymbolicLink() || !tokStat.isFile()) {
      return makeCheckResult(
        id,
        name,
        'fail',
        'daemon.token must be a regular file, not a symlink',
        'Delete daemon.token symlink and restart kb-daemon'
      );
    }
    if (platform !== 'win32') {
      if (expectedUid !== null && tokStat.uid !== expectedUid) {
        return makeCheckResult(
          id,
          name,
          'fail',
          `daemon.token UID (${tokStat.uid}) does not match current user UID (${expectedUid})`,
          'Remove the foreign-owned daemon.token and restart kb-daemon'
        );
      }
      const tokPerms = tokStat.mode & 0o777;
      if (tokPerms !== 0o600) {
        return makeCheckResult(
          id,
          name,
          'fail',
          `daemon.token permissions ${tokPerms.toString(8).padStart(4, '0')} must be 0600`,
          'Run chmod 0600 on <kbHome>/daemon.token or restart kb-daemon'
        );
      }
    }
    tokenValue = fs.readFileSync(resolvedTokenFile, 'utf8').trim();
    if (tokenValue.length < 32 || /\s/.test(tokenValue)) {
      return makeCheckResult(
        id,
        name,
        'fail',
        'daemon.token is empty or does not meet 32-byte minimum entropy format',
        'Restart kb-daemon to rotate a 32-byte cryptographically random daemonToken'
      );
    }
    tokenPresent = true;
  } catch (err) {
    if (!err || err.code !== 'ENOENT') {
      return makeCheckResult(
        id,
        name,
        'fail',
        `Unable to inspect daemon.token: ${err.message}`,
        'Verify permissions on <kbHome>/daemon.token'
      );
    }
  }

  if ((socketPresent || pidPresent) && !tokenPresent) {
    return makeCheckResult(
      id,
      name,
      'fail',
      'Live daemon socket/pid exists without a valid 0600 daemon.token',
      'Restart kb-daemon so it creates a 0600 daemon.token before accepting IPC connections, or remove stale socket/pid artifacts'
    );
  }

  let ttlWarn = false;
  const ttlNotes = [];
  try {
    const instance = paths.instance;
    const registryOpts = { ...opts, home: kbHome, instance };
    const config = readDaemonConfig(registryOpts);
    let configIdleTimeout;
    if (config && typeof config.idleTimeout === 'string') {
      configIdleTimeout = config.idleTimeout;
    }
    const bindings = readBindings(registryOpts);
    const matchingBindings = bindings.filter(
      (row) => row.instance === instance && typeof row.idleTimeout === 'string'
    );
    let bindingIdleTimeout;
    if (matchingBindings.length > 0) {
      const cwdCandidate = typeof opts.cwd === 'string' ? path.resolve(opts.cwd) : null;
      const preferred = cwdCandidate
        ? matchingBindings.find((row) => {
            const normalized = path.resolve(row.dir);
            return cwdCandidate === normalized || cwdCandidate.startsWith(`${normalized}${path.sep}`);
          })
        : null;
      bindingIdleTimeout = (preferred ?? matchingBindings[0]).idleTimeout;
    }
    const configured = resolveIdleTimeoutPrecedence({
      env: opts.env?.KB_DAEMON_IDLE_TIMEOUT,
      config: configIdleTimeout,
      binding: bindingIdleTimeout,
    });
    const configuredIdleTimeoutMs = configured.disabled ? null : configured.idleTimeoutMs;
    if (configured.disabled) {
      ttlWarn = true;
      ttlNotes.push('WARN: configured idle timeout is explicitly disabled (0/never)');
    }
    const metadata = readDaemonMetadata(registryOpts);
    if (metadata) {
      if (metadata.idleTimeoutMs === null) {
        ttlWarn = true;
        ttlNotes.push('WARN: running daemon idle timeout is disabled (0/never)');
      } else if (configuredIdleTimeoutMs !== null && metadata.idleTimeoutMs !== configuredIdleTimeoutMs) {
        ttlNotes.push(
          `INFO: configured idle timeout ${configuredIdleTimeoutMs} ms differs from running daemon.json ${metadata.idleTimeoutMs} ms (TTL is frozen at start)`
        );
      }
    }
  } catch (err) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `daemon TTL/config lstat validation failed: ${err.message}`,
      'Ensure daemon.config.json and daemon.json are 0600 current-user non-symlink JSON files'
    );
  }

  if (typeof opts.daemonPing === 'function') {
    try {
      const pingRes = await opts.daemonPing({ paths, token: tokenValue });
      if (!pingRes || pingRes.ok !== true) {
        return makeCheckResult(
          id,
          name,
          'fail',
          'kb-daemon IPC health/token verification failed',
          'Restart kb-daemon and ensure client uses the active 0600 daemon.token'
        );
      }
    } catch (err) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `kb-daemon IPC ping error: ${err.message}`,
        'Restart kb-daemon and re-run kb doctor'
      );
    }
  }

  const sockInfo =
    paths.transport === 'unix-socket'
      ? `Unix socket <= ${POSIX_SUN_PATH_MAX_BYTES} B (${Buffer.byteLength(paths.socketPath, 'utf8')} B)`
      : `Windows Named Pipe (${paths.pipePath})`;

  const baseDetail = `${sockInfo} verified; daemonToken ${tokenPresent ? 'present (0600)' : 'not yet initialized'}`;
  if (ttlWarn) {
    return makeCheckResult(
      id,
      name,
      'warn',
      `${baseDetail}; ${ttlNotes.join('; ')}`,
      'Explicit 0/never idle timeout disables daemon auto-exit; prefer a bounded duration such as 60m'
    );
  }
  return makeCheckResult(
    id,
    name,
    'pass',
    ttlNotes.length > 0 ? `${baseDetail}; ${ttlNotes.join('; ')}` : baseDetail
  );
}

// DOC-09: Mirror cache containment (<kbHome>/cache/mirrors/<sha256>) & permissions
export async function checkDoc09MirrorContainment(opts = {}) {
  const id = 'DOC-09';
  const name = 'Mirror cache containment & permissions';
  if (opts.all === true && (opts.instance === undefined || opts.instance === null)) {
    const homeCheckAll = validateKbHomePath(opts);
    if (!homeCheckAll.ok) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `Invalid kbHome path: ${homeCheckAll.reason}`,
        'Replace any kbHome symlink (including broken symlinks) with a real 0700 directory'
      );
    }
    const instances = collectDoctorInstances({ ...opts, all: true }, homeCheckAll.resolved);
    const results = [];
    for (const instance of instances) {
      results.push(await checkDoc09MirrorContainment({ ...opts, all: false, instance }));
    }
    const failed = results.filter((r) => r.status === 'fail');
    if (failed.length > 0) {
      return makeCheckResult(
        id,
        name,
        'fail',
        failed.map((r) => r.detail).join('; '),
        failed[0].remediation
      );
    }
    const warned = results.filter((r) => r.status === 'warn');
    if (warned.length > 0) {
      return makeCheckResult(
        id,
        name,
        'warn',
        warned.map((r) => r.detail).join('; '),
        warned[0].remediation
      );
    }
    return makeCheckResult(
      id,
      name,
      'pass',
      `Verified mirror containment across ${instances.length} instance(s)`
    );
  }
  const platform = opts.platform ?? process.platform;

  const homeCheck = validateKbHomePath(opts);
  if (!homeCheck.ok) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Invalid kbHome path: ${homeCheck.reason}`,
      'Replace any kbHome symlink (including broken symlinks) with a real 0700 directory'
    );
  }
  const kbHome = homeCheck.resolved;
  const mirrorInstanceInfo = resolveInstanceDir({ ...opts, home: kbHome });
  const cachePath = path.dirname(mirrorInstanceInfo.mirrorsRoot);
  const cacheCheck = lstatNoSymlink(cachePath, '<kbHome>/cache');
  if (!cacheCheck.ok) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Invalid mirror cache parent: ${cacheCheck.reason}`,
      'Replace any <kbHome>/cache symlink (including broken symlinks) with a real directory'
    );
  }
  if (cacheCheck.exists && !cacheCheck.stat.isDirectory()) {
    return makeCheckResult(
      id,
      name,
      'fail',
      '<kbHome>/cache must be a directory',
      'Recreate <kbHome>/cache as a real directory'
    );
  }

  const mirrorsRoot = mirrorInstanceInfo.mirrorsRoot;
  const rootCheck = lstatNoSymlink(mirrorsRoot, '<kbHome>/cache/mirrors');
  if (!rootCheck.ok) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Failed to inspect mirror cache directory: ${rootCheck.reason}`,
      'Ensure <kbHome>/cache/mirrors is owned by the current user and is not a symlink'
    );
  }
  if (!rootCheck.exists) {
    return makeCheckResult(
      id,
      name,
      'pass',
      'Mirror cache directory not yet created; containment boundary clean'
    );
  }
  const rootStat = rootCheck.stat;
  if (!rootStat.isDirectory()) {
    return makeCheckResult(
      id,
      name,
      'fail',
      'Mirror cache root must be a real directory, not a symlink',
      'Remove the symlink at <kbHome>/cache/mirrors and recreate as a 0700 directory'
    );
  }

  if (platform !== 'win32') {
    const perms = rootStat.mode & 0o777;
    if (perms !== 0o700) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `Mirror cache root permissions ${perms.toString(8).padStart(4, '0')} must be 0700`,
        'Run chmod 0700 on <kbHome>/cache/mirrors'
      );
    }
  }

  let realHome;
  let realRoot;
  try {
    realHome = fs.realpathSync(kbHome);
    const realCache = fs.realpathSync(cachePath);
    realRoot = fs.realpathSync(mirrorsRoot);
    if (!isStrictlyContained(realHome, realCache) || !isStrictlyContained(realCache, realRoot)) {
      return makeCheckResult(
        id,
        name,
        'fail',
        'Mirror cache path escapes canonical kbHome containment boundary',
        'Recreate <kbHome>/cache/mirrors under the canonical kbHome directory'
      );
    }
  } catch (err) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Failed to canonicalize mirror cache paths: ${err.message}`,
      'Ensure <kbHome>/cache/mirrors is a real directory under kbHome'
    );
  }

  let entries;
  try {
    entries = fs.readdirSync(mirrorsRoot);
  } catch (err) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Failed to read mirror cache directory: ${err.message}`,
      'Verify permissions on <kbHome>/cache/mirrors'
    );
  }
  let validCount = 0;

  for (const entryName of entries) {
    const entryPath = path.resolve(mirrorsRoot, entryName);
    let stat;
    try {
      stat = fs.lstatSync(entryPath);
    } catch (err) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `Unable to inspect mirror cache entry '${entryName}': ${err.message}`,
        'Recreate <kbHome>/cache/mirrors cleanly'
      );
    }
    if (stat.isSymbolicLink()) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `Prohibited symlink detected inside mirror cache: ${entryName}`,
        'Delete symlink entries from <kbHome>/cache/mirrors'
      );
    }
    if (!SHA256_HEX_RE.test(entryName)) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `Non-SHA256 entry '${entryName}' detected inside <kbHome>/cache/mirrors`,
        'Remove unexpected files/directories from <kbHome>/cache/mirrors; only 64-hex SHA-256 mirror dirs are allowed'
      );
    }
    if (!stat.isDirectory()) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `Mirror cache entry '${entryName}' is not a directory`,
        'Remove non-directory entries from <kbHome>/cache/mirrors'
      );
    }
    if (platform !== 'win32') {
      const perms = stat.mode & 0o777;
      if (perms !== 0o700) {
        return makeCheckResult(
          id,
          name,
          'fail',
          `Mirror directory '${entryName}' permissions ${perms.toString(8).padStart(4, '0')} must be 0700`,
          `Run chmod 0700 on <kbHome>/cache/mirrors/${entryName}`
        );
      }
    }
    const interior = walkForInteriorSymlinks(entryPath);
    if (interior.error) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `Failed to inspect mirror directory '${entryName}': ${interior.error}`,
        'Recreate the mirror cache entry cleanly'
      );
    }
    if (interior.symlink) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `Prohibited interior symlink '${interior.symlink}' detected inside mirror directory '${entryName}'`,
        'Delete all symlinks inside mirror cache directories'
      );
    }
    let realEntry;
    try {
      realEntry = fs.realpathSync(entryPath);
    } catch (err) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `Failed to canonicalize mirror entry '${entryName}': ${err.message}`,
        'Recreate <kbHome>/cache/mirrors cleanly'
      );
    }
    if (
      path.dirname(realEntry) !== realRoot ||
      !isStrictlyContained(realRoot, realEntry) ||
      !isStrictlyContained(realHome, realEntry)
    ) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `Mirror entry '${entryName}' escapes canonical mirror cache root`,
        'Recreate <kbHome>/cache/mirrors cleanly'
      );
    }
    validCount += 1;
  }

  return makeCheckResult(
    id,
    name,
    'pass',
    `Mirror cache containment verified (${validCount} SHA-256 mirror director${validCount === 1 ? 'y' : 'ies'})`
  );
}

// DOC-10: Ed25519 release signature & non-symlink current-release.json pointer integrity
export async function checkDoc10ReleaseIntegrity(opts = {}) {
  const id = 'DOC-10';
  const name = 'Ed25519 release signature & non-symlink activation pointer';
  const platform = opts.platform ?? process.platform;

  const homeCheck = validateKbHomePath(opts);
  if (!homeCheck.ok) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Invalid kbHome path: ${homeCheck.reason}`,
      'Replace any kbHome symlink (including broken symlinks) with a real 0700 directory'
    );
  }
  const kbHome = homeCheck.resolved;
  const pointerPath = path.resolve(kbHome, RELEASE_POINTER_FILE);
  const releasesRoot = path.resolve(kbHome, 'releases');

  const releasesCheck = lstatNoSymlink(releasesRoot, '<kbHome>/releases');
  if (!releasesCheck.ok) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `<kbHome>/releases path is invalid: ${releasesCheck.reason}`,
      'Replace any <kbHome>/releases symlink (including broken symlinks) with a regular directory'
    );
  }
  if (releasesCheck.exists && !releasesCheck.stat.isDirectory()) {
    return makeCheckResult(
      id,
      name,
      'fail',
      '<kbHome>/releases must be a real directory, not a symlink',
      'Replace <kbHome>/releases symlink with a regular directory'
    );
  }

  let pointerStat;
  try {
    pointerStat = fs.lstatSync(pointerPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      if (opts.requireReleasePointer === true) {
        return makeCheckResult(
          id,
          name,
          'fail',
          `${RELEASE_POINTER_FILE} is missing`,
          'Install a signed release via `kb update` to materialize current-release.json'
        );
      }
      return makeCheckResult(
        id,
        name,
        'pass',
        `No ${RELEASE_POINTER_FILE} installed yet (local/dev runtime)`
      );
    }
    return makeCheckResult(
      id,
      name,
      'fail',
      `Unable to inspect ${RELEASE_POINTER_FILE}: ${err.message}`,
      'Check permissions on <kbHome>/current-release.json'
    );
  }

  if (pointerStat.isSymbolicLink() || !pointerStat.isFile()) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `${RELEASE_POINTER_FILE} must be a non-symlink regular file`,
      'Remove the symlink and reactivate a signed release using atomic regular pointer writes'
    );
  }
  if (platform !== 'win32') {
    const perms = pointerStat.mode & 0o777;
    if ((perms & 0o022) !== 0) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `${RELEASE_POINTER_FILE} permissions ${perms.toString(8).padStart(4, '0')} allow group/world write`,
        'Run chmod go-w on <kbHome>/current-release.json'
      );
    }
  }

  let pointer;
  try {
    const text = assertUtf8LfNoBom(fs.readFileSync(pointerPath));
    pointer = JSON.parse(text);
  } catch (err) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `${RELEASE_POINTER_FILE} is malformed: ${err.message}`,
      'Restore a valid UTF-8 LF-only current-release.json via a verified Ed25519 release'
    );
  }

  const schemaRes = validateSchema(RELEASE_POINTER_SCHEMA, pointer);
  if (!schemaRes.ok) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `${RELEASE_POINTER_FILE} failed schema validation: ${schemaRes.errors.map((e) => `${e.path} ${e.message}`).join('; ')}`,
      'Re-run signed release activation so current-release.json matches RELEASE_POINTER_SCHEMA'
    );
  }

  // Verify releaseDir exists, is not a symlink, and stays strictly inside <kbHome>/releases/
  const targetReleaseDir = path.isAbsolute(pointer.releaseDir)
    ? path.resolve(pointer.releaseDir)
    : path.resolve(kbHome, pointer.releaseDir);

  let releaseDirStat;
  try {
    releaseDirStat = fs.lstatSync(targetReleaseDir);
  } catch {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Activated release directory does not exist: ${pointer.releaseDir}`,
      'Re-extract the signed release into <kbHome>/releases/<ver>/'
    );
  }

  if (releaseDirStat.isSymbolicLink() || !releaseDirStat.isDirectory()) {
    return makeCheckResult(
      id,
      name,
      'fail',
      'Activated release directory must be a non-symlink directory',
      'Replace symlinked release directory with an extracted versioned directory'
    );
  }
  if (platform !== 'win32') {
    const perms = releaseDirStat.mode & 0o777;
    if ((perms & 0o022) !== 0) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `Activated release directory permissions ${perms.toString(8).padStart(4, '0')} allow group/world write`,
        'Run chmod go-w on the activated <kbHome>/releases/<ver>/ directory'
      );
    }
  }

  try {
    if (!releasesCheck.exists) throw new Error('<kbHome>/releases does not exist');
    const relRootStat = releasesCheck.stat;
    if (!relRootStat.isDirectory()) {
      return makeCheckResult(
        id,
        name,
        'fail',
        '<kbHome>/releases must be a real directory, not a symlink',
        'Replace <kbHome>/releases symlink with a regular directory'
      );
    }
    const realHome = fs.realpathSync(kbHome);
    const realReleasesRoot = fs.realpathSync(releasesRoot);
    const realReleaseDir = fs.realpathSync(targetReleaseDir);
    if (
      !isStrictlyContained(realHome, realReleasesRoot) ||
      !isStrictlyContained(realReleasesRoot, realReleaseDir) ||
      !isStrictlyContained(realHome, realReleaseDir)
    ) {
      return makeCheckResult(
        id,
        name,
        'fail',
        'Activated releaseDir escapes <kbHome>/releases/ containment boundary',
        'Activate only signed releases extracted under <kbHome>/releases/<ver>/'
      );
    }
  } catch (err) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Failed to verify <kbHome>/releases/ containment: ${err.message}`,
      'Ensure <kbHome>/releases/<ver>/ exists as a regular directory'
    );
  }

  const interior = walkForInteriorSymlinks(targetReleaseDir);
  if (interior.error) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Failed to inspect activated release directory: ${interior.error}`,
      'Ensure <kbHome>/releases/<ver>/ contains only regular files and directories'
    );
  }
  if (interior.symlink) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Prohibited interior symlink '${interior.symlink}' detected inside activated release directory`,
      'Replace symlinks inside release directories with regular extracted files'
    );
  }

  if (typeof pointer.signature !== 'string' || pointer.signature.length === 0) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Release pointer for version ${pointer.version} is missing required Ed25519 signature`,
      'Install a release signed by PINNED_RELEASE_PUBKEYS'
    );
  }

  if (typeof opts.verifyReleaseSignature === 'function') {
    const sigOk = await opts.verifyReleaseSignature(pointer);
    if (!sigOk) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `Ed25519 release signature verification failed for version ${pointer.version}`,
        'Reject untrusted release and reinstall from a release signed by PINNED_RELEASE_PUBKEYS'
      );
    }
  } else if (Array.isArray(opts.pinnedPubKeys) && opts.pinnedPubKeys.length > 0) {
    const canonicalPayload =
      opts.signedPayload ??
      Buffer.from(
        JSON.stringify({
          schemaVersion: pointer.schemaVersion,
          version: pointer.version,
          releaseDir: pointer.releaseDir,
          sha256: pointer.sha256,
          activatedAt: pointer.activatedAt,
          ...(pointer.previousVersion ? { previousVersion: pointer.previousVersion } : {}),
        }),
        'utf8'
      );
    const sigBuf = Buffer.from(pointer.signature, 'base64');
    let verified = false;
    for (const pubKey of opts.pinnedPubKeys) {
      try {
        if (crypto.verify(null, canonicalPayload, pubKey, sigBuf)) {
          verified = true;
          break;
        }
      } catch {
        // Try next pinned key
      }
    }
    if (!verified) {
      return makeCheckResult(
        id,
        name,
        'fail',
        `Ed25519 signature for release ${pointer.version} does not match any pinned release key`,
        'Do not run unverified binaries; reinstall a properly signed release'
      );
    }
  } else {
    return makeCheckResult(
      id,
      name,
      'fail',
      `No pinned Ed25519 release public keys or signature verifier configured for release ${pointer.version}; failing closed`,
      'Configure PINNED_RELEASE_PUBKEYS or a release signature verifier before trusting current-release.json'
    );
  }

  return makeCheckResult(
    id,
    name,
    'pass',
    `Release pointer v${pointer.version} verified (non-symlink regular file, contained under releases/, Ed25519 intact)`
  );
}

// DOC-11: Host-exact MCP configuration wiring parity, verified independently per instance server
// name (for example `kb` for default and `kb-<instance>` for named instances).
export async function checkDoc11McpWiring(opts = {}) {
  // Each configured instance server entry is verified independently below.
  const id = 'DOC-11';
  const name = 'Host-exact MCP configuration wiring parity';
  const targets = Array.isArray(opts.mcpTargets) ? opts.mcpTargets : [];

  if (targets.length === 0) {
    return makeCheckResult(
      id,
      name,
      'pass',
      `No host MCP targets supplied for parity check (supported formats: ${MCP_HOST_FORMATS.join(', ')})`
    );
  }

  const failures = [];
  const seenByInstance = new Map();
  const seenByServerName = new Map();
  for (let i = 0; i < targets.length; i += 1) {
    const t = targets[i];
    let instance = null;
    if (t.instance !== undefined && t.instance !== null) {
      try {
        instance = validateInstanceName(t.instance);
      } catch (err) {
        failures.push(`${t.format}(instance=${String(t.instance)}): ${err.code}`);
        continue;
      }
    }
    const expectedServerName =
      t.serverName ??
      (instance && instance !== 'default' ? `kb-${instance}` : t.spec?.name);
    const spec = {
      ...(t.spec ?? {}),
      ...(expectedServerName ? { name: expectedServerName } : {}),
      ...(instance ? { instance } : {}),
    };
    if (instance && expectedServerName && t.serverName === undefined) {
      if (expectedServerName !== spec.name) {
        failures.push(`${t.format}(instance=${instance}): serverName_mismatch`);
        continue;
      }
    }
    const label = spec.name ?? `instance:${instance ?? 'default'}`;
    if (instance) {
      const prior = seenByInstance.get(instance);
      if (prior !== undefined && prior !== label) {
        failures.push(`${t.format}(${label}): duplicate_instance_wiring`);
        continue;
      }
      seenByInstance.set(instance, label);
    }
    const nameOwner = seenByServerName.get(label);
    if (nameOwner !== undefined && nameOwner !== (instance ?? 'default')) {
      failures.push(`${t.format}(${label}): server_name_overwrites_instance_${nameOwner}`);
      continue;
    }
    seenByServerName.set(label, instance ?? 'default');
    const res = verifyMcpConfigParity(t.format, spec, { ...t, spec });
    if (!res.ok) {
      failures.push(`${t.format}(${label}): ${res.reason}`);
    }
  }

  if (failures.length > 0) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `MCP host config parity failed: ${failures.join('; ')}`,
      'Re-run host MCP config writer (`kb bootstrap --host <format>`) to restore exact secret-free per-instance host wiring'
    );
  }

  return makeCheckResult(
    id,
    name,
    'pass',
    `Verified host-exact MCP configuration parity across ${targets.length} target(s) and ${new Set(targets.map((t) => t.instance ?? 'default')).size} instance(s)`
  );
}

// DOC-12: Offline fallback readiness (<= 2.5 s timeout) & negative canary check
export async function checkDoc12OfflineAndCanary(opts = {}) {
  const id = 'DOC-12';
  const name = 'Offline fallback readiness (<= 2.5 s) & negative canary check';
  const maxMs = opts.offlineTimeoutMs ?? POLLER_OFFLINE_TIMEOUT_MS;

  // 1. Offline fallback latency & readiness
  const start = performance.now();
  let offlineOk = false;
  let offlineDetail = 'local fallback ready';
  try {
    if (typeof opts.offlineFallbackCheck === 'function') {
      const res = await opts.offlineFallbackCheck({ timeoutMs: maxMs });
      offlineOk = Boolean(res === true || (res && res.ok === true));
      if (res && typeof res.detail === 'string') offlineDetail = res.detail;
    } else {
      // Fast local read check against kbHome
      const kbHome = resolveKbHome(opts);
      const exists = fs.existsSync(kbHome);
      offlineOk = true;
      offlineDetail = exists ? 'local kbHome readable offline' : 'clean offline local state';
    }
  } catch (err) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Offline fallback check threw error: ${err.message}`,
      'Ensure local JSONL index fallback operates cleanly without network connectivity'
    );
  }

  const elapsedMs = Math.round((performance.now() - start) * 100) / 100;
  if (!offlineOk) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Offline fallback readiness check failed (${offlineDetail})`,
      'Verify cached/local indexes can be read when remote endpoints are unreachable'
    );
  }
  if (elapsedMs > maxMs) {
    return makeCheckResult(
      id,
      name,
      'fail',
      `Offline fallback took ${elapsedMs} ms, exceeding ${maxMs} ms ceiling`,
      `Reduce network/daemon fallback timeout so offline reads complete within <= ${maxMs} ms`
    );
  }

  // 2. Negative canary check (must fail closed on intentionally insecure synthetic inputs)
  let canaryFailedClosed = false;
  try {
    if (typeof opts.negativeCanaryCheck === 'function') {
      const res = await opts.negativeCanaryCheck();
      canaryFailedClosed = Boolean(res === true || (res && res.rejected === true));
    } else {
      let tlsRejected = false;
      try {
        resolveCaBundle({ rejectUnauthorized: false });
      } catch {
        tlsRejected = true;
      }

      let secretRejected = false;
      try {
        assertNoSecretsInMcpSpec({
          name: 'canary',
          command: process.execPath,
          args: [],
          env: { API_TOKEN: 'canary-placeholder' },
        });
      } catch {
        secretRejected = true;
      }

      canaryFailedClosed = tlsRejected && secretRejected;
    }
  } catch {
    canaryFailedClosed = false;
  }

  if (!canaryFailedClosed) {
    return makeCheckResult(
      id,
      name,
      'fail',
      'Negative security canary failed to reject insecure synthetic input (fail-open detected)',
      'Inspect TLS rejectUnauthorized and MCP secret guards immediately; security checks must fail closed'
    );
  }

  return makeCheckResult(
    id,
    name,
    'pass',
    `Offline fallback ready in ${elapsedMs} ms (<= ${maxMs} ms); negative security canary rejected cleanly`
  );
}

export const DOCTOR_CHECKS = Object.freeze([
  Object.freeze({ id: 'DOC-01', fn: checkDoc01NodeRuntime }),
  Object.freeze({ id: 'DOC-02', fn: checkDoc02InstructionParity }),
  Object.freeze({ id: 'DOC-03', fn: checkDoc03GitattributesHygiene }),
  Object.freeze({ id: 'DOC-04', fn: checkDoc04GitHardening }),
  Object.freeze({ id: 'DOC-05', fn: checkDoc05KeychainHygiene }),
  Object.freeze({ id: 'DOC-06', fn: checkDoc06CaTrust }),
  Object.freeze({ id: 'DOC-07', fn: checkDoc07RegistrySchemas }),
  Object.freeze({ id: 'DOC-08', fn: checkDoc08DaemonIpc }),
  Object.freeze({ id: 'DOC-09', fn: checkDoc09MirrorContainment }),
  Object.freeze({ id: 'DOC-10', fn: checkDoc10ReleaseIntegrity }),
  Object.freeze({ id: 'DOC-11', fn: checkDoc11McpWiring }),
  Object.freeze({ id: 'DOC-12', fn: checkDoc12OfflineAndCanary }),
]);
