#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const GIT_EXEC_OPTS = {
  encoding: 'utf8',
  shell: false,
  windowsHide: true,
  maxBuffer: 64 * 1024 * 1024,
};

const BINARY_EXTENSIONS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.webp',
  '.gif',
  '.ico',
  '.woff',
  '.woff2',
  '.ttf',
  '.otf',
  '.pdf',
  '.zip',
  '.gz',
]);

const ALLOWED_REGEX_FLAGS = /^[gimsuvy]*$/;
const ENV_BLOCKLIST_PATH = 'KB_LEAK_BLOCKLIST_PATH';

const GENERIC_RULES = Object.freeze([
  {
    id: 'abs-path-macos',
    description: 'Absolute macOS user home path detected',
    regex: /(?:^|[\s"'`(=,:;\[\/])\/Users\/[A-Za-z0-9._-]+/,
  },
  {
    id: 'abs-path-linux',
    description: 'Absolute Linux user home path detected',
    regex: /(?:^|[\s"'`(=,:;\[\/])\/home\/[A-Za-z0-9._-]+/,
  },
  {
    id: 'abs-path-windows',
    description: 'Absolute Windows user home path detected',
    regex: /(?:^|[\s"'`(=,:;\[\/])[A-Za-z]:(?:\\Users\\|\/Users\/)[A-Za-z0-9._-]+/,
  },
  {
    id: 'abs-path-windows-escaped',
    description: 'JSON-escaped absolute Windows user home path detected',
    regex: /(?:^|[\s"'`(=,:;\[\/])[A-Za-z]:\\\\Users\\\\[A-Za-z0-9._-]+/,
  },
  {
    id: 'secret-private-key',
    description: 'Plaintext private key header detected',
    regex: /-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE\s+KEY(?:\s+[A-Z0-9 ]+)?-----/,
  },
  {
    id: 'secret-jwt',
    description: 'Plaintext JWT token detected',
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/,
  },
  {
    id: 'secret-api-token',
    description: 'Plaintext API or cloud credential token detected',
    regex:
      /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|sk-proj-[A-Za-z0-9_-]{12,}|sk-ant-[A-Za-z0-9_-]{12,}|xoxb-[A-Za-z0-9_-]{12,})\b/,
  },
]);

function sha256Prefix(value) {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 12);
}

function toPosixPath(p) {
  return p.split(path.sep).join('/').replace(/^\.\//, '');
}

function compileExternalRules(entries, sourceLabel) {
  if (!Array.isArray(entries)) {
    throw new Error(`Blocklist must be a JSON array (${sourceLabel})`);
  }
  const compiled = [];
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new Error(`Blocklist entry #${i} must be an object (${sourceLabel})`);
    }
    const { id, pattern, flags = '', description } = entry;
    if (typeof id !== 'string' || id.trim().length === 0) {
      throw new Error(`Blocklist entry #${i} is missing a non-empty "id" (${sourceLabel})`);
    }
    if (typeof pattern !== 'string' || pattern.length === 0) {
      throw new Error(`Blocklist entry "${id}" is missing a non-empty "pattern" (${sourceLabel})`);
    }
    if (typeof flags !== 'string' || !ALLOWED_REGEX_FLAGS.test(flags)) {
      throw new Error(`Blocklist entry "${id}" has invalid regex flags (${sourceLabel})`);
    }
    // Strip stateful g/y flags so per-line matching never skips matches via lastIndex.
    const statelessFlags = [...new Set(flags.replace(/[gy]/g, '').split(''))].join('');
    let regex;
    try {
      regex = new RegExp(pattern, statelessFlags);
    } catch {
      throw new Error(`Blocklist entry "${id}" contains an invalid regex (${sourceLabel})`);
    }
    compiled.push({
      id: id.trim(),
      description:
        typeof description === 'string' && description.trim().length > 0
          ? description.trim()
          : `External blocklist rule "${id.trim()}" matched`,
      regex,
      external: true,
    });
  }
  return compiled;
}

function loadExternalRules(options = {}) {
  if (Array.isArray(options.blocklist)) {
    return compileExternalRules(options.blocklist, 'options.blocklist');
  }
  const envPath = process.env[ENV_BLOCKLIST_PATH];
  const blocklistPath =
    options.blocklistPath !== undefined && options.blocklistPath !== null
      ? options.blocklistPath
      : envPath && envPath.trim().length > 0
        ? envPath.trim()
        : null;

  if (!blocklistPath) {
    return [];
  }
  const resolved = path.resolve(blocklistPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Blocklist file not found: ${resolved}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(resolved, 'utf8'));
  } catch (err) {
    throw new Error(`Failed to parse blocklist JSON (${resolved}): ${err.message}`);
  }
  return compileExternalRules(parsed, resolved);
}

function canonicalComparePath(p) {
  const real =
    typeof fs.realpathSync.native === 'function'
      ? fs.realpathSync.native(p)
      : fs.realpathSync(p);
  return process.platform === 'win32' ? real.toLowerCase() : real;
}

function isGitRepoRoot(targetDir) {
  try {
    const top = execFileSync('git', ['rev-parse', '--show-toplevel'], {
      ...GIT_EXEC_OPTS,
      cwd: targetDir,
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    return canonicalComparePath(top) === canonicalComparePath(targetDir);
  } catch {
    return false;
  }
}

function isLikelyBinary(filePath, buf) {
  const ext = path.extname(filePath).toLowerCase();
  if (BINARY_EXTENSIONS.has(ext)) {
    return true;
  }
  const sampleLen = Math.min(buf.length, 8192);
  for (let i = 0; i < sampleLen; i += 1) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function scanPath(relPath, kind, externalRules, findings) {
  if (externalRules.length === 0) return;
  const normalized = toPosixPath(relPath);
  for (const rule of externalRules) {
    const match = rule.regex.exec(normalized);
    if (match) {
      findings.push({
        kind,
        ruleId: rule.id,
        file: normalized,
        location: normalized,
        sha256: sha256Prefix(match[0]),
        description: rule.description,
      });
    }
  }
}

function scanText(text, location, file, kind, rules, findings) {
  const lines = text.split('\n');
  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx];
    for (const rule of rules) {
      const match = rule.regex.exec(line);
      if (match) {
        // Zero-echo reporting: emit ruleId, file/location, line, and sha256 prefix only.
        const finding = {
          kind,
          ruleId: rule.id,
          location,
          line: idx + 1,
          sha256: sha256Prefix(match[0]),
          description: rule.description,
        };
        if (file) {
          finding.file = file;
        }
        findings.push(finding);
      }
    }
  }
}

function collectFiles(repoDir, useGit) {
  const files = new Set();
  const dirs = new Set();

  if (useGit) {
    const tracked = execFileSync('git', ['ls-files', '-z'], {
      ...GIT_EXEC_OPTS,
      cwd: repoDir,
    });
    for (const entry of tracked.split('\0')) {
      if (entry) files.add(toPosixPath(entry));
    }

    const untracked = execFileSync(
      'git',
      ['ls-files', '--others', '--exclude-standard', '-z'],
      {
        ...GIT_EXEC_OPTS,
        cwd: repoDir,
      }
    );
    for (const entry of untracked.split('\0')) {
      if (entry) files.add(toPosixPath(entry));
    }

    function walkDirs(currentDir, prefix) {
      const entries = fs.readdirSync(currentDir, { withFileTypes: true });
      for (const entry of entries) {
        if (entry.name === '.git' || entry.name === 'node_modules') continue;
        const absPath = path.join(currentDir, entry.name);
        const relPath = prefix ? `${prefix}/${entry.name}` : entry.name;
        let stat;
        try {
          stat = fs.lstatSync(absPath);
        } catch {
          continue;
        }
        if (stat.isDirectory()) {
          dirs.add(relPath);
          walkDirs(absPath, relPath);
        }
      }
    }
    walkDirs(repoDir, '');
  } else {
    function walk(currentDir, prefix) {
      const entries = fs.readdirSync(currentDir, { withFileTypes: true });
      for (const entry of entries) {
        if (entry.name === '.git' || entry.name === 'node_modules') continue;
        const absPath = path.join(currentDir, entry.name);
        const relPath = prefix ? `${prefix}/${entry.name}` : entry.name;
        const stat = fs.lstatSync(absPath);
        if (stat.isDirectory()) {
          dirs.add(relPath);
          walk(absPath, relPath);
        } else {
          files.add(relPath);
        }
      }
    }
    walk(repoDir, '');
  }

  return {
    files: [...files].sort(),
    dirs: [...dirs].sort(),
  };
}

function hasGitHead(repoDir) {
  try {
    execFileSync('git', ['rev-parse', '--verify', 'HEAD'], {
      ...GIT_EXEC_OPTS,
      cwd: repoDir,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    return true;
  } catch {
    return false;
  }
}

function assertValidGitRef(gitRef) {
  if (typeof gitRef !== 'string' || gitRef.length === 0) {
    throw new Error('Git ref for --git-history must be a non-empty string');
  }
  if (gitRef.startsWith('-') || /[\0\s]/.test(gitRef)) {
    throw new Error(`Invalid git ref for --git-history: ${gitRef}`);
  }
}

function scanGitHistory(repoDir, rules, externalRules, findings, gitRef = null) {
  let revArgs;
  if (gitRef !== null && gitRef !== undefined) {
    assertValidGitRef(gitRef);
    try {
      execFileSync('git', ['rev-parse', '--verify', gitRef], {
        ...GIT_EXEC_OPTS,
        cwd: repoDir,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
    } catch {
      throw new Error(`Git ref not found: ${gitRef}`);
    }
    revArgs = [gitRef];
  } else {
    if (!hasGitHead(repoDir)) {
      return 0;
    }
    revArgs = ['--branches', '--tags', 'HEAD'];
  }

  const rawLog = execFileSync(
    'git',
    ['log', ...revArgs, '--format=%H%x00%B%x1e'],
    {
      ...GIT_EXEC_OPTS,
      cwd: repoDir,
    }
  );

  let commitsScanned = 0;
  for (const record of rawLog.split('\x1e')) {
    const trimmed = record.trim();
    if (!trimmed) continue;
    const nulIdx = trimmed.indexOf('\0');
    if (nulIdx === -1) continue;
    const sha = trimmed.slice(0, nulIdx).trim();
    const message = trimmed.slice(nulIdx + 1);
    commitsScanned += 1;
    scanText(message, `commit:${sha.slice(0, 12)}`, null, 'git-commit', rules, findings);
  }

  if (externalRules.length > 0) {
    const rawPaths = execFileSync(
      'git',
      ['log', ...revArgs, '--name-only', '--format='],
      {
        ...GIT_EXEC_OPTS,
        cwd: repoDir,
      }
    );
    const seenHistoryPaths = new Set();
    for (const line of rawPaths.split('\n')) {
      const rel = line.trim();
      if (!rel || seenHistoryPaths.has(rel)) continue;
      seenHistoryPaths.add(rel);
      scanPath(rel, 'git-history-path', externalRules, findings);
    }
  }

  // Scan added patch lines across history so secrets committed and later deleted are caught.
  const rawPatches = execFileSync(
    'git',
    ['log', ...revArgs, '-p', '--no-color', '--unified=0', '--format=%x1e%H'],
    {
      ...GIT_EXEC_OPTS,
      cwd: repoDir,
    }
  );

  let currentCommit = 'unknown';
  let currentFile = null;
  for (const line of rawPatches.split('\n')) {
    if (line.startsWith('\x1e')) {
      currentCommit = line.slice(1).trim().slice(0, 12);
      currentFile = null;
      continue;
    }
    if (line.startsWith('diff --git ')) {
      currentFile = null;
      continue;
    }
    if (line.startsWith('+++ b/')) {
      currentFile = line.slice(6);
      continue;
    }
    if (line.startsWith('+++ ')) {
      currentFile = null;
      continue;
    }
    if (line.startsWith('+') && !line.startsWith('+++ ')) {
      const addedContent = line.slice(1);
      const loc = currentFile
        ? `commit:${currentCommit}:${currentFile}`
        : `commit:${currentCommit}`;
      for (const rule of rules) {
        const match = rule.regex.exec(addedContent);
        if (match) {
          const finding = {
            kind: 'git-history-patch',
            ruleId: rule.id,
            location: loc,
            sha256: sha256Prefix(match[0]),
            description: rule.description,
          };
          if (currentFile) {
            finding.file = currentFile;
          }
          findings.push(finding);
        }
      }
    }
  }

  return commitsScanned;
}

export function checkZeroLeak(repoDir = process.cwd(), options = {}) {
  const resolvedDir = path.resolve(repoDir);
  if (!fs.existsSync(resolvedDir)) {
    throw new Error(`Directory does not exist: ${resolvedDir}`);
  }

  const externalRules = loadExternalRules(options);
  const activeRules = [...GENERIC_RULES, ...externalRules];

  const useGit = !options.useFilesystem && isGitRepoRoot(resolvedDir);
  const findings = [];
  const { files, dirs } = collectFiles(resolvedDir, useGit);

  const seenPathChecks = new Set();
  for (const dirPath of dirs) {
    if (!seenPathChecks.has(dirPath)) {
      seenPathChecks.add(dirPath);
      scanPath(dirPath, 'path', externalRules, findings);
    }
  }

  let filesScanned = 0;
  for (const relPath of files) {
    if (!seenPathChecks.has(relPath)) {
      seenPathChecks.add(relPath);
      scanPath(relPath, 'path', externalRules, findings);
    }
    const absPath = path.join(resolvedDir, relPath);
    let stat;
    try {
      stat = fs.lstatSync(absPath);
    } catch {
      continue;
    }
    if (!stat.isFile()) continue;

    const buf = fs.readFileSync(absPath);
    filesScanned += 1;
    if (isLikelyBinary(relPath, buf)) continue;

    const text = buf.toString('utf8');
    scanText(text, relPath, relPath, 'content', activeRules, findings);
  }

  let commitsScanned = 0;
  if (options.gitHistory && useGit) {
    commitsScanned = scanGitHistory(
      resolvedDir,
      activeRules,
      externalRules,
      findings,
      options.gitRef ?? null
    );
  }

  return {
    ok: findings.length === 0,
    mode: useGit ? 'git' : 'fs',
    filesScanned,
    commitsScanned,
    externalRulesLoaded: externalRules.length,
    findings,
  };
}

function parseArgs(argv) {
  const args = {
    dir: process.cwd(),
    gitHistory: false,
    gitRef: null,
    blocklistPath: null,
    json: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--dir' && i + 1 < argv.length) {
      args.dir = argv[i + 1];
      i += 1;
    } else if (token.startsWith('--dir=')) {
      args.dir = token.slice('--dir='.length);
    } else if (token === '--blocklist' && i + 1 < argv.length) {
      args.blocklistPath = argv[i + 1];
      i += 1;
    } else if (token.startsWith('--blocklist=')) {
      args.blocklistPath = token.slice('--blocklist='.length);
    } else if (token === '--git-history') {
      args.gitHistory = true;
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('-')) {
        assertValidGitRef(next);
        args.gitRef = next;
        i += 1;
      }
    } else if (token.startsWith('--git-history=')) {
      const ref = token.slice('--git-history='.length);
      assertValidGitRef(ref);
      args.gitHistory = true;
      args.gitRef = ref;
    } else if (token === '--json') {
      args.json = true;
    } else if (token === '--help' || token === '-h') {
      console.log(
        `Usage: node scripts/check-zero-leak.mjs [--dir <path>] [--git-history [ref]] [--blocklist <json-file>] [--json]\nEnv: ${ENV_BLOCKLIST_PATH}=<json-file>`
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${token}`);
    }
  }
  return args;
}

const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  try {
    const cli = parseArgs(process.argv.slice(2));
    const result = checkZeroLeak(cli.dir, {
      gitHistory: cli.gitHistory,
      gitRef: cli.gitRef,
      blocklistPath: cli.blocklistPath,
    });
    if (cli.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (result.ok) {
      console.log(
        `check-zero-leak: OK (${result.filesScanned} file(s), ${result.commitsScanned} commit(s) scanned; 0 findings)`
      );
    } else {
      console.error(`check-zero-leak: FAILED (${result.findings.length} finding(s))`);
      for (const f of result.findings) {
        const loc = f.line ? `${f.location}:${f.line}` : f.location;
        console.error(
          `  [${f.ruleId}] ${loc} (sha256:${f.sha256}) — ${f.description} (value redacted)`
        );
      }
    }
    process.exit(result.ok ? 0 : 1);
  } catch (err) {
    console.error(`check-zero-leak: ERROR ${err.message}`);
    process.exit(1);
  }
}
