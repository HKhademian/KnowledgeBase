#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const GIT_EXEC_OPTS = {
  encoding: 'utf8',
  shell: false,
  windowsHide: true,
  maxBuffer: 32 * 1024 * 1024,
};

function toPosixPath(p) {
  return p.split(path.sep).join('/').replace(/^\.\//, '');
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

function collectFromGit(repoDir) {
  const files = new Set();
  const trackedFiles = new Set();
  const symlinks = new Set();

  // 1. Tracked entries via ls-files -z
  const trackedRaw = execFileSync('git', ['ls-files', '-z'], {
    ...GIT_EXEC_OPTS,
    cwd: repoDir,
  });
  for (const entry of trackedRaw.split('\0')) {
    if (entry.length > 0) {
      const normalized = toPosixPath(entry);
      files.add(normalized);
      trackedFiles.add(normalized);
    }
  }

  // 2. Index modes via ls-files -s -z to detect symlinks (mode 120000)
  const stageRaw = execFileSync('git', ['ls-files', '-s', '-z'], {
    ...GIT_EXEC_OPTS,
    cwd: repoDir,
  });
  for (const record of stageRaw.split('\0')) {
    if (!record) continue;
    const tabIdx = record.indexOf('\t');
    if (tabIdx === -1) continue;
    const meta = record.slice(0, tabIdx).trim();
    const relPath = toPosixPath(record.slice(tabIdx + 1));
    const mode = meta.split(/\s+/)[0];
    if (mode === '120000') {
      symlinks.add(relPath);
    }
    files.add(relPath);
  }

  // 3. Untracked non-ignored files so local work is caught pre-stage
  const untrackedRaw = execFileSync(
    'git',
    ['ls-files', '--others', '--exclude-standard', '-z'],
    {
      ...GIT_EXEC_OPTS,
      cwd: repoDir,
    }
  );
  for (const entry of untrackedRaw.split('\0')) {
    if (!entry) continue;
    const relPath = toPosixPath(entry);
    files.add(relPath);
    const absPath = path.join(repoDir, relPath);
    try {
      const stat = fs.lstatSync(absPath);
      if (stat.isSymbolicLink()) {
        symlinks.add(relPath);
      }
    } catch {
      // Ignore vanished transient paths
    }
  }

  // 4. Also verify tracked files on disk are not replaced by symlinks
  for (const relPath of files) {
    const absPath = path.join(repoDir, relPath);
    try {
      const stat = fs.lstatSync(absPath);
      if (stat.isSymbolicLink()) {
        symlinks.add(relPath);
      }
    } catch {
      // File may only exist in index (e.g., deleted on disk or case-shadowed)
    }
  }

  return {
    mode: 'git',
    files: [...files].sort(),
    trackedFiles: [...trackedFiles].sort(),
    symlinks: [...symlinks].sort(),
  };
}

function collectFromFilesystem(rootDir) {
  const files = [];
  const symlinks = [];

  function walk(currentDir, relPrefix) {
    const entries = fs.readdirSync(currentDir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.name === '.git' || entry.name === 'node_modules') {
        continue;
      }
      const absPath = path.join(currentDir, entry.name);
      const relPath = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      const stat = fs.lstatSync(absPath);
      if (stat.isSymbolicLink()) {
        symlinks.push(relPath);
        files.push(relPath);
        continue;
      }
      if (stat.isDirectory()) {
        walk(absPath, relPath);
      } else {
        files.push(relPath);
      }
    }
  }

  walk(rootDir, '');
  const sortedFiles = files.sort();
  return {
    mode: 'fs',
    files: sortedFiles,
    trackedFiles: sortedFiles,
    symlinks: symlinks.sort(),
  };
}

export function findPathCollisions(paths) {
  const fileBuckets = new Map();
  const dirBuckets = new Map();

  for (const rawPath of paths) {
    const normalized = toPosixPath(String(rawPath));
    if (!normalized) continue;

    const lower = normalized.toLowerCase();
    if (!fileBuckets.has(lower)) {
      fileBuckets.set(lower, new Set());
    }
    fileBuckets.get(lower).add(normalized);

    // Track ancestor directory prefixes for directory-casing collisions
    const parts = normalized.split('/');
    let prefix = '';
    for (let i = 0; i < parts.length - 1; i += 1) {
      prefix = prefix ? `${prefix}/${parts[i]}` : parts[i];
      const lowerPrefix = prefix.toLowerCase();
      if (!dirBuckets.has(lowerPrefix)) {
        dirBuckets.set(lowerPrefix, new Set());
      }
      dirBuckets.get(lowerPrefix).add(prefix);
    }
  }

  const collisions = [];
  for (const [lower, variants] of fileBuckets.entries()) {
    if (variants.size > 1) {
      collisions.push({
        kind: 'file',
        normalized: lower,
        paths: [...variants].sort(),
      });
    }
  }

  for (const [lower, variants] of dirBuckets.entries()) {
    if (variants.size > 1) {
      collisions.push({
        kind: 'directory',
        normalized: lower,
        paths: [...variants].sort(),
      });
    }
  }

  collisions.sort((a, b) => a.normalized.localeCompare(b.normalized));
  return collisions;
}

const COMPRESSED_SOURCE_RE = /\.(zip|gz|tgz|tar|bz2|xz|7z)$/i;
const ALLOWED_KBPACK_RE = /^(?:releases|dist)\/.+\.kbpack$/i;
const ALLOWED_DERIVED_GZ_RE = /(?:^|\/)(?:index|dist|out|build|\.kb-cache)\/(?:.+\/)?[^/]+\.jsonl\.gz$/i;

export function isAllowedCompressedArtifact(relPath) {
  const normalized = toPosixPath(String(relPath));
  if (normalized.split('/').includes('..')) return false;
  if (ALLOWED_KBPACK_RE.test(normalized)) return true;
  if (ALLOWED_DERIVED_GZ_RE.test(normalized)) return true;
  return false;
}

export function findOrphanSidecars(paths) {
  const pathSet = new Set(paths.map((p) => toPosixPath(String(p))));
  const orphans = [];

  for (const rawPath of pathSet) {
    let expectedEntry = null;
    if (/\.md\.meta$/i.test(rawPath)) {
      expectedEntry = rawPath.slice(0, -'.meta'.length);
    } else if (/\.meta$/i.test(rawPath)) {
      expectedEntry = `${rawPath.slice(0, -'.meta'.length)}.md`;
    } else if (/\.md\.summary\.md$/i.test(rawPath)) {
      expectedEntry = rawPath.slice(0, -'.summary.md'.length);
    } else if (/\.summary\.md$/i.test(rawPath)) {
      expectedEntry = `${rawPath.slice(0, -'.summary.md'.length)}.md`;
    }
    if (expectedEntry !== null && !pathSet.has(expectedEntry)) {
      orphans.push({
        code: 'KB_ORPHAN_SIDECAR',
        path: rawPath,
        expectedEntry,
      });
    }
  }

  orphans.sort((a, b) => a.path.localeCompare(b.path));
  return orphans;
}

export function findCompressedSourceBlobs(paths) {
  const rejected = [];
  for (const rawPath of paths) {
    const normalized = toPosixPath(String(rawPath));
    if (!COMPRESSED_SOURCE_RE.test(normalized)) {
      continue;
    }
    if (isAllowedCompressedArtifact(normalized)) {
      continue;
    }
    rejected.push({
      code: 'KB_COMPRESSED_SOURCE_FORBIDDEN',
      path: normalized,
    });
  }
  rejected.sort((a, b) => a.path.localeCompare(b.path));
  return rejected;
}

export function checkCollisions(repoDir = process.cwd(), options = {}) {
  const resolvedDir = path.resolve(repoDir);
  if (!fs.existsSync(resolvedDir)) {
    throw new Error(`Directory does not exist: ${resolvedDir}`);
  }

  const useGit = !options.useFilesystem && isGitRepoRoot(resolvedDir);
  const collected = useGit
    ? collectFromGit(resolvedDir)
    : collectFromFilesystem(resolvedDir);

  const collisions = findPathCollisions(collected.files);
  const orphanSidecars = findOrphanSidecars(collected.files);
  const compressedSourceBlobs = findCompressedSourceBlobs(
    collected.trackedFiles ?? collected.files
  );
  return {
    ok:
      collisions.length === 0 &&
      collected.symlinks.length === 0 &&
      orphanSidecars.length === 0 &&
      compressedSourceBlobs.length === 0,
    mode: collected.mode,
    filesScanned: collected.files.length,
    collisions,
    symlinks: collected.symlinks,
    orphanSidecars,
    compressedSourceBlobs,
  };
}

function parseArgs(argv) {
  const args = { dir: process.cwd(), json: false };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--dir' && i + 1 < argv.length) {
      args.dir = argv[i + 1];
      i += 1;
    } else if (token === '--json') {
      args.json = true;
    } else if (token === '--help' || token === '-h') {
      console.log('Usage: node scripts/check-collisions.mjs [--dir <path>] [--json]');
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
    const result = checkCollisions(cli.dir);
    if (cli.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (result.ok) {
      console.log(
        `check-collisions: OK (${result.filesScanned} paths scanned via ${result.mode}; 0 collisions, 0 symlinks)`
      );
    } else {
      console.error(
        `check-collisions: FAILED (${result.collisions.length} collision(s), ${result.symlinks.length} symlink(s), ${result.orphanSidecars.length} orphan sidecar(s), ${result.compressedSourceBlobs.length} compressed source blob(s))`
      );
      for (const c of result.collisions) {
        console.error(`  [collision:${c.kind}] ${c.paths.join(' <-> ')}`);
      }
      for (const s of result.symlinks) {
        console.error(`  [symlink] ${s}`);
      }
      for (const o of result.orphanSidecars) {
        console.error(`  [${o.code}] ${o.path} (missing ${o.expectedEntry})`);
      }
      for (const z of result.compressedSourceBlobs) {
        console.error(`  [${z.code}] ${z.path}`);
      }
    }
    process.exit(result.ok ? 0 : 1);
  } catch (err) {
    console.error(`check-collisions: ERROR ${err.message}`);
    process.exit(1);
  }
}
