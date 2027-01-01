import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DEFAULT_PACKAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const BUILD_INFO_MAX_BYTES = 4096;
const GIT_FILE_MAX_BYTES = 4096;
const REF_FILE_MAX_BYTES = 128;
const PACKED_REFS_MAX_BYTES = 2 * 1024 * 1024;
const HEX_SHA_RE = /^[0-9a-f]{7,40}$/i;
const SAFE_REF_RE = /^refs\/[A-Za-z0-9._/-]+$/;

function readRegularFileUtf8(filePath, maxBytes) {
  try {
    const stat = fs.lstatSync(filePath);
    if (stat.isSymbolicLink() || !stat.isFile() || stat.size > maxBytes) {
      return null;
    }
    return fs.readFileSync(filePath, 'utf8');
  } catch {
    return null;
  }
}

function normalizeSha(value) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!HEX_SHA_RE.test(trimmed)) return null;
  return trimmed.toLowerCase();
}

function isSafeRefName(ref) {
  if (typeof ref !== 'string' || ref.length === 0) return false;
  if (ref.includes('\0') || ref.includes('\\') || ref.includes('//')) return false;
  if (path.isAbsolute(ref)) return false;
  if (!SAFE_REF_RE.test(ref)) return false;
  const segments = ref.split('/');
  for (const seg of segments) {
    if (!seg || seg === '.' || seg === '..') return false;
  }
  return true;
}

function isInsideDir(baseDir, targetPath) {
  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(targetPath);
  return resolvedTarget.startsWith(resolvedBase + path.sep);
}

function readPackageVersion(packageRoot) {
  const raw = readRegularFileUtf8(path.join(packageRoot, 'package.json'), 65536);
  if (raw === null) return '0.0.0';
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && typeof parsed.version === 'string'
      ? parsed.version
      : '0.0.0';
  } catch {
    return '0.0.0';
  }
}

function readBuildInfoCommit(packageRoot) {
  const raw = readRegularFileUtf8(path.join(packageRoot, 'build-info.json'), BUILD_INFO_MAX_BYTES);
  if (raw === null) return null;
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return null;
    }
    return normalizeSha(parsed.commit);
  } catch {
    return null;
  }
}

function resolveGitDir(packageRoot) {
  const dotGit = path.join(packageRoot, '.git');
  let stat;
  try {
    stat = fs.lstatSync(dotGit);
  } catch {
    return null;
  }
  if (stat.isSymbolicLink()) return null;
  if (stat.isDirectory()) return dotGit;
  if (!stat.isFile() || stat.size > GIT_FILE_MAX_BYTES) return null;
  const content = readRegularFileUtf8(dotGit, GIT_FILE_MAX_BYTES);
  if (content === null) return null;
  const match = /^gitdir:\s*(.+?)\s*$/m.exec(content);
  if (!match) return null;
  const rawTarget = match[1];
  if (!rawTarget || rawTarget.includes('\0')) return null;
  return path.resolve(packageRoot, rawTarget);
}

function resolveCommonDir(gitDir) {
  const raw = readRegularFileUtf8(path.join(gitDir, 'commondir'), GIT_FILE_MAX_BYTES);
  if (raw === null) return gitDir;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes('\0')) return gitDir;
  return path.resolve(gitDir, trimmed);
}

function readPackedRef(baseDir, ref) {
  const raw = readRegularFileUtf8(path.join(baseDir, 'packed-refs'), PACKED_REFS_MAX_BYTES);
  if (raw === null) return null;
  const lines = raw.split(/\r?\n/);
  for (const line of lines) {
    if (!line || line[0] === '#' || line[0] === '^') continue;
    const match = /^([0-9a-f]{7,40})\s+(\S+)$/i.exec(line.trim());
    if (match && match[2] === ref) {
      return match[1].toLowerCase();
    }
  }
  return null;
}

function readGitCommit(packageRoot) {
  const gitDir = resolveGitDir(packageRoot);
  if (!gitDir) return null;
  const headRaw = readRegularFileUtf8(path.join(gitDir, 'HEAD'), GIT_FILE_MAX_BYTES);
  if (headRaw === null) return null;
  const head = headRaw.trim();
  const detached = normalizeSha(head);
  if (detached) return detached;
  if (!head.startsWith('ref:')) return null;
  const ref = head.slice(4).trim();
  if (!isSafeRefName(ref)) return null;

  const commonDir = resolveCommonDir(gitDir);
  const dirs = commonDir !== gitDir ? [gitDir, commonDir] : [gitDir];

  for (const dir of dirs) {
    const refPath = path.join(dir, ref);
    if (isInsideDir(dir, refPath)) {
      const loose = readRegularFileUtf8(refPath, REF_FILE_MAX_BYTES);
      const sha = normalizeSha(loose);
      if (sha) return sha;
    }
  }

  for (const dir of dirs) {
    const packed = readPackedRef(dir, ref);
    if (packed) return packed;
  }

  return null;
}

export function resolveBuildInfo(opts = {}) {
  const packageRoot = path.resolve(opts.packageRoot ?? DEFAULT_PACKAGE_ROOT);
  const version = readPackageVersion(packageRoot);

  const buildInfoCommit = readBuildInfoCommit(packageRoot);
  if (buildInfoCommit) {
    return {
      version,
      commit: buildInfoCommit,
      shortCommit: buildInfoCommit.slice(0, 7),
      source: 'build-info',
    };
  }

  const gitCommit = readGitCommit(packageRoot);
  if (gitCommit) {
    return {
      version,
      commit: gitCommit,
      shortCommit: gitCommit.slice(0, 7),
      source: 'git',
    };
  }

  return {
    version,
    commit: null,
    shortCommit: null,
    source: null,
  };
}

export function formatVersionString(opts = {}) {
  const info = resolveBuildInfo(opts);
  return info.shortCommit ? `kb ${info.version} (${info.shortCommit})` : `kb ${info.version}`;
}
