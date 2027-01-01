import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveAuth, tlsOptions } from '../core/constants.mjs';
import { HEADER_LINE_REGEX, parseLine1Header, readEntryDocument, serializeLine1Header } from '../core/header.mjs';
import { parseJsonObject, serializeJsonObject } from '../core/json.mjs';
import { assertUtf8LfNoBom, parseJsonl, serializeJsonl } from '../core/jsonl.mjs';
import { assertValidSchema, reasonCodeFor } from '../core/schemas.mjs';
import { verifyEntryDigest } from '../pack/byte-range.mjs';
import { buildPackIndexes, computeEntrySha256 } from '../pack/indexer.mjs';
import { queryPack } from '../pack/query.mjs';
import {
  canTombstone,
  compareTrust,
  effectiveTrust,
  normalizeTrust,
  validateEntryId,
} from '../pack/trust.mjs';
import {
  GitRunnerError,
  assertRepoPathContained,
  rejectUnsafeGitRepo,
  runHardenedGit,
} from '../security/git-runner.mjs';
import { mirrorsRootPath, resolveMirrorPath } from '../security/mirror-guard.mjs';
import { MutationWall } from '../security/mutation-wall.mjs';
import { KbSsrfGuard, extractOrigin } from '../security/ssrf-guard.mjs';
import { isPlainObject } from '../storage/contract.mjs';
import {
  DriverError,
  INDEX_KIND_SCHEMAS,
  assertSafeRelativePosixPath,
  assertValidIndexKind,
  joinEntryRollups,
  normalizeEntryRecord,
  normalizeQueryResult,
  normalizeRepoHead,
  resolveDriverAuthAndTls,
  validateSourceConfig,
} from './normalize.mjs';

const OPTIONAL_ROOT_FALLBACK_KINDS = new Set(['repos', 'tombstones']);
const SAFE_REF_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]*$/;
const RESERVED_ENTRY_PATH_SEGMENTS = new Set([
  '.git',
  ['.git', 'modules'].join(''),
  'pack.json',
  'repos.jsonl',
  'tombstones.jsonl',
  'index',
]);

function assertEntryPathNotReserved(relPath) {
  const segments = relPath.toLowerCase().split('/');
  if (segments.some((seg) => RESERVED_ENTRY_PATH_SEGMENTS.has(seg))) {
    throw new DriverError(`Entry path '${relPath}' is reserved for pack metadata`, {
      code: 'KB_GIT_RESERVED_PATH',
      statusCode: 400,
    });
  }
}

function assertRepoPathContainedAllowMissing(repoRoot, relPath) {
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

  const rootPrefix = realRoot.endsWith(path.sep) ? realRoot : `${realRoot}${path.sep}`;
  let cursor = realRoot;
  let missingIndex = null;
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    if (seg === '..' || seg === '.') {
      throw new GitRunnerError(`Path traversal segment '${seg}' rejected`, {
        code: 'KB_GIT_PATH_ESCAPE',
      });
    }
    const next = path.join(cursor, seg);
    let stat;
    try {
      stat = fs.lstatSync(next);
    } catch (err) {
      if (err?.code === 'ENOENT') {
        missingIndex = i;
        break;
      }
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
    cursor = next;
  }

  if (missingIndex !== null) {
    const realParent = fs.realpathSync(cursor);
    if (realParent !== realRoot && !realParent.startsWith(rootPrefix)) {
      throw new GitRunnerError('Canonical path escapes repository root', {
        code: 'KB_GIT_PATH_ESCAPE',
      });
    }
    const projected = path.join(realParent, ...segments.slice(missingIndex));
    if (projected !== realRoot && !projected.startsWith(rootPrefix)) {
      throw new GitRunnerError('Canonical path escapes repository root', {
        code: 'KB_GIT_PATH_ESCAPE',
      });
    }
    return { realRoot, realPath: projected };
  }

  const realTarget = fs.realpathSync(cursor);
  if (realTarget !== realRoot && !realTarget.startsWith(rootPrefix)) {
    throw new GitRunnerError('Canonical path escapes repository root', {
      code: 'KB_GIT_PATH_ESCAPE',
    });
  }
  return { realRoot, realPath: realTarget };
}

function assertSafeGitRef(ref, label = 'ref') {
  if (
    typeof ref !== 'string' ||
    ref.length === 0 ||
    ref.length > 256 ||
    ref.startsWith('-') ||
    ref.includes('..') ||
    ref.includes('@{') ||
    ref.endsWith('/') ||
    ref.endsWith('.lock') ||
    /[\0\r\n\s\\~^:?*\[]/.test(ref) ||
    !SAFE_REF_RE.test(ref)
  ) {
    throw new DriverError(`Invalid or unsafe Git ${label}: '${String(ref)}'`, {
      code: 'KB_GIT_INVALID_REF',
      statusCode: 400,
    });
  }
  return ref;
}

function resolveLocalGitDir(uri) {
  if (uri.startsWith('file://')) {
    let parsed;
    try {
      parsed = new URL(uri);
    } catch (err) {
      throw new DriverError(`Invalid git-local file:// URI: ${err.message}`, {
        code: 'KB_INVALID_SOURCE',
        statusCode: 400,
        cause: err,
      });
    }
    const host = parsed.hostname.toLowerCase();
    if (host !== '' && host !== 'localhost') {
      throw new DriverError(`Remote host '${host}' is prohibited in git-local URI`, {
        code: 'KB_GIT_INVALID_URI',
        statusCode: 400,
      });
    }
    return path.resolve(fileURLToPath(parsed));
  }
  return path.resolve(uri);
}

function assertValidRemoteGitUri(uri) {
  const trimmed = uri.trim();
  if (/^file:/i.test(trimmed)) {
    throw new DriverError(
      'file:// URI is prohibited on git-remote transport (protocol.file.allow=never)',
      { code: 'KB_GIT_FILE_PROTOCOL_FORBIDDEN', statusCode: 400 }
    );
  }
  if (/^ext::/i.test(trimmed) || /^[A-Za-z][A-Za-z0-9+.-]*::/.test(trimmed)) {
    throw new DriverError('Remote helper <transport>:: URI is prohibited on git-remote', {
      code: 'KB_GIT_REMOTE_HELPER_FORBIDDEN',
      statusCode: 400,
    });
  }
  if (trimmed.startsWith('-')) {
    throw new DriverError('Leading - in git-remote URI is prohibited', {
      code: 'KB_GIT_FLAG_INJECTION',
      statusCode: 400,
    });
  }
  // Reject URL userinfo (user:pass@) and verify concrete HTTP(S) origin
  if (/^https?:\/\//i.test(trimmed)) {
    return extractOrigin(trimmed);
  }
  throw new DriverError(
    `Unsupported git-remote URI '${trimmed}'; expected https:// (or explicit http:// with allowHttp) without userinfo`,
    { code: 'KB_GIT_INVALID_URI', statusCode: 400 }
  );
}

function parseLsTreeLine(line) {
  const tabIdx = line.indexOf('\t');
  if (tabIdx === -1) return null;
  const metaPart = line.slice(0, tabIdx).trim();
  const entryPath = line.slice(tabIdx + 1);
  const parts = metaPart.split(/\s+/);
  if (parts.length < 3) return null;
  return {
    mode: parts[0],
    type: parts[1],
    sha: parts[2],
    path: entryPath,
  };
}

function isEntryTombstoned(packId, packTrust, entryId, tombstones) {
  for (const ts of tombstones) {
    if (!isPlainObject(ts) || ts.id !== entryId) continue;
    if (ts.emitterPackId !== undefined && ts.emitterPackId !== packId) continue;
    const targetTrust = ts.targetTrust ?? packTrust;
    if (canTombstone(packId, packTrust, entryId, targetTrust)) {
      return true;
    }
  }
  return false;
}

function quotePosixShellArg(filePath) {
  const normalized = process.platform === 'win32' ? filePath.replace(/\\/g, '/') : filePath;
  return `'${normalized.replace(/'/g, "'\\''")}'`;
}

function createCommitMessageEditorScript(message) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-git-msg-'));
  if (process.platform !== 'win32') {
    fs.chmodSync(tmpDir, 0o700);
  }
  const jsPath = path.join(tmpDir, 'write-msg.mjs');
  const code = [
    "import fs from 'node:fs';",
    'const target = process.argv[2];',
    "const msg = process.env.KB_GIT_COMMIT_MSG ?? 'kb update';",
    'if (!target) process.exit(1);',
    "fs.writeFileSync(target, msg + '\\n', 'utf8');",
    '',
  ].join('\n');
  fs.writeFileSync(jsPath, code, { encoding: 'utf8', mode: 0o700 });

  // Git invokes GIT_EDITOR via POSIX sh (MSYS sh.exe on Windows); invoking node directly with
  // forward-slashed single-quoted args avoids .cmd batch syntax and backslash stripping on win32.
  const editorCmd = `${quotePosixShellArg(process.execPath)} ${quotePosixShellArg(jsPath)}`;

  return {
    env: {
      GIT_EDITOR: editorCmd,
      KB_GIT_COMMIT_MSG: message,
      GIT_AUTHOR_NAME: 'KB Microkernel',
      GIT_AUTHOR_EMAIL: 'kb@local.invalid',
      GIT_COMMITTER_NAME: 'KB Microkernel',
      GIT_COMMITTER_EMAIL: 'kb@local.invalid',
    },
    cleanup() {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      } catch {
        // Best-effort cleanup
      }
    },
  };
}

export async function initLocalBareRepo(dir, opts = {}) {
  if (typeof dir !== 'string' || dir.trim().length === 0 || dir.includes('\0')) {
    throw new DriverError('initLocalBareRepo requires a non-empty directory path', {
      code: 'KB_INVALID_PACK_DIR',
      statusCode: 400,
    });
  }

  const resolvedDir = path.resolve(dir);
  let exists = false;
  try {
    const st = fs.lstatSync(resolvedDir);
    if (st.isSymbolicLink()) {
      throw new DriverError('Refusing to initialize bare Git repository at a symbolic link', {
        code: 'KB_GIT_SYMLINK_FORBIDDEN',
        statusCode: 403,
      });
    }
    if (!st.isDirectory()) {
      throw new DriverError('Target bare Git repository path exists and is not a directory', {
        code: 'KB_INVALID_PACK_DIR',
        statusCode: 400,
      });
    }
    exists = true;
  } catch (err) {
    if (err instanceof DriverError) throw err;
    if (!err || err.code !== 'ENOENT') throw err;
  }

  if (!exists) {
    fs.mkdirSync(resolvedDir, { recursive: true });
  }

  await runHardenedGit(['init', '--bare', resolvedDir], {
    transport: 'git-local',
    gitBinary: opts.gitBinary,
    execFile: opts.execFile,
    timeoutMs: opts.timeoutMs,
  });

  const verified = rejectUnsafeGitRepo(resolvedDir);
  return {
    ok: true,
    repoDir: verified.repoDir,
    bare: true,
  };
}

export function createGitDriver(source, opts = {}) {
  if (opts !== undefined && !isPlainObject(opts)) {
    throw new DriverError('createGitDriver opts must be a plain object', {
      code: 'KB_INVALID_OPTIONS',
      statusCode: 400,
    });
  }

  const normalizedSource = validateSourceConfig(source, {
    expectedBackend: 'git',
    allowedTransports: ['git-local', 'git-remote'],
  });

  const transport = normalizedSource.transport;
  const mutationWall = opts.mutationWall ?? new MutationWall();
  const targetRef = assertSafeGitRef(normalizedSource.pinnedRef ?? 'HEAD', 'ref');

  let localRepoDir = null;
  let mirrorDir = null;
  let pinnedOrigin = null;
  let ssrfGuard = null;

  if (transport === 'git-local') {
    localRepoDir = resolveLocalGitDir(normalizedSource.uri);
  } else {
    pinnedOrigin = assertValidRemoteGitUri(normalizedSource.uri);
    const mirrorKey = normalizedSource.id
      ? `${normalizedSource.id}:${normalizedSource.uri}`
      : normalizedSource.uri;
    mirrorDir = resolveMirrorPath(mirrorKey, {
      home: opts.kbHome ?? opts.home,
      env: opts.env,
      homedir: opts.homedir,
    });

    if (opts.ssrfGuard) {
      ssrfGuard = opts.ssrfGuard;
    } else {
      const tlsCfg = opts.tls
        ? (opts.tlsOptions ?? tlsOptions)(opts.tls)
        : opts.caFile
          ? (opts.tlsOptions ?? tlsOptions)({ caFile: opts.caFile, env: opts.env })
          : (opts.tlsOptions ?? tlsOptions)({ env: opts.env });

      ssrfGuard = new KbSsrfGuard({
        allowHttp: opts.allowHttp === true,
        maxRedirects: 0,
        allowlist: normalizedSource.originAllowlist ?? [pinnedOrigin],
        lookup: opts.lookup,
        tls: tlsCfg,
      });
    }
  }

  function getActiveRepoDir() {
    return transport === 'git-local' ? localRepoDir : mirrorDir;
  }

  async function resolveRemoteGitAuthAndTls() {
    if (transport !== 'git-remote') {
      return { auth: undefined, tls: undefined };
    }
    const { token, tls } = await resolveDriverAuthAndTls(normalizedSource, {
      ...opts,
      resolveAuthFn: resolveAuth,
      tlsOptions: opts.tlsOptions ?? tlsOptions,
    });
    const auth = token
      ? {
          origin: pinnedOrigin,
          token,
          username: opts.username,
          tmpDir: opts.tmpDir,
        }
      : undefined;
    return { auth, tls };
  }

  async function ensureMirrorReady() {
    if (transport === 'git-local') {
      if (!fs.existsSync(localRepoDir)) {
        if (opts.autoInit === true) {
          await initLocalBareRepo(localRepoDir, opts);
        } else {
          throw new DriverError(`Local Git repository does not exist: ${localRepoDir}`, {
            code: 'KB_GIT_REPO_NOT_FOUND',
            statusCode: 404,
          });
        }
      }
      rejectUnsafeGitRepo(localRepoDir);
      return localRepoDir;
    }

    if (!fs.existsSync(mirrorDir)) {
      await sync();
    } else {
      rejectUnsafeGitRepo(mirrorDir);
    }
    return mirrorDir;
  }

  async function sync() {
    if (transport === 'git-local') {
      await ensureMirrorReady();
      const head = await getHead();
      return {
        ok: true,
        head,
        repoDir: localRepoDir,
      };
    }

    // Validate remote URL with KbSsrfGuard (origin allowlist, IP denylist, DNS rebinding)
    await ssrfGuard.assertUrlAllowed(normalizedSource.uri);
    const { auth, tls } = await resolveRemoteGitAuthAndTls();

    const mRoot = mirrorsRootPath({
      home: opts.kbHome ?? opts.home,
      env: opts.env,
      homedir: opts.homedir,
    });
    fs.mkdirSync(mRoot, { recursive: true, mode: 0o700 });

    if (!fs.existsSync(mirrorDir)) {
      await runHardenedGit(
        ['clone', '--bare', '--no-recurse-submodules', '--', normalizedSource.uri, mirrorDir],
        {
          transport: 'git-remote',
          auth,
          tls,
          gitBinary: opts.gitBinary,
          execFile: opts.execFile,
          timeoutMs: normalizedSource.timeoutMs,
        }
      );
    } else {
      rejectUnsafeGitRepo(mirrorDir);
      await runHardenedGit(
        ['fetch', '--prune', '--no-recurse-submodules', '--', 'origin', '+refs/heads/*:refs/heads/*'],
        {
          transport: 'git-remote',
          cwd: mirrorDir,
          auth,
          tls,
          gitBinary: opts.gitBinary,
          execFile: opts.execFile,
          timeoutMs: normalizedSource.timeoutMs,
        }
      );
    }

    rejectUnsafeGitRepo(mirrorDir);
    const head = await getHead();
    return {
      ok: true,
      head,
      repoDir: mirrorDir,
      mirrorDir,
    };
  }

  async function resolveCommitSha(repoDir) {
    rejectUnsafeGitRepo(repoDir);
    const res = await runHardenedGit(['rev-parse', '--verify', targetRef], {
      transport,
      cwd: repoDir,
      gitBinary: opts.gitBinary,
      execFile: opts.execFile,
      timeoutMs: normalizedSource.timeoutMs,
    });
    const sha = res.stdout.trim();
    if (!/^[0-9a-f]{40,64}$/i.test(sha)) {
      throw new DriverError(`Unexpected commit SHA resolved for '${targetRef}': '${sha}'`, {
        code: 'KB_GIT_INVALID_REF',
        statusCode: 500,
      });
    }
    return sha;
  }

  async function assertTreePathSafeBlob(repoDir, commitSha, relPosixPath, { optional = false } = {}) {
    assertSafeRelativePosixPath(relPosixPath, 'git tree path');
    const segments = relPosixPath.split('/');

    // Inspect each prefix component in the Git tree so intermediate symlinks/gitlinks cannot hide
    for (let i = 0; i < segments.length; i += 1) {
      const prefix = segments.slice(0, i + 1).join('/');
      const isLast = i === segments.length - 1;
      const lsRes = await runHardenedGit(['ls-tree', commitSha, prefix], {
        transport,
        cwd: repoDir,
        gitBinary: opts.gitBinary,
        execFile: opts.execFile,
        timeoutMs: normalizedSource.timeoutMs,
      });

      const line = lsRes.stdout
        .split('\n')
        .map((l) => l.trimEnd())
        .find((l) => l.length > 0);

      if (!line) {
        if (optional) return false;
        throw new DriverError(`File '${relPosixPath}' not found in Git commit ${commitSha}`, {
          code: 'KB_FILE_NOT_FOUND',
          statusCode: 404,
        });
      }

      const parsed = parseLsTreeLine(line);
      if (!parsed || parsed.path !== prefix) {
        if (optional) return false;
        throw new DriverError(`Unexpected ls-tree output for '${prefix}'`, {
          code: 'KB_FILE_NOT_FOUND',
          statusCode: 404,
        });
      }

      if (parsed.mode === '120000') {
        throw new DriverError(`Symbolic link '${prefix}' inside Git tree is strictly prohibited`, {
          code: 'KB_SYMLINK_REJECTED',
          statusCode: 403,
        });
      }
      if (parsed.mode === '160000' || parsed.type === 'commit') {
        throw new DriverError(`Git submodule gitlink '${prefix}' is strictly prohibited`, {
          code: 'KB_GIT_SUBMODULE_FORBIDDEN',
          statusCode: 403,
        });
      }

      if (!isLast && parsed.type !== 'tree') {
        throw new DriverError(`Intermediate Git tree entry '${prefix}' is not a directory tree`, {
          code: 'KB_PATH_CONTAINMENT_VIOLATION',
          statusCode: 400,
        });
      }
      if (isLast && (parsed.type !== 'blob' || (parsed.mode !== '100644' && parsed.mode !== '100755'))) {
        throw new DriverError(`Git tree entry '${prefix}' must be a regular file blob`, {
          code: 'KB_NOT_REGULAR_FILE',
          statusCode: 400,
        });
      }
    }

    return true;
  }

  async function readTreeFile(repoDir, commitSha, relPosixPath, { optional = false } = {}) {
    const exists = await assertTreePathSafeBlob(repoDir, commitSha, relPosixPath, { optional });
    if (!exists) {
      return null;
    }

    const res = await runHardenedGit(['show', `${commitSha}:${relPosixPath}`], {
      transport,
      cwd: repoDir,
      gitBinary: opts.gitBinary,
      execFile: opts.execFile,
      timeoutMs: normalizedSource.timeoutMs,
    });
    return Buffer.from(res.stdout, 'utf8');
  }

  async function getManifest() {
    const repoDir = await ensureMirrorReady();
    const commitSha = await resolveCommitSha(repoDir);
    const rawBuf = await readTreeFile(repoDir, commitSha, 'pack.json', { optional: false });
    let manifest;
    try {
      manifest = parseJsonObject(rawBuf, { schema: 'pack' });
    } catch (err) {
      if (err?.code === 'KB_VALIDATION_ERROR') throw err;
      throw new DriverError(`pack.json must contain a valid JSON object: ${err.message}`, {
        code: 'KB_PACK_MANIFEST_INVALID',
        statusCode: 500,
        cause: err,
      });
    }
    if (normalizedSource.packId !== undefined && manifest.packId !== normalizedSource.packId) {
      throw new DriverError(
        `pack.json packId '${manifest.packId}' does not match source.packId '${normalizedSource.packId}'`,
        { code: 'KB_ENTRY_NAMESPACE_MISMATCH', statusCode: 400 }
      );
    }
    return manifest;
  }

  async function getHead() {
    const repoDir = await ensureMirrorReady();
    const commitSha = await resolveCommitSha(repoDir);
    const rawBuf = await readTreeFile(repoDir, commitSha, 'pack.json', { optional: false });
    let manifest;
    try {
      manifest = parseJsonObject(rawBuf, { schema: 'pack' });
    } catch (err) {
      if (err?.code === 'KB_VALIDATION_ERROR') throw err;
      throw new DriverError(`pack.json must contain a valid JSON object: ${err.message}`, {
        code: 'KB_PACK_MANIFEST_INVALID',
        statusCode: 500,
        cause: err,
      });
    }
    const effective = effectiveTrust(normalizedSource.trust, manifest.trust);
    const sourceKey = normalizedSource.id ?? manifest.packId;

    return normalizeRepoHead(
      {
        sourceKey,
        packId: manifest.packId,
        activeSha: commitSha,
        trust: effective,
        updatedAt: manifest.updatedAt,
        packJson: manifest,
      },
      { sourceTrust: normalizedSource.trust }
    );
  }

  async function getIndex(kind) {
    assertValidIndexKind(kind);
    const repoDir = await ensureMirrorReady();
    const commitSha = await resolveCommitSha(repoDir);
    const schema = INDEX_KIND_SCHEMAS[kind];

    let rawBuf = await readTreeFile(repoDir, commitSha, `index/${kind}.jsonl`, { optional: true });
    if (rawBuf === null && OPTIONAL_ROOT_FALLBACK_KINDS.has(kind)) {
      rawBuf = await readTreeFile(repoDir, commitSha, `${kind}.jsonl`, { optional: true });
      if (rawBuf === null) {
        return [];
      }
    }
    if (rawBuf === null) {
      throw new DriverError(`Missing index/${kind}.jsonl in Git repository commit ${commitSha}`, {
        code: 'KB_INDEX_NOT_FOUND',
        statusCode: 404,
      });
    }

    return parseJsonl(rawBuf, { schema });
  }

  async function loadJoinedEntries(repoDir, commitSha) {
    const [entriesBuf, tagsBuf, phrasesBuf] = await Promise.all([
      readTreeFile(repoDir, commitSha, 'index/entries.jsonl', { optional: false }),
      readTreeFile(repoDir, commitSha, 'index/tags.jsonl', { optional: true }),
      readTreeFile(repoDir, commitSha, 'index/phrases.jsonl', { optional: true }),
    ]);
    const rows = parseJsonl(entriesBuf, { schema: 'indexEntry' });
    const tags = tagsBuf !== null ? parseJsonl(tagsBuf, { schema: 'indexTag' }) : [];
    const phrases = phrasesBuf !== null ? parseJsonl(phrasesBuf, { schema: 'indexPhrase' }) : [];
    return joinEntryRollups(rows, tags, phrases);
  }

  async function readAndVerifyGitEntry(repoDir, commitSha, matched, packId, readOpts = {}) {
    const mdBuf = await readTreeFile(repoDir, commitSha, matched.path, { optional: false });
    const nlIdx = mdBuf.indexOf(0x0a);
    const firstLine = (nlIdx === -1 ? mdBuf : mdBuf.subarray(0, nlIdx)).toString('utf8');
    const hasInline = HEADER_LINE_REGEX.test(firstLine);
    const shouldProbeSidecars = !hasInline || readOpts.checkSidecars === true;

    let metaInput;
    let summaryInput;
    if (shouldProbeSidecars) {
      metaInput = await readTreeFile(repoDir, commitSha, `${matched.path}.meta`, { optional: true });
      if (metaInput === null && /\.md$/i.test(matched.path)) {
        metaInput = await readTreeFile(repoDir, commitSha, `${matched.path.slice(0, -3)}.meta`, {
          optional: true,
        });
      }
      if (metaInput !== null || readOpts.checkSidecars === true) {
        summaryInput = await readTreeFile(repoDir, commitSha, `${matched.path}.summary.md`, {
          optional: true,
        });
        if (summaryInput === null && /\.md$/i.test(matched.path)) {
          summaryInput = await readTreeFile(
            repoDir,
            commitSha,
            `${matched.path.slice(0, -3)}.summary.md`,
            { optional: true }
          );
        }
      }
    }

    const parsed = readEntryDocument(mdBuf, {
      packId,
      metaInput: metaInput ?? undefined,
      summaryInput: summaryInput ?? undefined,
      relPath: matched.path,
    });
    if (parsed.header.id !== matched.id) {
      throw new DriverError(
        `Entry file '${matched.path}' header id '${parsed.header.id}' does not match '${matched.id}'`,
        { code: 'KB_ENTRY_ID_MISMATCH', statusCode: 500 }
      );
    }

    if (matched.sha256) {
      const digestBuf =
        parsed.metaMode === 'sidecar' ? Buffer.from(parsed.canonicalDoc, 'utf8') : mdBuf;
      try {
        verifyEntryDigest(digestBuf, matched.sha256, matched.path);
      } catch (err) {
        throw new DriverError(err.message, {
          code: 'KB_ENTRY_DIGEST_MISMATCH',
          statusCode: 502,
          cause: err,
        });
      }
    }

    return parsed;
  }

  async function readEntry(entryId, readOpts = {}) {
    if (readOpts !== undefined && !isPlainObject(readOpts)) {
      throw new DriverError('readEntry opts must be a plain object', {
        code: 'KB_INVALID_OPTIONS',
        statusCode: 400,
      });
    }

    const repoDir = await ensureMirrorReady();
    const commitSha = await resolveCommitSha(repoDir);
    const rawPackBuf = await readTreeFile(repoDir, commitSha, 'pack.json', { optional: false });
    const manifest = parseJsonObject(rawPackBuf, { schema: 'pack' });
    const packId = manifest.packId;
    const effective = effectiveTrust(normalizedSource.trust, manifest.trust);
    const sourceId = normalizedSource.id ?? packId;

    validateEntryId(packId, entryId);

    const [entries, tombstonesBuf] = await Promise.all([
      loadJoinedEntries(repoDir, commitSha),
      readTreeFile(repoDir, commitSha, 'index/tombstones.jsonl', { optional: true }),
    ]);

    let tombstones = [];
    if (tombstonesBuf !== null) {
      tombstones = parseJsonl(tombstonesBuf, { schema: 'tombstone' });
    } else {
      const rootTsBuf = await readTreeFile(repoDir, commitSha, 'tombstones.jsonl', { optional: true });
      if (rootTsBuf !== null) {
        tombstones = parseJsonl(rootTsBuf, { schema: 'tombstone' });
      }
    }

    const matched = entries.find((item) => item.id === entryId);
    const tombstoned = isEntryTombstoned(packId, effective, entryId, tombstones);

    if (!matched) {
      if (tombstoned && readOpts.includeTombstoned === true) {
        return normalizeEntryRecord(
          { id: entryId, title: '', category: '', tags: [], phrases: [], updatedAt: manifest.updatedAt },
          {
            includeBody: readOpts.includeBody === true,
            packId,
            sourceId,
            trust: effective,
            tombstoned: true,
            bodyMd: '',
          }
        );
      }
      return null;
    }

    if (tombstoned && readOpts.includeTombstoned !== true) {
      return null;
    }

    const includeBody = readOpts.includeBody === true;
    let bodyMd;
    let metaMode;
    if (includeBody) {
      const parsed = await readAndVerifyGitEntry(repoDir, commitSha, matched, packId, readOpts);
      bodyMd = parsed.bodyMd;
      metaMode = parsed.metaMode;
    }

    const record = normalizeEntryRecord(matched, {
      includeBody,
      packId,
      sourceId,
      trust: effective,
      tombstoned,
      ...(includeBody ? { bodyMd } : {}),
    });
    if (readOpts.includeMetaMode === true && metaMode !== undefined) {
      record.metaMode = metaMode;
    }
    return record;
  }

  async function query(queryOpts = {}) {
    if (queryOpts !== undefined && !isPlainObject(queryOpts)) {
      throw new DriverError('query opts must be a plain object', {
        code: 'KB_INVALID_OPTIONS',
        statusCode: 400,
      });
    }

    const repoDir = await ensureMirrorReady();
    const commitSha = await resolveCommitSha(repoDir);
    const rawPackBuf = await readTreeFile(repoDir, commitSha, 'pack.json', { optional: false });
    const manifest = parseJsonObject(rawPackBuf, { schema: 'pack' });
    const packId = manifest.packId;
    const effective = effectiveTrust(normalizedSource.trust, manifest.trust);
    const sourceId = normalizedSource.id ?? packId;

    const [entries, tombstonesBuf] = await Promise.all([
      loadJoinedEntries(repoDir, commitSha),
      readTreeFile(repoDir, commitSha, 'index/tombstones.jsonl', { optional: true }),
    ]);

    let tombstones = [];
    if (tombstonesBuf !== null) {
      tombstones = parseJsonl(tombstonesBuf, { schema: 'tombstone' });
    } else {
      const rootTsBuf = await readTreeFile(repoDir, commitSha, 'tombstones.jsonl', { optional: true });
      if (rootTsBuf !== null) {
        tombstones = parseJsonl(rootTsBuf, { schema: 'tombstone' });
      }
    }

    const includeBody = queryOpts.includeBody === true;
    const rawResult = queryPack(
      {
        pack: manifest,
        packId,
        sourceId,
        trust: effective,
        effectiveTrust: effective,
        entries,
        tombstones,
      },
      { ...queryOpts, includeBody: false }
    );

    if (includeBody && rawResult.entries.length > 0) {
      for (const entry of rawResult.entries) {
        if (typeof entry.path === 'string' && entry.path.length > 0) {
          const parsed = await readAndVerifyGitEntry(repoDir, commitSha, entry, packId, queryOpts);
          entry.bodyMd = parsed.bodyMd;
        } else {
          entry.bodyMd = '';
        }
      }
    }

    return normalizeQueryResult(rawResult, {
      includeBody,
      includeTombstoned: queryOpts.includeTombstoned === true,
      packId,
      sourceId,
      trust: effective,
    });
  }

  async function executeRepoMutation({ commitMessage, branch, mutateWorkTree }) {
    const repoDir = await ensureMirrorReady();
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-git-mut-'));
    const workDir = path.join(tmpBase, 'work');
    const editorHelper = createCommitMessageEditorScript(commitMessage);

    try {
      await runHardenedGit(['clone', '--no-recurse-submodules', '--', repoDir, workDir], {
        transport: 'git-local',
        gitBinary: opts.gitBinary,
        execFile: opts.execFile,
        timeoutMs: normalizedSource.timeoutMs,
      });

      rejectUnsafeGitRepo(workDir);

      let targetBranch = branch;
      if (transport === 'git-remote') {
        targetBranch = assertSafeGitRef(
          branch ?? `kb/mutation-${crypto.randomBytes(4).toString('hex')}`,
          'branch'
        );
        if (targetBranch === 'main' || targetBranch === 'master') {
          throw new DriverError(
            'Direct push to protected main/master branch on git-remote is prohibited; use a feature branch',
            { code: 'KB_PROTECTED_BRANCH_REJECTED', statusCode: 403 }
          );
        }
        await runHardenedGit(['checkout', '-b', targetBranch], {
          transport: 'git-local',
          cwd: workDir,
          gitBinary: opts.gitBinary,
          execFile: opts.execFile,
          timeoutMs: normalizedSource.timeoutMs,
        });
      } else if (branch) {
        targetBranch = assertSafeGitRef(branch, 'branch');
        await runHardenedGit(['checkout', '-b', targetBranch], {
          transport: 'git-local',
          cwd: workDir,
          gitBinary: opts.gitBinary,
          execFile: opts.execFile,
          timeoutMs: normalizedSource.timeoutMs,
        });
      } else {
        const refRes = await runHardenedGit(['rev-parse', '--abbrev-ref', 'HEAD'], {
          transport: 'git-local',
          cwd: workDir,
          gitBinary: opts.gitBinary,
          execFile: opts.execFile,
          timeoutMs: normalizedSource.timeoutMs,
        });
        targetBranch = assertSafeGitRef(refRes.stdout.trim() || 'main', 'branch');
      }

      const resultMeta = await mutateWorkTree(workDir);
      rejectUnsafeGitRepo(workDir);

      await runHardenedGit(['add', '--all'], {
        transport: 'git-local',
        cwd: workDir,
        gitBinary: opts.gitBinary,
        execFile: opts.execFile,
        timeoutMs: normalizedSource.timeoutMs,
      });

      await runHardenedGit(['commit'], {
        transport: 'git-local',
        cwd: workDir,
        env: { ...process.env, ...editorHelper.env },
        gitBinary: opts.gitBinary,
        execFile: opts.execFile,
        timeoutMs: normalizedSource.timeoutMs,
      });

      const newShaRes = await runHardenedGit(['rev-parse', '--verify', 'HEAD'], {
        transport: 'git-local',
        cwd: workDir,
        gitBinary: opts.gitBinary,
        execFile: opts.execFile,
        timeoutMs: normalizedSource.timeoutMs,
      });
      const commitSha = newShaRes.stdout.trim();

      if (transport === 'git-remote') {
        await ssrfGuard.assertUrlAllowed(normalizedSource.uri);
        const { auth, tls } = await resolveRemoteGitAuthAndTls();
        await runHardenedGit(['push', '--', normalizedSource.uri, `HEAD:refs/heads/${targetBranch}`], {
          transport: 'git-remote',
          cwd: workDir,
          auth,
          tls,
          gitBinary: opts.gitBinary,
          execFile: opts.execFile,
          timeoutMs: normalizedSource.timeoutMs,
        });
      } else {
        await runHardenedGit(['push', '--', 'origin', `HEAD:refs/heads/${targetBranch}`], {
          transport: 'git-local',
          cwd: workDir,
          gitBinary: opts.gitBinary,
          execFile: opts.execFile,
          timeoutMs: normalizedSource.timeoutMs,
        });
      }

      return {
        ok: true,
        branch: targetBranch,
        commitSha,
        ...resultMeta,
      };
    } finally {
      editorHelper.cleanup();
      try {
        fs.rmSync(tmpBase, { recursive: true, force: true });
      } catch {
        // Best-effort cleanup
      }
    }
  }

  const pinnedUpdatedAtByToken = new Map();

  function resolvePinnedTimestamp(explicitValue, dryRunToken) {
    if (typeof explicitValue === 'string' && explicitValue.length > 0) {
      return explicitValue;
    }
    if (typeof dryRunToken === 'string' && pinnedUpdatedAtByToken.has(dryRunToken)) {
      return pinnedUpdatedAtByToken.get(dryRunToken);
    }
    return new Date().toISOString();
  }

  function rememberPinnedTimestamp(token, timestamp) {
    if (typeof token !== 'string' || typeof timestamp !== 'string') return;
    if (pinnedUpdatedAtByToken.size >= 1000) {
      const oldestKey = pinnedUpdatedAtByToken.keys().next().value;
      if (oldestKey !== undefined) pinnedUpdatedAtByToken.delete(oldestKey);
    }
    pinnedUpdatedAtByToken.set(token, timestamp);
  }

  async function saveEntry(entry, saveOpts = {}) {
    if (normalizedSource.mode !== 'rw') {
      throw new DriverError("Git source is configured as read-only ('ro'); saveEntry rejected", {
        code: 'KB_DRIVER_READ_ONLY',
        statusCode: 405,
      });
    }
    if (!isPlainObject(entry) || !isPlainObject(entry.meta)) {
      throw new DriverError('saveEntry requires an object with { meta, bodyMd }', {
        code: 'KB_INVALID_ENTRY',
        statusCode: 400,
      });
    }
    if (!isPlainObject(saveOpts)) {
      throw new DriverError('saveEntry opts must be a plain object', {
        code: 'KB_INVALID_OPTIONS',
        statusCode: 400,
      });
    }

    const manifest = await getManifest();
    const packId = manifest.packId;
    const rawMeta = entry.meta;
    validateEntryId(packId, rawMeta.id);

    const bodyMd = typeof entry.bodyMd === 'string' ? entry.bodyMd : '';
    assertUtf8LfNoBom(bodyMd);

    const slug = rawMeta.id.slice(packId.length + 1);
    const relPath = assertSafeRelativePosixPath(
      rawMeta.path ?? entry.path ?? `${slug}.md`,
      'entry path'
    );
    assertEntryPathNotReserved(relPath);

    let existingHeader = null;
    if (rawMeta.evidenceTier === undefined || rawMeta.provenance === undefined) {
      const repoDir = await ensureMirrorReady();
      const commitSha = await resolveCommitSha(repoDir);
      let existingBuf = await readTreeFile(repoDir, commitSha, relPath, { optional: true });
      if (existingBuf === null) {
        const joined = await loadJoinedEntries(repoDir, commitSha);
        const matched = joined.find((item) => item.id === rawMeta.id);
        if (matched && typeof matched.path === 'string' && matched.path.length > 0) {
          existingBuf = await readTreeFile(repoDir, commitSha, matched.path, { optional: true });
        }
      }
      if (existingBuf !== null) {
        try {
          existingHeader = parseLine1Header(existingBuf, { packId }).header;
        } catch {
          existingHeader = null;
        }
      }
    }

    const evidenceTier =
      rawMeta.evidenceTier !== undefined ? rawMeta.evidenceTier : existingHeader?.evidenceTier;
    const provenance =
      rawMeta.provenance !== undefined ? rawMeta.provenance : existingHeader?.provenance;

    const pinnedUpdatedAt = resolvePinnedTimestamp(rawMeta.updatedAt, saveOpts.dryRunToken);
    const headerCandidate = {
      id: rawMeta.id,
      title: rawMeta.title,
      category: rawMeta.category,
      tags: rawMeta.tags,
      phrases: rawMeta.phrases,
      updatedAt: pinnedUpdatedAt,
      ...(rawMeta.status !== undefined ? { status: rawMeta.status } : {}),
      ...(rawMeta.version !== undefined ? { version: rawMeta.version } : {}),
      ...(rawMeta.aliases !== undefined ? { aliases: rawMeta.aliases } : {}),
      ...(evidenceTier !== undefined ? { evidenceTier } : {}),
      ...(provenance !== undefined ? { provenance } : {}),
    };
    assertValidSchema('header', headerCandidate);

    const docContent = serializeLine1Header(headerCandidate, bodyMd, { packId });

    const expectedSha256 = saveOpts.expectedSha256;
    const ifAbsent = saveOpts.ifAbsent === true;
    const canonicalArgs = {
      uri: normalizedSource.uri,
      packId,
      entryId: rawMeta.id,
      path: relPath,
      header: headerCandidate,
      bodyMd,
      ...(saveOpts.branch ? { branch: saveOpts.branch } : {}),
      ...(expectedSha256 !== undefined ? { expectedSha256 } : {}),
      ...(ifAbsent ? { ifAbsent: true } : {}),
    };

    const requiresDryRun = transport === 'git-remote' || saveOpts.dryRun === true || opts.requireDryRunOnLocal === true;
    if (saveOpts.dryRun === true) {
      const issued = mutationWall.issueDryRunToken('git.entry.save', canonicalArgs);
      rememberPinnedTimestamp(issued.dryRunToken, pinnedUpdatedAt);
      return {
        dryRun: true,
        dryRunToken: issued.dryRunToken,
        operation: issued.operation,
        canonicalArgsSha256: issued.canonicalArgsSha256,
        expiresAt: issued.expiresAt,
        preview: {
          packId,
          entryId: rawMeta.id,
          path: relPath,
          updatedAt: pinnedUpdatedAt,
          transport,
          ...(expectedSha256 !== undefined ? { expectedSha256 } : {}),
          ...(ifAbsent ? { ifAbsent: true } : {}),
        },
      };
    }

    if (requiresDryRun) {
      mutationWall.consumeDryRunToken(saveOpts.dryRunToken, 'git.entry.save', canonicalArgs);
      if (typeof saveOpts.dryRunToken === 'string') {
        pinnedUpdatedAtByToken.delete(saveOpts.dryRunToken);
      }
    }

    if (expectedSha256 !== undefined || ifAbsent) {
      const repoDir = await ensureMirrorReady();
      const commitSha = await resolveCommitSha(repoDir);
      const existingBuf = await readTreeFile(repoDir, commitSha, relPath, { optional: true });
      const currentSha256 = existingBuf !== null ? computeEntrySha256(existingBuf) : null;
      if (ifAbsent && currentSha256 !== null) {
        throw new DriverError('Entry already exists (--if-absent rejected overwrite)', {
          code: 'KB_ENTRY_CONFLICT',
          statusCode: 409,
        });
      }
      if (expectedSha256 === null && currentSha256 !== null) {
        throw new DriverError('Entry already exists (expectedSha256 null conflict)', {
          code: 'KB_ENTRY_CONFLICT',
          statusCode: 409,
        });
      }
      if (
        typeof expectedSha256 === 'string' &&
        expectedSha256.length > 0 &&
        currentSha256 !== expectedSha256.toLowerCase()
      ) {
        throw new DriverError(
          `Entry conflict: expected sha256 '${expectedSha256.toLowerCase()}', found '${currentSha256 ?? 'absent'}'`,
          { code: 'KB_ENTRY_CONFLICT', statusCode: 409 }
        );
      }
    }

    return executeRepoMutation({
      commitMessage: `kb: save ${rawMeta.id}`,
      branch: saveOpts.branch,
      mutateWorkTree(workDir) {
        assertEntryPathNotReserved(relPath);
        assertRepoPathContainedAllowMissing(workDir, relPath);
        const destAbs = path.join(workDir, ...relPath.split('/'));
        fs.mkdirSync(path.dirname(destAbs), { recursive: true });
        assertRepoPathContainedAllowMissing(workDir, relPath);
        fs.writeFileSync(destAbs, docContent, 'utf8');
        assertRepoPathContained(workDir, relPath);

        const built = buildPackIndexes(workDir, { write: false });
        const nextManifest = {
          ...manifest,
          entryCount: built.entries.length,
          updatedAt: headerCandidate.updatedAt,
        };
        assertValidSchema('pack', nextManifest);
        const packPath = assertRepoPathContained(workDir, 'pack.json').realPath;
        fs.writeFileSync(packPath, serializeJsonObject(nextManifest, { schema: 'pack' }), 'utf8');
        buildPackIndexes(workDir, { write: true });
        return { packId, entryId: rawMeta.id, path: relPath };
      },
    });
  }

  async function removeEntry(entryId, removeOpts = {}) {
    if (normalizedSource.mode !== 'rw') {
      throw new DriverError("Git source is configured as read-only ('ro'); removeEntry rejected", {
        code: 'KB_DRIVER_READ_ONLY',
        statusCode: 405,
      });
    }
    if (!isPlainObject(removeOpts)) {
      throw new DriverError('removeEntry opts must be a plain object', {
        code: 'KB_INVALID_OPTIONS',
        statusCode: 400,
      });
    }

    const manifest = await getManifest();
    const packId = manifest.packId;
    const emitterPackId = removeOpts.emitterPackId ?? packId;
    const emitterTrust = effectiveTrust(
      normalizedSource.trust,
      removeOpts.emitterTrust !== undefined
        ? normalizeTrust(removeOpts.emitterTrust)
        : manifest.trust
    );
    const currentTargetTrust = effectiveTrust(normalizedSource.trust, manifest.trust);
    let targetTrust = currentTargetTrust;
    if (removeOpts.targetTrust !== undefined) {
      const requestedTargetTrust = normalizeTrust(removeOpts.targetTrust);
      if (compareTrust(requestedTargetTrust, currentTargetTrust) >= 0) {
        targetTrust = requestedTargetTrust;
      }
    }

    validateEntryId(packId, entryId);
    if (emitterPackId !== packId || !canTombstone(emitterPackId, emitterTrust, entryId, targetTrust)) {
      throw new DriverError(
        `Tombstone rejected for '${entryId}': emitter '${emitterPackId}' (${emitterTrust}) cannot tombstone target (${targetTrust})`,
        { code: 'KB_TOMBSTONE_UNAUTHORIZED', statusCode: 403 }
      );
    }

    const reasonCode = reasonCodeFor(removeOpts.reasonCode ?? removeOpts.reason ?? 'removed');
    const replacedBy =
      typeof removeOpts.replacedBy === 'string' && removeOpts.replacedBy.length > 0
        ? removeOpts.replacedBy
        : undefined;
    if (replacedBy !== undefined) {
      validateEntryId(packId, replacedBy);
    }
    if (reasonCode === 'superseded' && replacedBy === undefined) {
      throw new DriverError('superseded requires replacedBy', {
        code: 'KB_INVALID_TOOL_ARGS',
        statusCode: 400,
      });
    }

    const pinnedDeletedAt = resolvePinnedTimestamp(removeOpts.deletedAt, removeOpts.dryRunToken);
    const canonicalArgs = {
      uri: normalizedSource.uri,
      packId,
      entryId,
      reasonCode,
      targetTrust,
      deletedAt: pinnedDeletedAt,
      ...(replacedBy !== undefined ? { replacedBy } : {}),
      ...(removeOpts.branch ? { branch: removeOpts.branch } : {}),
    };

    const requiresDryRun = transport === 'git-remote' || removeOpts.dryRun === true || opts.requireDryRunOnLocal === true;
    if (removeOpts.dryRun === true) {
      const issued = mutationWall.issueDryRunToken('git.entry.remove', canonicalArgs);
      rememberPinnedTimestamp(issued.dryRunToken, pinnedDeletedAt);
      return {
        dryRun: true,
        dryRunToken: issued.dryRunToken,
        operation: issued.operation,
        canonicalArgsSha256: issued.canonicalArgsSha256,
        expiresAt: issued.expiresAt,
        preview: {
          packId,
          entryId,
          reasonCode,
          deletedAt: pinnedDeletedAt,
          ...(replacedBy !== undefined ? { replacedBy } : {}),
          targetTrust,
          transport,
        },
      };
    }

    if (requiresDryRun) {
      mutationWall.consumeDryRunToken(removeOpts.dryRunToken, 'git.entry.remove', canonicalArgs);
      if (typeof removeOpts.dryRunToken === 'string') {
        pinnedUpdatedAtByToken.delete(removeOpts.dryRunToken);
      }
    }

    const tombstoneRow = {
      id: entryId,
      reasonCode,
      deletedAt: pinnedDeletedAt,
      emitterPackId: packId,
      ...(replacedBy !== undefined ? { replacedBy } : {}),
      targetTrust,
    };
    assertValidSchema('tombstone', tombstoneRow);

    return executeRepoMutation({
      commitMessage: `kb: tombstone ${entryId}`,
      branch: removeOpts.branch,
      mutateWorkTree(workDir) {
        const currentEntriesPath = assertRepoPathContained(workDir, 'index/entries.jsonl').realPath;
        const currentEntries = parseJsonl(fs.readFileSync(currentEntriesPath), { schema: 'indexEntry' });
        const matched = currentEntries.find((e) => e.id === entryId);
        if (matched && typeof matched.path === 'string') {
          const entryAbs = assertRepoPathContained(workDir, matched.path).realPath;
          fs.unlinkSync(entryAbs);
        }

        const tsFilePath = path.join(workDir, 'tombstones.jsonl');
        let existingTs = [];
        if (fs.existsSync(tsFilePath)) {
          const safeTs = assertRepoPathContained(workDir, 'tombstones.jsonl').realPath;
          existingTs = parseJsonl(fs.readFileSync(safeTs), { schema: 'tombstone' });
        }
        const nextTs = [...existingTs.filter((t) => t.id !== entryId), tombstoneRow];
        fs.writeFileSync(tsFilePath, serializeJsonl(nextTs, { schema: 'tombstone' }), 'utf8');

        const built = buildPackIndexes(workDir, { write: false });
        const nextManifest = {
          ...manifest,
          entryCount: built.entries.length,
          updatedAt: pinnedDeletedAt,
        };
        assertValidSchema('pack', nextManifest);
        const packPath = assertRepoPathContained(workDir, 'pack.json').realPath;
        fs.writeFileSync(packPath, serializeJsonObject(nextManifest, { schema: 'pack' }), 'utf8');
        buildPackIndexes(workDir, { write: true });
        return { packId, entryId, tombstoned: true, tombstone: tombstoneRow };
      },
    });
  }

  return Object.freeze({
    backend: 'git',
    transport,
    source: normalizedSource,
    mutationWall,
    get repoDir() {
      return getActiveRepoDir();
    },
    get mirrorDir() {
      return mirrorDir;
    },
    getHead,
    getManifest,
    getIndex,
    readEntry,
    query,
    sync,
    saveEntry,
    removeEntry,
  });
}
