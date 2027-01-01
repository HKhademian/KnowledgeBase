import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { assertUtf8LfNoBom, parseJsonl } from '../core/jsonl.mjs';

export const SHARED_INSTRUCTION_FILES = Object.freeze(['AGENTS.md', 'CLAUDE.md', 'GEMINI.md']);
export const INDIVIDUAL_INSTRUCTION_FILES = Object.freeze(['LOCKS.md', 'SKILL.md']);
export const ALL_INSTRUCTION_FILES = Object.freeze([
  ...SHARED_INSTRUCTION_FILES,
  ...INDIVIDUAL_INSTRUCTION_FILES,
]);

export const PACK_INSTRUCTION_IDS = Object.freeze({
  'AGENTS.md': 'kb-docs/agent-instructions',
  'CLAUDE.md': 'kb-docs/agent-instructions',
  'GEMINI.md': 'kb-docs/agent-instructions',
  'LOCKS.md': 'kb-docs/locks',
  'SKILL.md': 'kb-docs/skill',
});

export const DEFAULT_DOCS_PACK_FIXTURE = fileURLToPath(
  new URL('../../test/fixtures/kb-docs-pack', import.meta.url)
);

export class TemplateError extends Error {
  constructor(message, { code = 'KB_TEMPLATE_ERROR', missingEntryIds = undefined, cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'TemplateError';
    this.code = code;
    if (missingEntryIds !== undefined) {
      this.missingEntryIds = missingEntryIds;
    }
  }
}

export function computeContentSha256(content) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function isContainedInRoot(canonicalRoot, candidateRealPath) {
  if (candidateRealPath === canonicalRoot) return true;
  const prefix = canonicalRoot.endsWith(path.sep) ? canonicalRoot : `${canonicalRoot}${path.sep}`;
  return candidateRealPath.startsWith(prefix);
}

function assertPackDirectory(packDir) {
  if (typeof packDir !== 'string' || packDir.trim().length === 0 || packDir.includes('\0')) {
    throw new TemplateError('packDir must be a non-empty path without null bytes', {
      code: 'KB_PACK_INVALID_DIR',
    });
  }
  const resolved = path.resolve(packDir);
  let stat;
  try {
    stat = fs.lstatSync(resolved);
  } catch (err) {
    throw new TemplateError(`Docs pack directory not found: ${resolved}`, {
      code: 'KB_PACK_NOT_FOUND',
      cause: err,
    });
  }
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new TemplateError(`Docs pack path must be a regular directory: ${resolved}`, {
      code: 'KB_PACK_SYMLINK_FORBIDDEN',
    });
  }
  return fs.realpathSync(resolved);
}

export function resolveDocsPackDir(opts = {}) {
  if (typeof opts.packDir === 'string' && opts.packDir.trim().length > 0) {
    return path.resolve(opts.packDir);
  }
  if (typeof opts.docsPackDir === 'string' && opts.docsPackDir.trim().length > 0) {
    return path.resolve(opts.docsPackDir);
  }
  return DEFAULT_DOCS_PACK_FIXTURE;
}

export function loadPackInstructions(packDir) {
  const canonicalPack = assertPackDirectory(packDir);
  const indexPath = path.join(canonicalPack, 'index', 'entries.jsonl');

  let indexStat;
  try {
    indexStat = fs.lstatSync(indexPath);
  } catch (err) {
    throw new TemplateError(`Docs pack is missing index/entries.jsonl: ${canonicalPack}`, {
      code: 'KB_PACK_INDEX_MISSING',
      cause: err,
    });
  }
  if (indexStat.isSymbolicLink() || !indexStat.isFile()) {
    throw new TemplateError('Docs pack index/entries.jsonl must be a regular file', {
      code: 'KB_PACK_SYMLINK_FORBIDDEN',
    });
  }
  const realIndex = fs.realpathSync(indexPath);
  if (!isContainedInRoot(canonicalPack, realIndex)) {
    throw new TemplateError('Docs pack index/entries.jsonl escapes pack root', {
      code: 'KB_PACK_CONTAINMENT_ERROR',
    });
  }

  const indexBuf = fs.readFileSync(realIndex);
  const entries = parseJsonl(indexBuf, { schema: 'indexEntry' });
  const byId = new Map();
  for (const row of entries) {
    byId.set(row.id, row);
  }

  const requiredIds = [...new Set(Object.values(PACK_INSTRUCTION_IDS))];
  const missingEntryIds = requiredIds.filter((id) => !byId.has(id));
  if (missingEntryIds.length > 0) {
    throw new TemplateError(
      `Docs pack '${canonicalPack}' is missing required instruction entry IDs: ${missingEntryIds.join(', ')}`,
      { code: 'KB_PACK_ENTRY_MISSING', missingEntryIds }
    );
  }

  const entryBytesById = new Map();
  const entryShaById = new Map();

  for (const entryId of requiredIds) {
    const row = byId.get(entryId);
    const entryPath = path.join(canonicalPack, ...row.path.split('/'));
    let entryStat;
    try {
      entryStat = fs.lstatSync(entryPath);
    } catch (err) {
      throw new TemplateError(`Pack entry '${entryId}' file missing at '${row.path}'`, {
        code: 'KB_PACK_ENTRY_MISSING',
        missingEntryIds: [entryId],
        cause: err,
      });
    }
    if (entryStat.isSymbolicLink() || !entryStat.isFile()) {
      throw new TemplateError(`Pack entry '${entryId}' must be a regular file`, {
        code: 'KB_PACK_SYMLINK_FORBIDDEN',
      });
    }
    const realEntry = fs.realpathSync(entryPath);
    if (!isContainedInRoot(canonicalPack, realEntry)) {
      throw new TemplateError(`Pack entry '${entryId}' escapes pack root`, {
        code: 'KB_PACK_CONTAINMENT_ERROR',
      });
    }

    const buf = fs.readFileSync(realEntry);
    assertUtf8LfNoBom(buf);
    const actualSha = computeContentSha256(buf);
    if (actualSha !== row.sha256) {
      throw new TemplateError(
        `SHA-256 mismatch for pack entry '${entryId}': index has ${row.sha256}, file has ${actualSha}`,
        { code: 'KB_PACK_HASH_MISMATCH' }
      );
    }
    entryBytesById.set(entryId, buf);
    entryShaById.set(entryId, actualSha);
  }

  const files = {};
  const hashes = {};
  for (const fileName of ALL_INSTRUCTION_FILES) {
    const entryId = PACK_INSTRUCTION_IDS[fileName];
    files[fileName] = entryBytesById.get(entryId);
    hashes[fileName] = entryShaById.get(entryId);
  }

  return Object.freeze({
    packDir: canonicalPack,
    files: Object.freeze(files),
    hashes: Object.freeze(hashes),
    sharedSha256: hashes['AGENTS.md'],
  });
}

function atomicWriteRegularFile(filePath, contentBuf, mode = 0o644) {
  const resolved = path.resolve(filePath);
  try {
    const existing = fs.lstatSync(resolved);
    if (existing.isSymbolicLink()) {
      throw new TemplateError(`Refusing to overwrite symbolic link: ${path.basename(resolved)}`, {
        code: 'KB_TEMPLATE_SYMLINK_FORBIDDEN',
      });
    }
    if (!existing.isFile()) {
      throw new TemplateError(`Target path is not a regular file: ${path.basename(resolved)}`, {
        code: 'KB_TEMPLATE_NOT_FILE',
      });
    }
  } catch (err) {
    if (err instanceof TemplateError) throw err;
    if (!err || err.code !== 'ENOENT') {
      throw new TemplateError(`Failed to inspect target file: ${err.message}`, {
        code: 'KB_TEMPLATE_IO_ERROR',
        cause: err,
      });
    }
  }

  const dir = path.dirname(resolved);
  const base = path.basename(resolved);
  const nonce = crypto.randomBytes(6).toString('hex');
  const tmpPath = path.join(dir, `.${base}.${process.pid}.${nonce}.tmp`);

  try {
    fs.writeFileSync(tmpPath, contentBuf, { mode, flag: 'wx' });
    if (process.platform !== 'win32') {
      fs.chmodSync(tmpPath, mode);
    }
    fs.renameSync(tmpPath, resolved);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // Best-effort cleanup
    }
    throw err;
  }

  return resolved;
}

export function materializeFromPack(packDir, targetDir, opts = {}) {
  if (typeof targetDir !== 'string' || targetDir.trim().length === 0 || targetDir.includes('\0')) {
    throw new TemplateError('targetDir must be a non-empty path without null bytes', {
      code: 'KB_TEMPLATE_INVALID_DIR',
    });
  }

  const resolvedDir = path.resolve(targetDir);
  try {
    const stat = fs.lstatSync(resolvedDir);
    if (stat.isSymbolicLink()) {
      throw new TemplateError('Target directory must not be a symbolic link', {
        code: 'KB_TEMPLATE_SYMLINK_FORBIDDEN',
      });
    }
    if (!stat.isDirectory()) {
      throw new TemplateError('Target path exists and is not a directory', {
        code: 'KB_TEMPLATE_NOT_DIR',
      });
    }
  } catch (err) {
    if (err instanceof TemplateError) throw err;
    if (err && err.code === 'ENOENT') {
      fs.mkdirSync(resolvedDir, { recursive: true, mode: 0o755 });
    } else {
      throw err;
    }
  }

  const loaded = loadPackInstructions(packDir);
  const mode = opts.mode ?? 0o644;
  const written = {};

  for (const fileName of ALL_INSTRUCTION_FILES) {
    const contentBuf = loaded.files[fileName];
    const filePath = path.join(resolvedDir, fileName);
    const finalPath = atomicWriteRegularFile(filePath, contentBuf, mode);
    written[fileName] = {
      path: finalPath,
      entryId: PACK_INSTRUCTION_IDS[fileName],
      sha256: loaded.hashes[fileName],
      bytes: contentBuf.byteLength,
    };
  }

  return {
    targetDir: resolvedDir,
    packDir: loaded.packDir,
    sharedSha256: loaded.sharedSha256,
    files: written,
  };
}

export function materializeInstructionFiles(targetDir, opts = {}) {
  const packDir = resolveDocsPackDir(opts);
  return materializeFromPack(packDir, targetDir, opts);
}

export function verifyInstructionParity(targetDir, opts = {}) {
  if (typeof targetDir !== 'string' || targetDir.trim().length === 0 || targetDir.includes('\0')) {
    throw new TemplateError('targetDir must be a non-empty path without null bytes', {
      code: 'KB_TEMPLATE_INVALID_DIR',
    });
  }

  const resolvedDir = path.resolve(targetDir);
  const packDir = resolveDocsPackDir(opts);

  let loaded;
  try {
    loaded = loadPackInstructions(packDir);
  } catch (err) {
    if (err instanceof TemplateError && Array.isArray(err.missingEntryIds)) {
      return {
        ok: false,
        packParity: false,
        targetDir: resolvedDir,
        packDir,
        symlinks: [],
        missing: [],
        missingEntryIds: err.missingEntryIds,
        mismatches: [],
        crlfViolations: [],
        sharedParityOk: false,
        files: {},
        expectedHashes: {},
        reason: `pack_entries_missing:${err.missingEntryIds.join(',')}`,
      };
    }
    throw err;
  }

  const symlinks = [];
  const missing = [];
  const mismatches = [];
  const crlfViolations = [];
  const files = {};

  let dirStat;
  try {
    dirStat = fs.lstatSync(resolvedDir);
  } catch {
    return {
      ok: false,
      packParity: false,
      targetDir: resolvedDir,
      packDir: loaded.packDir,
      symlinks,
      missing: [...ALL_INSTRUCTION_FILES],
      missingEntryIds: [],
      mismatches: [],
      crlfViolations: [],
      sharedParityOk: false,
      files,
      expectedHashes: loaded.hashes,
      reason: 'target_dir_missing',
    };
  }

  if (dirStat.isSymbolicLink()) {
    symlinks.push('.');
    return {
      ok: false,
      packParity: false,
      targetDir: resolvedDir,
      packDir: loaded.packDir,
      symlinks,
      missing: [],
      missingEntryIds: [],
      mismatches: [],
      crlfViolations: [],
      sharedParityOk: false,
      files,
      expectedHashes: loaded.hashes,
      reason: 'target_dir_symlink',
    };
  }

  if (!dirStat.isDirectory()) {
    return {
      ok: false,
      packParity: false,
      targetDir: resolvedDir,
      packDir: loaded.packDir,
      symlinks,
      missing: [...ALL_INSTRUCTION_FILES],
      missingEntryIds: [],
      mismatches: [],
      crlfViolations: [],
      sharedParityOk: false,
      files,
      expectedHashes: loaded.hashes,
      reason: 'target_dir_not_directory',
    };
  }

  for (const fileName of ALL_INSTRUCTION_FILES) {
    const filePath = path.resolve(resolvedDir, fileName);
    let stat;
    try {
      stat = fs.lstatSync(filePath);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        missing.push(fileName);
        files[fileName] = { exists: false, symlink: false, sha256: null, matchesPack: false };
        continue;
      }
      throw err;
    }

    if (stat.isSymbolicLink()) {
      symlinks.push(fileName);
      files[fileName] = { exists: true, symlink: true, sha256: null, matchesPack: false };
      continue;
    }

    if (!stat.isFile()) {
      mismatches.push({
        file: fileName,
        reason: 'not_regular_file',
        expected: loaded.hashes[fileName],
        actual: null,
      });
      files[fileName] = { exists: true, symlink: false, sha256: null, matchesPack: false };
      continue;
    }

    const buf = fs.readFileSync(filePath);
    const hasBom =
      buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf;
    const text = buf.toString('utf8');
    if (hasBom || text.includes('\r')) {
      crlfViolations.push(fileName);
    }

    const actualSha = computeContentSha256(buf);
    const expectedSha = loaded.hashes[fileName];
    const matchesPack =
      actualSha === expectedSha &&
      buf.equals(loaded.files[fileName]) &&
      !hasBom &&
      !text.includes('\r');

    if (actualSha !== expectedSha) {
      mismatches.push({
        file: fileName,
        entryId: PACK_INSTRUCTION_IDS[fileName],
        reason: 'sha256_mismatch',
        expected: expectedSha,
        actual: actualSha,
      });
    }

    files[fileName] = {
      exists: true,
      symlink: false,
      entryId: PACK_INSTRUCTION_IDS[fileName],
      sha256: actualSha,
      expectedSha256: expectedSha,
      matchesPack,
    };
  }

  const sharedHashes = SHARED_INSTRUCTION_FILES.map((f) => files[f]?.sha256).filter(Boolean);
  const sharedParityOk =
    sharedHashes.length === SHARED_INSTRUCTION_FILES.length &&
    new Set(sharedHashes).size === 1 &&
    sharedHashes[0] === loaded.sharedSha256;

  const ok =
    symlinks.length === 0 &&
    missing.length === 0 &&
    mismatches.length === 0 &&
    crlfViolations.length === 0 &&
    sharedParityOk;

  return {
    ok,
    packParity: ok,
    targetDir: resolvedDir,
    packDir: loaded.packDir,
    symlinks,
    missing,
    missingEntryIds: [],
    mismatches,
    crlfViolations,
    sharedParityOk,
    files,
    expectedHashes: loaded.hashes,
  };
}
