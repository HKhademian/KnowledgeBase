import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { canonicalizeKbHome, resolveKbHome } from '../core/constants.mjs';
import { assertUtf8LfNoBom, parseJsonl } from '../core/jsonl.mjs';
import {
  BACKEND_TRANSPORT_MAP,
  BOOTSTRAP_MANIFEST_SCHEMA,
  BOOTSTRAP_OPERATIONS,
  TITLE_MAX_LENGTH,
  TRUST_TIERS,
  validateSchema,
} from '../core/schemas.mjs';
import {
  PINNED_RELEASE_PUBKEYS,
  canonicalManifestPayload,
  verifyDetachedEd25519,
} from '../updater/ed25519-updater.mjs';

export { BOOTSTRAP_MANIFEST_SCHEMA, BOOTSTRAP_OPERATIONS };

export const ALLOWLISTED_HOME_HARNESS_PATHS = Object.freeze([
  '.claude.json',
  '.claude/settings.json',
  '.codex/config.toml',
  '.cursor/mcp.json',
  '.gemini/settings.json',
  '.vscode/mcp.json',
]);

export const ALLOWLISTED_WORKSPACE_HARNESS_PATHS = Object.freeze([
  '.vscode/mcp.json',
  '.cursor/mcp.json',
  '.mcp.json',
  '.claude/settings.json',
  '.codex/config.toml',
  '.gemini/settings.json',
]);

export class BootstrapManifestError extends Error {
  constructor(message, { code = 'KB_BOOTSTRAP_ERROR', details = undefined, cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'BootstrapManifestError';
    this.code = code;
    if (details !== undefined) {
      this.details = details;
    }
  }
}

function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function assertNoSymlinksUnderBase(baseDir, resolvedTarget, rawLabel) {
  const resolvedBase = path.resolve(baseDir);
  const rel = path.relative(resolvedBase, resolvedTarget);
  if (rel === '' || rel.startsWith('..') || path.isAbsolute(rel)) {
    return;
  }
  const segments = rel.split(path.sep).filter((s) => s.length > 0);
  let cursor = resolvedBase;
  for (const seg of segments) {
    cursor = path.join(cursor, seg);
    let stat;
    try {
      stat = fs.lstatSync(cursor);
    } catch (err) {
      if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
        break;
      }
      throw new BootstrapManifestError(`Unable to inspect bootstrap path '${rawLabel}': ${err?.message ?? err}`, {
        code: 'KB_BOOTSTRAP_PATH_NOT_ALLOWED',
        cause: err,
      });
    }
    if (stat.isSymbolicLink()) {
      throw new BootstrapManifestError(`Symbolic link rejected in bootstrap path: ${rawLabel}`, {
        code: 'KB_BOOTSTRAP_PATH_NOT_ALLOWED',
      });
    }
  }
}

function canonicalizeCandidatePath(rawPath, baseDirs = []) {
  const resolved = path.resolve(rawPath);
  for (const baseDir of baseDirs) {
    if (typeof baseDir === 'string' && baseDir.length > 0) {
      assertNoSymlinksUnderBase(baseDir, resolved, rawPath);
    }
  }

  let current = resolved;
  const tail = [];

  for (;;) {
    try {
      const stat = fs.lstatSync(current);
      if (stat.isSymbolicLink()) {
        throw new BootstrapManifestError(`Symbolic link rejected in bootstrap path: ${rawPath}`, {
          code: 'KB_BOOTSTRAP_PATH_NOT_ALLOWED',
        });
      }
      const real = fs.realpathSync(current);
      return tail.length === 0 ? real : path.join(real, ...tail.reverse());
    } catch (err) {
      if (err instanceof BootstrapManifestError) throw err;
      if (!err || (err.code !== 'ENOENT' && err.code !== 'ENOTDIR')) {
        throw new BootstrapManifestError(`Unable to inspect bootstrap path '${rawPath}': ${err?.message ?? err}`, {
          code: 'KB_BOOTSTRAP_PATH_NOT_ALLOWED',
          cause: err,
        });
      }
      const parent = path.dirname(current);
      if (parent === current) {
        return resolved;
      }
      tail.push(path.basename(current));
      current = parent;
    }
  }
}

function isWithinDirectory(baseDir, candidatePath) {
  const rel = path.relative(baseDir, candidatePath);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function buildAllowlistedHarnessPaths(opts = {}) {
  const allowed = new Set();
  const baseHome = opts.homedir ? path.resolve(opts.homedir) : os.homedir();
  const canonicalHome = canonicalizeCandidatePath(baseHome);

  for (const rel of ALLOWLISTED_HOME_HARNESS_PATHS) {
    allowed.add(path.resolve(canonicalHome, ...rel.split('/')));
  }

  if (typeof opts.workspaceDir === 'string' && opts.workspaceDir.trim().length > 0) {
    const canonicalWs = canonicalizeCandidatePath(opts.workspaceDir);
    for (const rel of ALLOWLISTED_WORKSPACE_HARNESS_PATHS) {
      allowed.add(path.resolve(canonicalWs, ...rel.split('/')));
    }
  }

  if (Array.isArray(opts.allowedHarnessPaths)) {
    for (const raw of opts.allowedHarnessPaths) {
      if (typeof raw === 'string' && raw.trim().length > 0 && !raw.includes('\0')) {
        allowed.add(canonicalizeCandidatePath(raw));
      }
    }
  }

  return allowed;
}

export function assertBootstrapPathAllowed(candidatePath, opts = {}) {
  if (typeof candidatePath !== 'string' || candidatePath.trim().length === 0 || candidatePath.includes('\0')) {
    throw new BootstrapManifestError('Bootstrap path must be a non-empty string without null bytes', {
      code: 'KB_BOOTSTRAP_PATH_NOT_ALLOWED',
    });
  }
  if (/[\r\n]/.test(candidatePath)) {
    throw new BootstrapManifestError('Bootstrap path must not contain line breaks', {
      code: 'KB_BOOTSTRAP_PATH_NOT_ALLOWED',
    });
  }

  const normalizedSegments = candidatePath.replace(/\\/g, '/').split('/');
  if (normalizedSegments.includes('..')) {
    throw new BootstrapManifestError(`Path traversal segment '..' rejected: '${candidatePath}'`, {
      code: 'KB_BOOTSTRAP_PATH_NOT_ALLOWED',
    });
  }

  const kbHome = resolveKbHome(opts);
  const canonicalKbHome = canonicalizeKbHome({ ...opts, home: kbHome });
  const baseHome = opts.homedir ? path.resolve(opts.homedir) : os.homedir();
  const symlinkBases = [kbHome, canonicalKbHome, baseHome];
  if (typeof opts.workspaceDir === 'string' && opts.workspaceDir.trim().length > 0) {
    symlinkBases.push(path.resolve(opts.workspaceDir));
  }
  if (opts.allowPackDirs === true && Array.isArray(opts.allowedPackDirs)) {
    for (const rawDir of opts.allowedPackDirs) {
      if (typeof rawDir === 'string' && rawDir.trim().length > 0) {
        symlinkBases.push(path.resolve(rawDir));
      }
    }
  }

  const resolvedInput = path.isAbsolute(candidatePath)
    ? candidatePath
    : path.resolve(kbHome, candidatePath);
  const canonicalTarget = canonicalizeCandidatePath(resolvedInput, symlinkBases);

  if (isWithinDirectory(canonicalKbHome, canonicalTarget)) {
    return canonicalTarget;
  }

  if (opts.allowHarnessPaths !== false) {
    const allowedHarness = buildAllowlistedHarnessPaths(opts);
    if (allowedHarness.has(canonicalTarget)) {
      return canonicalTarget;
    }
  }

  if (opts.allowPackDirs === true && Array.isArray(opts.allowedPackDirs)) {
    for (const rawDir of opts.allowedPackDirs) {
      if (typeof rawDir !== 'string' || rawDir.trim().length === 0) continue;
      const canonicalAllowedDir = canonicalizeCandidatePath(rawDir);
      if (isWithinDirectory(canonicalAllowedDir, canonicalTarget)) {
        return canonicalTarget;
      }
    }
  }

  throw new BootstrapManifestError(
    `Bootstrap path '${candidatePath}' resolves outside <kbHome> and allowlisted harness config locations`,
    { code: 'KB_BOOTSTRAP_PATH_NOT_ALLOWED' }
  );
}

export function parseBootstrapManifest(rawInput) {
  let manifest;
  if (Buffer.isBuffer(rawInput) || typeof rawInput === 'string') {
    let text;
    try {
      text = assertUtf8LfNoBom(rawInput);
    } catch (err) {
      throw new BootstrapManifestError(`Invalid bootstrap manifest encoding: ${err.message}`, {
        code: 'KB_BOOTSTRAP_SCHEMA_INVALID',
        cause: err,
      });
    }
    let rows;
    try {
      rows = parseJsonl(text);
    } catch (err) {
      throw new BootstrapManifestError(`Malformed bootstrap.jsonl: ${err.message}`, {
        code: 'KB_BOOTSTRAP_SCHEMA_INVALID',
        cause: err,
      });
    }
    if (rows.length !== 1) {
      throw new BootstrapManifestError(
        `bootstrap.jsonl must contain exactly 1 manifest row (got ${rows.length})`,
        { code: 'KB_BOOTSTRAP_SCHEMA_INVALID' }
      );
    }
    manifest = rows[0];
  } else if (isPlainObject(rawInput)) {
    manifest = rawInput;
  } else {
    throw new BootstrapManifestError('Bootstrap manifest must be a JSONL string, Buffer, or plain object', {
      code: 'KB_BOOTSTRAP_SCHEMA_INVALID',
    });
  }

  if (!isPlainObject(manifest)) {
    throw new BootstrapManifestError('Bootstrap manifest root must be a plain object', {
      code: 'KB_BOOTSTRAP_SCHEMA_INVALID',
    });
  }

  if (typeof manifest.title === 'string' && manifest.title.length > TITLE_MAX_LENGTH) {
    throw new BootstrapManifestError(
      `Bootstrap manifest title exceeds ${TITLE_MAX_LENGTH} characters`,
      { code: 'KB_BOOTSTRAP_SCHEMA_INVALID' }
    );
  }

  if (Array.isArray(manifest.operations)) {
    for (let i = 0; i < manifest.operations.length; i += 1) {
      const op = manifest.operations[i];
      if (!isPlainObject(op) || !BOOTSTRAP_OPERATIONS.includes(op.op)) {
        throw new BootstrapManifestError(
          `Operation at index ${i} uses disallowed op '${String(op?.op)}' (allowed: ${BOOTSTRAP_OPERATIONS.join(', ')})`,
          { code: 'KB_BOOTSTRAP_SCHEMA_INVALID' }
        );
      }
      if (op.op === 'register_source') {
        const allowedTransports = BACKEND_TRANSPORT_MAP[op.backend];
        if (!allowedTransports || !allowedTransports.includes(op.transport)) {
          throw new BootstrapManifestError(
            `Operation ${i}: transport '${String(op.transport)}' is incompatible with backend '${String(op.backend)}'`,
            { code: 'KB_BOOTSTRAP_SCHEMA_INVALID' }
          );
        }
        if (op.transport === 'static-http' && op.mode === 'rw') {
          throw new BootstrapManifestError(
            `Operation ${i}: static-http transport does not support mode 'rw'`,
            { code: 'KB_BOOTSTRAP_SCHEMA_INVALID' }
          );
        }
      }
    }
  }

  const schemaRes = validateSchema(BOOTSTRAP_MANIFEST_SCHEMA, manifest);
  if (!schemaRes.ok) {
    const detail = schemaRes.errors.map((e) => `${e.path} ${e.message}`).join('; ');
    throw new BootstrapManifestError(`Bootstrap manifest schema validation failed: ${detail}`, {
      code: 'KB_BOOTSTRAP_SCHEMA_INVALID',
      details: schemaRes.errors,
    });
  }

  return JSON.parse(JSON.stringify(manifest));
}

export function canonicalBootstrapPayload(manifest) {
  if (!isPlainObject(manifest)) {
    throw new BootstrapManifestError('Bootstrap manifest must be a plain object', {
      code: 'KB_BOOTSTRAP_SCHEMA_INVALID',
    });
  }
  const unsigned = {};
  for (const key of Object.keys(manifest)) {
    if (key === 'signature') continue;
    unsigned[key] = manifest[key];
  }
  return canonicalManifestPayload(unsigned);
}

export function highestClaimedTrust(manifest) {
  let highestName = 'local';
  let highestRank = TRUST_TIERS.local;

  const consider = (tierName) => {
    if (typeof tierName !== 'string') return;
    const rank = TRUST_TIERS[tierName];
    if (typeof rank === 'number' && rank > highestRank) {
      highestRank = rank;
      highestName = tierName;
    }
  };

  consider(manifest.trust);
  for (const op of manifest.operations ?? []) {
    if (op.op === 'register_source') {
      consider(op.trust);
    }
  }
  return highestName;
}

export function validateBootstrapManifestPaths(manifest, opts = {}) {
  const checkedPaths = [];
  for (const op of manifest.operations) {
    if (op.op === 'register_source') {
      if (op.transport === 'static-fs' || op.transport === 'git-local') {
        checkedPaths.push(
          assertBootstrapPathAllowed(op.uri, {
            ...opts,
            allowPackDirs: true,
            allowHarnessPaths: false,
          })
        );
      }
    } else if (op.op === 'enable_pack') {
      if (op.targetDir !== undefined) {
        checkedPaths.push(
          assertBootstrapPathAllowed(op.targetDir, {
            ...opts,
            allowPackDirs: false,
            allowHarnessPaths: false,
          })
        );
      }
    } else if (op.op === 'write_harness_mcp_config') {
      checkedPaths.push(
        assertBootstrapPathAllowed(op.configPath, {
          ...opts,
          allowPackDirs: false,
          allowHarnessPaths: true,
        })
      );
    }
  }
  return checkedPaths;
}

export function verifyBootstrapManifest(rawOrManifest, opts = {}) {
  const manifest = parseBootstrapManifest(rawOrManifest);
  const checkedPaths = validateBootstrapManifestPaths(manifest, opts);
  const claimedTrust = highestClaimedTrust(manifest);
  const claimedRank = TRUST_TIERS[claimedTrust];

  const hasSignature = typeof manifest.signature === 'string' && manifest.signature.length > 0;
  let signed = false;
  let matchedKeyIndex = -1;

  if (hasSignature) {
    const payloadBuf = canonicalBootstrapPayload(manifest);
    const trustedPubkeys = opts.trustedPubkeys ?? PINNED_RELEASE_PUBKEYS;
    let verification;
    try {
      verification = verifyDetachedEd25519(payloadBuf, manifest.signature, { trustedPubkeys });
    } catch (err) {
      throw new BootstrapManifestError(
        `Bootstrap manifest Ed25519 signature verification failed: ${err.message}`,
        { code: 'KB_BOOTSTRAP_SIGNATURE_INVALID', cause: err }
      );
    }
    if (!verification.ok) {
      throw new BootstrapManifestError(
        'Bootstrap manifest Ed25519 signature does not match any pinned release key',
        { code: 'KB_BOOTSTRAP_SIGNATURE_INVALID' }
      );
    }
    signed = true;
    matchedKeyIndex = verification.matchedKeyIndex;
  } else if (claimedRank > TRUST_TIERS.team) {
    throw new BootstrapManifestError(
      `Unsigned bootstrap manifest cannot claim '${claimedTrust}' trust (maximum unsigned tier is 'team')`,
      { code: 'KB_BOOTSTRAP_SIGNATURE_INVALID' }
    );
  }

  return Object.freeze({
    ok: true,
    manifest,
    signed,
    claimedTrust,
    verifiedTrust: claimedTrust,
    matchedKeyIndex,
    checkedPaths,
  });
}

export function readBootstrapManifestFromDir(packDir) {
  const resolvedDir = path.resolve(packDir);
  const dirStat = fs.lstatSync(resolvedDir);
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new BootstrapManifestError('Pointer pack directory must be a regular directory', {
      code: 'KB_BOOTSTRAP_PATH_NOT_ALLOWED',
    });
  }
  const manifestPath = path.join(resolvedDir, 'bootstrap.jsonl');
  const fileStat = fs.lstatSync(manifestPath);
  if (fileStat.isSymbolicLink() || !fileStat.isFile()) {
    throw new BootstrapManifestError('bootstrap.jsonl must be a regular file', {
      code: 'KB_BOOTSTRAP_PATH_NOT_ALLOWED',
    });
  }
  return fs.readFileSync(manifestPath);
}
