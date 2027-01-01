import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveKbHome } from '../core/constants.mjs';
import { readSources, toggleSource, upsertSource } from '../config/registries.mjs';
import { writeMcpConfig } from './mcp-writers.mjs';
import {
  BootstrapManifestError,
  assertBootstrapPathAllowed,
  verifyBootstrapManifest,
} from './manifest.mjs';
import { materializeFromPack } from './templates.mjs';

const KB_BIN = fileURLToPath(new URL('../../bin/kb.mjs', import.meta.url));

function ensureKbHomeDirectory(kbHome) {
  try {
    const stat = fs.lstatSync(kbHome);
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      throw new BootstrapManifestError('KB home must be a regular directory', {
        code: 'KB_BOOTSTRAP_PATH_NOT_ALLOWED',
      });
    }
  } catch (err) {
    if (err instanceof BootstrapManifestError) throw err;
    if (err && err.code === 'ENOENT') {
      fs.mkdirSync(kbHome, { recursive: true, mode: 0o700 });
      if (process.platform !== 'win32') {
        fs.chmodSync(kbHome, 0o700);
      }
      return;
    }
    throw err;
  }
}

function appendAuditRows(kbHome, rows) {
  if (!Array.isArray(rows) || rows.length === 0) return;
  const auditPath = path.join(kbHome, 'audit.jsonl');
  try {
    const stat = fs.lstatSync(auditPath);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new BootstrapManifestError('audit.jsonl must be a regular file', {
        code: 'KB_BOOTSTRAP_PATH_NOT_ALLOWED',
      });
    }
  } catch (err) {
    if (err instanceof BootstrapManifestError) throw err;
    if (!err || err.code !== 'ENOENT') throw err;
  }
  const lines = `${rows.map((row) => JSON.stringify(row)).join('\n')}\n`;
  fs.appendFileSync(auditPath, lines, { encoding: 'utf8', mode: 0o600 });
  if (process.platform !== 'win32') {
    fs.chmodSync(auditPath, 0o600);
  }
}

function registerSource(op, opts) {
  if (op.transport === 'static-fs' || op.transport === 'git-local') {
    assertBootstrapPathAllowed(op.uri, {
      ...opts,
      allowPackDirs: true,
      allowHarnessPaths: false,
    });
  }
  const record = {
    id: op.id,
    backend: op.backend,
    transport: op.transport,
    uri: op.uri,
    trust: op.trust,
    mode: op.mode,
    enabled: op.enabled !== undefined ? op.enabled : true,
    ...(op.packId !== undefined ? { packId: op.packId } : {}),
    ...(op.pinnedRef !== undefined ? { pinnedRef: op.pinnedRef } : {}),
    ...(op.authRef !== undefined ? { authRef: op.authRef } : {}),
    ...(op.tags !== undefined ? { tags: op.tags } : {}),
    ...(op.label !== undefined ? { label: op.label } : {}),
    ...(op.originAllowlist !== undefined ? { originAllowlist: op.originAllowlist } : {}),
    ...(op.timeoutMs !== undefined ? { timeoutMs: op.timeoutMs } : {}),
  };
  const res = upsertSource(record, opts.homeOpts);
  return {
    op: 'register_source',
    id: res.source.id,
    created: res.created,
    trust: res.source.trust,
  };
}

function enablePack(op, opts) {
  const sources = readSources(opts.homeOpts);
  const match = sources.find(
    (s) => s.id === (op.sourceId ?? op.packId) || s.packId === op.packId
  );
  let toggled = false;
  if (match && match.enabled === false) {
    toggleSource(match.id, true, opts.homeOpts);
    toggled = true;
  }

  let materialized = null;
  if (op.materializeInstructions === true || op.targetDir !== undefined) {
    const targetDir = op.targetDir !== undefined
      ? assertBootstrapPathAllowed(op.targetDir, {
          ...opts,
          allowPackDirs: false,
          allowHarnessPaths: false,
        })
      : assertBootstrapPathAllowed(opts.kbHome, {
          ...opts,
          allowPackDirs: false,
          allowHarnessPaths: false,
        });
    const packDir =
      opts.docsPackDir ??
      (match && match.transport === 'static-fs' ? match.uri : undefined);
    if (!packDir) {
      throw new BootstrapManifestError(
        `Cannot materialize pack '${op.packId}': no local pack directory resolved`,
        { code: 'KB_BOOTSTRAP_PACK_NOT_FOUND' }
      );
    }
    materialized = materializeFromPack(packDir, targetDir);
  }

  return {
    op: 'enable_pack',
    packId: op.packId,
    sourceId: match?.id ?? op.sourceId ?? null,
    toggled,
    materialized: materialized
      ? { targetDir: materialized.targetDir, sharedSha256: materialized.sharedSha256 }
      : null,
  };
}

async function applyHarnessMcpConfig(op, opts) {
  const safePath = assertBootstrapPathAllowed(op.configPath, {
    ...opts,
    allowPackDirs: false,
    allowHarnessPaths: true,
  });
  const instance = op.instance ?? opts.instance ?? 'default';
  const spec = {
    ...(op.serverName !== undefined ? { name: op.serverName } : {}),
    instance,
    command: opts.command ?? process.execPath,
    args: opts.mcpArgs ?? [KB_BIN, 'mcp'],
    ...(op.authRef !== undefined && op.authRef !== null ? { authRef: op.authRef } : {}),
    ...(opts.kbHome ? { env: { KB_HOME: opts.kbHome } } : {}),
  };
  const written = await writeMcpConfig(op.format, spec, { filePath: safePath });
  return {
    op: 'write_harness_mcp_config',
    format: op.format,
    filePath: written.filePath,
    sha256: written.sha256,
  };
}

export async function applyBootstrapManifest(rawOrManifest, opts = {}) {
  const kbHome = resolveKbHome(opts);
  const verifyOpts = {
    ...opts,
    home: kbHome,
  };

  // Mandatory pre-apply gate: schema, path allowlist, and pinned Ed25519 verification
  // MUST pass before any directory creation or filesystem mutation occurs.
  const verified = verifyBootstrapManifest(rawOrManifest, verifyOpts);

  ensureKbHomeDirectory(kbHome);
  const homeOpts = {
    home: kbHome,
    env: opts.env ?? process.env,
    instance: opts.instance ?? 'default',
  };
  const execOpts = {
    ...verifyOpts,
    kbHome,
    homeOpts,
  };

  const appliedOps = [];
  const audit = [];
  const nowIso = () => new Date().toISOString();

  for (const op of verified.manifest.operations) {
    let outcome;
    if (op.op === 'register_source') {
      outcome = registerSource(op, execOpts);
    } else if (op.op === 'enable_pack') {
      outcome = enablePack(op, execOpts);
    } else if (op.op === 'write_harness_mcp_config') {
      outcome = await applyHarnessMcpConfig(op, execOpts);
    } else {
      throw new BootstrapManifestError(`Unsupported bootstrap operation '${String(op.op)}'`, {
        code: 'KB_BOOTSTRAP_SCHEMA_INVALID',
      });
    }
    appliedOps.push(outcome);
    audit.push({
      ts: nowIso(),
      kind: 'bootstrap_manifest',
      op: op.op,
      signed: verified.signed,
      claimedTrust: verified.claimedTrust,
      target: outcome.filePath ?? outcome.id ?? outcome.packId ?? null,
      status: 'applied',
    });
  }

  appendAuditRows(kbHome, audit);

  return {
    ok: true,
    kbHome,
    title: verified.manifest.title,
    signed: verified.signed,
    claimedTrust: verified.claimedTrust,
    verifiedTrust: verified.verifiedTrust,
    matchedKeyIndex: verified.matchedKeyIndex,
    appliedOps,
    audit,
  };
}
