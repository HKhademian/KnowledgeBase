#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { readSources } from '../src/config/registries.mjs';
import {
  HEADER_LINE_REGEX,
  HeaderValidationError,
  parseLine1Header,
} from '../src/core/header.mjs';
import { parseJsonl } from '../src/core/jsonl.mjs';
import { scanMarkdown } from '../src/core/markdown-scan.mjs';
import { isSafeSourceRef } from '../src/core/schemas.mjs';
import { collectMarkdownFiles, computeClaimScopeDigest } from '../src/pack/indexer.mjs';
import { extractLinks } from '../src/pack/links.mjs';
import { parseKbUri } from '../src/pack/uri.mjs';

const PLACEHOLDER_RE = /\b(?:draft|not yet saved|pending|tbd|to be confirmed)\b/i;

const LOCAL_TRANSPORTS = new Set(['static-fs', 'git-local']);

function compareCodeUnits(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isCompleteProvenance(provenance) {
  if (!isPlainObject(provenance)) return false;
  for (const key of ['sourceRef', 'observedAt', 'versionScope', 'sourceTrust']) {
    if (typeof provenance[key] !== 'string' || provenance[key].length === 0) {
      return false;
    }
  }
  return true;
}

function readTombstonesById(packRoot, fsImpl) {
  const byId = new Map();
  for (const rel of ['tombstones.jsonl', 'index/tombstones.jsonl']) {
    const abs = path.join(packRoot, ...rel.split('/'));
    let exists = false;
    try {
      const stat = fsImpl.lstatSync(abs);
      if (stat.isFile() && !stat.isSymbolicLink()) exists = true;
    } catch {
      exists = false;
    }
    if (!exists) continue;
    try {
      const rows = parseJsonl(fsImpl.readFileSync(abs), { schema: 'tombstone' });
      for (const row of rows) {
        if (!row || typeof row.id !== 'string') continue;
        if (!byId.has(row.id)) byId.set(row.id, []);
        byId.get(row.id).push(row);
      }
    } catch {
      // Invalid tombstone manifests are handled by the indexer / prose lint.
    }
  }
  return byId;
}

function tryParseLooseHeader(text) {
  const nlIdx = text.indexOf('\n');
  const line1 = nlIdx === -1 ? text : text.slice(0, nlIdx);
  const match = HEADER_LINE_REGEX.exec(line1);
  if (!match) return null;
  try {
    const parsed = JSON.parse(match[1]);
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

export function lintPack(root, opts = {}) {
  const fsImpl = opts.fs ?? fs;
  const packRoot = path.resolve(root);
  const findings = [];
  const mdFiles = collectMarkdownFiles(packRoot, { fs: fsImpl });
  const tombstonesById = readTombstonesById(packRoot, fsImpl);
  const activeById = new Map();

  for (const relPath of mdFiles) {
    const absPath = path.join(packRoot, ...relPath.split('/'));
    const fileBuf = fsImpl.readFileSync(absPath);
    const text = fileBuf.toString('utf8');
    const lfIdx = fileBuf.indexOf(0x0a);
    const bodyBytes = lfIdx === -1 ? Buffer.alloc(0) : fileBuf.subarray(lfIdx + 1);

    let header;
    try {
      ({ header } = parseLine1Header(fileBuf));
    } catch (err) {
      const looseHeader = tryParseLooseHeader(text);
      const sourceRef = looseHeader?.provenance?.sourceRef;
      if (typeof sourceRef === 'string' && !isSafeSourceRef(sourceRef)) {
        findings.push({
          file: relPath,
          line: 1,
          ruleId: 'R5',
          code: 'KB_PROVENANCE_SCHEMA_INVALID',
        });
      } else if (err instanceof HeaderValidationError && err.code === 'KB_EVIDENCE_TIER_INVALID') {
        findings.push({
          file: relPath,
          line: 1,
          ruleId: 'R1',
          code: 'KB_EVIDENCE_TIER_INVALID',
        });
      } else if (
        err instanceof HeaderValidationError &&
        err.code === 'KB_PROVENANCE_SCHEMA_INVALID'
      ) {
        findings.push({
          file: relPath,
          line: 1,
          ruleId: 'R1',
          code: 'KB_PROVENANCE_SCHEMA_INVALID',
        });
      } else {
        findings.push({
          file: relPath,
          line: 1,
          ruleId: 'R1',
          code: err?.code ?? 'KB_HEADER_INVALID',
        });
      }
      continue;
    }

    // R5 defensive check (never echoes the rejected value).
    if (
      isPlainObject(header.provenance) &&
      typeof header.provenance.sourceRef === 'string' &&
      !isSafeSourceRef(header.provenance.sourceRef)
    ) {
      findings.push({
        file: relPath,
        line: 1,
        ruleId: 'R5',
        code: 'KB_PROVENANCE_SCHEMA_INVALID',
      });
    }

    // R3: claim-scope digest check for the sha256 form of versionScope.
    if (
      isPlainObject(header.provenance) &&
      typeof header.provenance.versionScope === 'string' &&
      header.provenance.versionScope.startsWith('sha256:')
    ) {
      const expectedHex = header.provenance.versionScope.slice('sha256:'.length);
      const actualHex = computeClaimScopeDigest(header, bodyBytes);
      if (expectedHex !== actualHex) {
        findings.push({
          file: relPath,
          line: 1,
          ruleId: 'R3',
          code: 'KB_VERSION_SCOPE_MISMATCH',
        });
      }
    }

    // R1, R2, R4 apply only to active entries (draft, deprecated, and status-less are exempt).
    if (header.status !== 'active') {
      continue;
    }

    if (typeof header.evidenceTier !== 'string' || header.evidenceTier.length === 0) {
      findings.push({
        file: relPath,
        line: 1,
        ruleId: 'R1',
        code: 'KB_EVIDENCE_TIER_MISSING',
      });
    }

    if (!isCompleteProvenance(header.provenance)) {
      findings.push({
        file: relPath,
        line: 1,
        ruleId: 'R1',
        code: 'KB_PROVENANCE_REQUIRED',
      });
    }

    const scan = scanMarkdown(text);
    for (const bodyLine of scan.bodyLines) {
      if (PLACEHOLDER_RE.test(bodyLine.text)) {
        findings.push({
          file: relPath,
          line: bodyLine.line,
          ruleId: 'R2',
          code: 'KB_STALE_PLACEHOLDER',
        });
      }
    }

    if (!activeById.has(header.id)) {
      activeById.set(header.id, []);
    }
    activeById.get(header.id).push({ file: relPath, header, text });
  }

  // R4a: same id active in multiple files with different evidenceTier values.
  for (const records of activeById.values()) {
    if (records.length < 2) continue;
    const tiers = new Set(records.map((rec) => rec.header.evidenceTier ?? ''));
    if (tiers.size > 1) {
      for (const rec of records) {
        findings.push({
          file: rec.file,
          line: 1,
          ruleId: 'R4',
          code: 'KB_SUPERSEDES_CONFLICT',
        });
      }
    }
  }

  // R4b: unresolved supersession targets (via the shared link extractor covering both forms).
  for (const records of activeById.values()) {
    for (const rec of records) {
      const extracted = extractLinks(rec.text, { header: rec.header });
      for (const link of extracted.links) {
        if (link.rel !== 'supersedes') continue;
        let parsed;
        try {
          parsed = parseKbUri(link.to);
        } catch {
          continue;
        }
        if (parsed.entityType !== 'entry') continue;
        const targetId = parsed.entityId;
        if (!activeById.has(targetId)) continue;
        const targetTombstones = tombstonesById.get(targetId) ?? [];
        const replaced = targetTombstones.some((ts) => ts.replacedBy === rec.header.id);
        if (!replaced) {
          findings.push({
            file: rec.file,
            line: link.line,
            ruleId: 'R4',
            code: 'KB_PROVENANCE_UNRESOLVED_SUPERSEDES',
          });
        }
      }
    }
  }

  findings.sort(
    (a, b) =>
      compareCodeUnits(a.file, b.file) ||
      a.line - b.line ||
      compareCodeUnits(a.ruleId, b.ruleId) ||
      compareCodeUnits(a.code, b.code)
  );

  return {
    ok: findings.length === 0,
    packRoot,
    findings,
  };
}

function sourceUriToLocalPath(uri) {
  if (typeof uri !== 'string' || uri.length === 0) return null;
  if (uri.startsWith('file://')) {
    try {
      return fileURLToPath(uri);
    } catch {
      return null;
    }
  }
  return path.resolve(uri);
}

function parseArgs(argv) {
  const args = { dirs: [], instance: null, json: false, help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--dir') {
      if (i + 1 >= argv.length) throw new Error('--dir requires a path argument');
      args.dirs.push(argv[i + 1]);
      i += 1;
    } else if (token === '--instance') {
      if (i + 1 >= argv.length) throw new Error('--instance requires a slug argument');
      args.instance = argv[i + 1];
      i += 1;
    } else if (token === '--json') {
      args.json = true;
    } else if (token === '--help' || token === '-h') {
      args.help = true;
    } else {
      throw new Error(`Unknown argument: ${token}`);
    }
  }
  return args;
}

function emitTargetError(code, message, json) {
  if (json) {
    console.log(
      JSON.stringify(
        {
          ok: false,
          packs: [],
          error: { code, message },
          findings: [],
        },
        null,
        2
      )
    );
  } else {
    console.error(`check-stale-claims: ${code}: ${message}`);
  }
}

function runCli(argv = process.argv.slice(2)) {
  let args;
  try {
    args = parseArgs(argv);
  } catch (err) {
    emitTargetError('KB_STALE_CLAIMS_USAGE', err.message, argv.includes('--json'));
    return 2;
  }

  if (args.help) {
    console.log(
      'Usage: node scripts/check-stale-claims.mjs [--dir <packRoot>]... [--instance <slug>] [--json]'
    );
    return 0;
  }

  let targets;
  if (args.dirs.length > 0) {
    targets = args.dirs.map((dir) => path.resolve(dir));
  } else {
    const instance = args.instance ?? process.env.KB_INSTANCE ?? 'default';
    let sources;
    try {
      sources = readSources({ instance, env: process.env });
    } catch (err) {
      emitTargetError('KB_STALE_CLAIMS_NO_TARGETS', err.message, args.json);
      return 2;
    }
    targets = sources
      .filter((src) => src && src.enabled !== false && LOCAL_TRANSPORTS.has(src.transport))
      .map((src) => sourceUriToLocalPath(src.uri))
      .filter((p) => typeof p === 'string' && p.length > 0);
    if (targets.length === 0) {
      emitTargetError(
        'KB_STALE_CLAIMS_NO_TARGETS',
        `No enabled local sources found for instance '${instance}'`,
        args.json
      );
      return 2;
    }
  }

  const allFindings = [];
  for (const target of targets) {
    let stat;
    try {
      stat = fs.lstatSync(target);
    } catch {
      emitTargetError(
        'KB_STALE_CLAIMS_NO_TARGETS',
        `Target directory does not exist: ${target}`,
        args.json
      );
      return 2;
    }
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      emitTargetError(
        'KB_STALE_CLAIMS_NO_TARGETS',
        `Target path is not a regular directory: ${target}`,
        args.json
      );
      return 2;
    }

    let result;
    try {
      result = lintPack(target);
    } catch (err) {
      emitTargetError(err?.code ?? 'KB_STALE_CLAIMS_ERROR', err.message, args.json);
      return 2;
    }

    for (const finding of result.findings) {
      allFindings.push({
        file: finding.file,
        line: finding.line,
        ruleId: finding.ruleId,
        code: finding.code,
      });
    }
  }

  const output = {
    ok: allFindings.length === 0,
    packs: targets,
    findings: allFindings,
  };

  if (args.json) {
    console.log(JSON.stringify(output, null, 2));
  } else if (output.ok) {
    console.log(`check-stale-claims: OK (${targets.length} pack(s), 0 findings)`);
  } else {
    console.error(
      `check-stale-claims: FAILED (${targets.length} pack(s), ${allFindings.length} finding(s))`
    );
    for (const f of allFindings) {
      console.error(`  [${f.ruleId} ${f.code}] ${f.file}:${f.line}`);
    }
  }

  return output.ok ? 0 : 1;
}

const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  process.exit(runCli());
}
