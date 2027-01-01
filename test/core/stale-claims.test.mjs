import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { serializeLine1Header } from '../../src/core/header.mjs';
import { serializeJsonl } from '../../src/core/jsonl.mjs';
import { computeClaimScopeDigest } from '../../src/pack/indexer.mjs';

const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));
const SCRIPT = path.join(REPO_ROOT, 'scripts', 'check-stale-claims.mjs');
const ISO_TS = '2026-12-30T20:00:00Z';

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-stale-claims-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function runScript(args, env = {}) {
  return spawnSync(process.execPath, [SCRIPT, ...args], {
    encoding: 'utf8',
    env: { ...process.env, ...env },
  });
}

function makeProv(overrides = {}) {
  return {
    sourceRef: 'src/core/schemas.mjs',
    observedAt: ISO_TS,
    versionScope: 'v1.0.0',
    sourceTrust: 'first-party',
    ...overrides,
  };
}

function makeHeader(id, overrides = {}) {
  return {
    id,
    title: 'Claim Entry',
    category: 'guide',
    tags: ['claim'],
    phrases: ['claim entry'],
    updatedAt: ISO_TS,
    status: 'active',
    evidenceTier: 'verified-code',
    provenance: makeProv(),
    ...overrides,
  };
}

function writePackManifest(packDir, entryCount = 1, packId = 'claim-pack') {
  fs.writeFileSync(
    path.join(packDir, 'pack.jsonl'),
    serializeJsonl([
      {
        schemaVersion: 1,
        packId,
        title: 'Claim Pack',
        version: '1.0.0',
        trust: 'team',
        entryCount,
        updatedAt: ISO_TS,
      },
    ]),
    'utf8'
  );
}

test('PA-064: registry with no enabled local sources exits 2 with KB_STALE_CLAIMS_NO_TARGETS; --dir clean pack exits 0', () => {
  withTempDir((tmp) => {
    const emptyHome = path.join(tmp, 'kb-home');
    fs.mkdirSync(emptyHome, { recursive: true });

    const emptyRes = runScript(['--json'], { KB_HOME: emptyHome });
    assert.equal(emptyRes.status, 2);
    const emptyJson = JSON.parse(emptyRes.stdout);
    assert.equal(emptyJson.ok, false);
    assert.equal(emptyJson.error.code, 'KB_STALE_CLAIMS_NO_TARGETS');

    // Clean run-time pack scanned with --dir
    const packDir = path.join(tmp, 'pack');
    fs.mkdirSync(packDir, { recursive: true });
    writePackManifest(packDir, 1);
    const body = '# Clean\n\nThis behavior is likely deterministic.\n\n```md\nTBD pending draft\n```\n';
    const baseHeader = makeHeader('claim-pack/clean');
    const provNoScope = { ...baseHeader.provenance };
    delete provNoScope.versionScope;
    const digest = computeClaimScopeDigest({ ...baseHeader, provenance: provNoScope }, body);
    const header = {
      ...baseHeader,
      provenance: { ...baseHeader.provenance, versionScope: `sha256:${digest}` },
    };
    fs.writeFileSync(
      path.join(packDir, 'clean.md'),
      serializeLine1Header(header, body, { packId: 'claim-pack' }),
      'utf8'
    );

    const dirRes = runScript(['--dir', packDir, '--json']);
    assert.equal(dirRes.status, 0, dirRes.stdout + dirRes.stderr);
    const dirJson = JSON.parse(dirRes.stdout);
    assert.equal(dirJson.ok, true);
    assert.deepEqual(dirJson.findings, []);

    // Default registry scan picks up enabled static-fs source
    fs.writeFileSync(
      path.join(emptyHome, 'sources.jsonl'),
      serializeJsonl([
        {
          id: 'local-claim-pack',
          backend: 'static',
          transport: 'static-fs',
          uri: packDir,
          trust: 'team',
          mode: 'ro',
          enabled: true,
        },
      ]),
      'utf8'
    );
    const regRes = runScript(['--json'], { KB_HOME: emptyHome });
    assert.equal(regRes.status, 0, regRes.stdout + regRes.stderr);
    const regJson = JSON.parse(regRes.stdout);
    assert.equal(regJson.ok, true);
    assert.deepEqual(regJson.packs, [path.resolve(packDir)]);
  });
});

test('PA-064: R1 missing tier/provenance and R2 placeholder phrases apply to active entries and exempt drafts', () => {
  withTempDir((packDir) => {
    writePackManifest(packDir, 3);

    // Active without tier or provenance
    const missingHeader = {
      id: 'claim-pack/missing',
      title: 'Missing',
      category: 'guide',
      tags: ['x'],
      phrases: ['missing'],
      updatedAt: ISO_TS,
      status: 'active',
    };
    fs.writeFileSync(
      path.join(packDir, 'missing.md'),
      serializeLine1Header(missingHeader, '# Missing\n\nBody.\n', { packId: 'claim-pack' }),
      'utf8'
    );

    // Active with pending and not yet saved in body
    fs.writeFileSync(
      path.join(packDir, 'stale.md'),
      serializeLine1Header(
        makeHeader('claim-pack/stale'),
        '# Stale\n\nThis note is pending review.\nAlso not yet saved anywhere.\n',
        { packId: 'claim-pack' }
      ),
      'utf8'
    );

    // Draft with placeholders and missing provenance must be exempt
    const draftHeader = {
      id: 'claim-pack/draft',
      title: 'Draft',
      category: 'guide',
      tags: ['x'],
      phrases: ['draft'],
      updatedAt: ISO_TS,
      status: 'draft',
    };
    fs.writeFileSync(
      path.join(packDir, 'draft.md'),
      serializeLine1Header(draftHeader, '# Draft\n\nPending and not yet saved.\n', {
        packId: 'claim-pack',
      }),
      'utf8'
    );

    const res = runScript(['--dir', packDir, '--json']);
    assert.equal(res.status, 1);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.ok, false);
    assert.ok(parsed.findings.some((f) => f.file === 'missing.md' && f.code === 'KB_EVIDENCE_TIER_MISSING'));
    assert.ok(parsed.findings.some((f) => f.file === 'missing.md' && f.code === 'KB_PROVENANCE_REQUIRED'));
    const staleFindings = parsed.findings.filter(
      (f) => f.file === 'stale.md' && f.code === 'KB_STALE_PLACEHOLDER'
    );
    assert.equal(staleFindings.length, 2);
    assert.equal(parsed.findings.some((f) => f.file === 'draft.md'), false);
  });
});

test('PA-064: R4 detects KB_SUPERSEDES_CONFLICT and KB_PROVENANCE_UNRESOLVED_SUPERSEDES for both edges[] and supersedes[]', () => {
  // 1. Conflict: same id active in two files with different tiers
  withTempDir((packDir) => {
    writePackManifest(packDir, 2);
    fs.writeFileSync(
      path.join(packDir, 'a.md'),
      serializeLine1Header(makeHeader('claim-pack/dup', { evidenceTier: 'verified-live' }), '# A\n', {
        packId: 'claim-pack',
      }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(packDir, 'b.md'),
      serializeLine1Header(makeHeader('claim-pack/dup', { evidenceTier: 'unproven' }), '# B\n', {
        packId: 'claim-pack',
      }),
      'utf8'
    );

    const res = runScript(['--dir', packDir, '--json']);
    assert.equal(res.status, 1);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.findings.some((f) => f.code === 'KB_SUPERSEDES_CONFLICT'));
  });

  // 2. Unresolved supersedes via edges[] relation
  withTempDir((packDir) => {
    writePackManifest(packDir, 2);
    fs.writeFileSync(
      path.join(packDir, 'old.md'),
      serializeLine1Header(makeHeader('claim-pack/old'), '# Old\n', { packId: 'claim-pack' }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(packDir, 'new.md'),
      serializeLine1Header(
        makeHeader('claim-pack/new', {
          edges: [{ rel: 'supersedes', target: 'kb://entry/claim-pack/old' }],
        }),
        '# New\n',
        { packId: 'claim-pack' }
      ),
      'utf8'
    );

    const failRes = runScript(['--dir', packDir, '--json']);
    assert.equal(failRes.status, 1);
    assert.ok(
      JSON.parse(failRes.stdout).findings.some(
        (f) => f.file === 'new.md' && f.code === 'KB_PROVENANCE_UNRESOLVED_SUPERSEDES'
      )
    );

    // Tombstone whose replacedBy names the superseding entry passes
    fs.writeFileSync(
      path.join(packDir, 'tombstones.jsonl'),
      serializeJsonl([
        {
          id: 'claim-pack/old',
          reasonCode: 'superseded',
          deletedAt: ISO_TS,
          emitterPackId: 'claim-pack',
          replacedBy: 'claim-pack/new',
          targetTrust: 'team',
        },
      ]),
      'utf8'
    );
    const passRes = runScript(['--dir', packDir, '--json']);
    assert.equal(passRes.status, 0, passRes.stdout + passRes.stderr);
  });

  // 3. Unresolved supersedes via shorthand array
  withTempDir((packDir) => {
    writePackManifest(packDir, 2);
    fs.writeFileSync(
      path.join(packDir, 'old.md'),
      serializeLine1Header(makeHeader('claim-pack/old'), '# Old\n', { packId: 'claim-pack' }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(packDir, 'new.md'),
      serializeLine1Header(
        makeHeader('claim-pack/new', {
          supersedes: ['kb://entry/claim-pack/old'],
        }),
        '# New\n',
        { packId: 'claim-pack' }
      ),
      'utf8'
    );

    const failRes = runScript(['--dir', packDir, '--json']);
    assert.equal(failRes.status, 1);
    assert.ok(
      JSON.parse(failRes.stdout).findings.some(
        (f) => f.file === 'new.md' && f.code === 'KB_PROVENANCE_UNRESOLVED_SUPERSEDES'
      )
    );
  });
});

test('PA-064: R3 detects mismatched sha256 versionScope and R5 rejects secret-shaped sourceRef without echo', () => {
  withTempDir((packDir) => {
    writePackManifest(packDir, 2);

    const secretRef = ['gh', 'p_'].join('') + 'SENTINEL_STALE_CLAIMS_9988776655443322';
    const secretHeader = makeHeader('claim-pack/secret', {
      provenance: makeProv({ sourceRef: secretRef }),
    });
    fs.writeFileSync(
      path.join(packDir, 'secret.md'),
      `<!-- kb: ${JSON.stringify(secretHeader)} -->\n# Secret\n`,
      'utf8'
    );

    const badScopeHeader = makeHeader('claim-pack/bad-scope', {
      provenance: makeProv({ versionScope: `sha256:${'f'.repeat(64)}` }),
    });
    fs.writeFileSync(
      path.join(packDir, 'bad-scope.md'),
      serializeLine1Header(badScopeHeader, '# Bad Scope\n', { packId: 'claim-pack' }),
      'utf8'
    );

    const res = runScript(['--dir', packDir, '--json']);
    assert.equal(res.status, 1);
    assert.equal(res.stdout.includes('SENTINEL_STALE_CLAIMS'), false);
    assert.equal(res.stderr.includes('SENTINEL_STALE_CLAIMS'), false);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.findings.some((f) => f.file === 'secret.md' && f.ruleId === 'R5'));
    assert.ok(
      parsed.findings.some(
        (f) => f.file === 'bad-scope.md' && f.code === 'KB_VERSION_SCOPE_MISMATCH'
      )
    );
  });
});
