import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  DAEMON_CONFIG_SCHEMA,
  DAEMON_METADATA_SCHEMA,
  INDEX_ENTRY_SCHEMA,
  validateSchema,
} from '../../src/core/schemas.mjs';
import { ENTRY_DENSITY_MAX_BYTES, lintPack, runProseLint } from '../../scripts/check-prose-in-json.mjs';

const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));
const CLEAN = path.join(REPO_ROOT, 'test', 'fixtures', 'prose-lint', 'clean');
const DIRTY = path.join(REPO_ROOT, 'test', 'fixtures', 'prose-lint', 'dirty');

function copyDir(src, dst) {
  fs.mkdirSync(dst, { recursive: true });
  for (const name of fs.readdirSync(src)) {
    const s = path.join(src, name);
    const d = path.join(dst, name);
    const stat = fs.statSync(s);
    if (stat.isDirectory()) copyDir(s, d);
    else fs.copyFileSync(s, d);
  }
}

function withTempPack(fn) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-prose-'));
  try {
    const pack = path.join(root, 'pack');
    copyDir(CLEAN, pack);
    return fn(pack, root);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

test('PA-047: default prose lint passes clean fixture and rejects dirty fixture with named rules', () => {
  const clean = lintPack(CLEAN);
  assert.equal(clean.ok, true, JSON.stringify(clean.findings));
  assert.deepEqual(clean.findings, []);

  const dirty = lintPack(DIRTY);
  assert.equal(dirty.ok, false);
  const rules = new Set(dirty.findings.map((finding) => finding.rule));
  assert.equal(rules.has('prose-key'), true);
  assert.equal(rules.has('entry-density'), true);
  assert.equal(rules.has('link-density'), true);

  const defaultRun = runProseLint([], {});
  assert.equal(defaultRun.ok, true);
  assert.equal(defaultRun.packDir, CLEAN);
});

test('PA-047: lint rejects CR/LF in strings, title bounds, phrase bounds, header prose and 300 B/entry index', () => {
  withTempPack((pack) => {
    const entriesPath = path.join(pack, 'index', 'entries.jsonl');
    const rows = fs.readFileSync(entriesPath, 'utf8').trim().split('\n').map((line) => JSON.parse(line));
    rows[0].title = 'A'.repeat(121);
    fs.writeFileSync(entriesPath, `${rows.map((row) => JSON.stringify(row)).join('\n')}\n`, 'utf8');
    const res = lintPack(pack);
    assert.equal(res.findings.some((f) => f.rule === 'title-length'), true, JSON.stringify(res.findings));
  });

  withTempPack((pack) => {
    const mdPath = path.join(pack, 'entries', 'guide.md');
    const header = {
      id: 'clean-pack/guide',
      title: 'Clean Guide',
      category: 'guide',
      tags: ['clean'],
      phrases: Array.from({ length: 9 }, (_, i) => `phrase ${i}`),
      updatedAt: '2026-12-30T10:00:00Z',
    };
    fs.writeFileSync(mdPath, `<!-- kb: ${JSON.stringify(header)} -->\n# Clean Guide\n`, 'utf8');
    const res = lintPack(pack);
    assert.equal(res.findings.some((f) => f.rule === 'phrase-count'), true, JSON.stringify(res.findings));
  });

  withTempPack((pack) => {
    const entriesPath = path.join(pack, 'index', 'entries.jsonl');
    const rows = fs.readFileSync(entriesPath, 'utf8').trim().split('\n').map((line) => JSON.parse(line));
    rows[0].extraLongField = 'x'.repeat(300);
    fs.writeFileSync(entriesPath, `${rows.map((row) => JSON.stringify(row)).join('\n')}\n`, 'utf8');
    const res = lintPack(pack);
    assert.equal(res.findings.some((f) => f.rule === 'entry-density'), true, JSON.stringify(res.findings));
    assert.equal(ENTRY_DENSITY_MAX_BYTES, 250);
  });

  withTempPack((pack) => {
    const mdPath = path.join(pack, 'entries', 'guide.md');
    const header = {
      id: 'clean-pack/guide',
      title: 'Clean Guide',
      category: 'guide',
      tags: ['clean'],
      phrases: ['clean guide'],
      updatedAt: '2026-12-30T10:00:00Z',
      summary: 'prose key in header',
    };
    fs.writeFileSync(mdPath, `<!-- kb: ${JSON.stringify(header)} -->\n# Clean Guide\n`, 'utf8');
    const res = lintPack(pack);
    assert.equal(res.findings.some((f) => f.rule === 'prose-key'), true, JSON.stringify(res.findings));
  });

  withTempPack((pack) => {
    const entriesPath = path.join(pack, 'index', 'entries.jsonl');
    const rows = fs.readFileSync(entriesPath, 'utf8').trim().split('\n').map((line) => JSON.parse(line));
    rows[0].path = 'entries/guide.md\r';
    fs.writeFileSync(entriesPath, `${rows.map((row) => JSON.stringify(row)).join('\n')}\n`, 'utf8');
    const res = lintPack(pack);
    assert.ok(
      res.findings.some((f) => f.rule === 'newline-in-string' || f.rule === 'schema-invalid'),
      JSON.stringify(res.findings)
    );
  });
});

test('PA-047: daemon schemas reject prose/unknown keys and did not regress allowlists', () => {
  assert.equal(DAEMON_CONFIG_SCHEMA.additionalProperties, false);
  assert.equal(DAEMON_METADATA_SCHEMA.additionalProperties, false);
  assert.equal(INDEX_ENTRY_SCHEMA.additionalProperties, false);
  assert.equal(
    validateSchema('daemonConfig', { schemaVersion: 1, instance: 'default', description: 'prose' }).ok,
    false
  );
  assert.equal(
    validateSchema('daemonMetadata', {
      schemaVersion: 1,
      instance: 'default',
      pid: 1,
      startedAt: '2026-12-30T10:00:00Z',
      updatedAt: '2026-12-30T10:00:00Z',
      idleTimeoutMs: 3600000,
      lastActivityAt: '2026-12-30T10:00:00Z',
      expiresAt: null,
      summary: 'prose',
    }).ok,
    false
  );
});

test('PA-047: --dogfood / KB_DOCS_PACK scans only the explicit docs pack and never joins the default run', () => {
  withTempPack((pack, root) => {
    const cleanRes = runProseLint(['--dogfood'], { KB_DOCS_PACK: pack });
    assert.equal(cleanRes.ok, true, JSON.stringify(cleanRes.findings));

    const packPath = path.join(pack, 'pack.jsonl');
    const manifest = JSON.parse(fs.readFileSync(packPath, 'utf8').trim());
    manifest.description = 'prose on pack manifest';
    fs.writeFileSync(packPath, `${JSON.stringify(manifest)}\n`, 'utf8');
    const dirtyRes = runProseLint(['--dogfood', '--json'], { KB_DOCS_PACK: pack });
    assert.equal(dirtyRes.ok, false);
    assert.equal(dirtyRes.findings.some((f) => f.rule === 'prose-key'), true);
    assert.equal(dirtyRes.json, true);
    assert.throws(() => runProseLint(['--dogfood'], {}), /KB_DOCS_PACK/);
    assert.ok(root.length > 0);
  });
});

test('PA-063: prose lint scans index/provenance.jsonl and rejects prose sentences in provenance fields', () => {
  withTempPack((pack) => {
    const provPath = path.join(pack, 'index', 'provenance.jsonl');
    const cleanRow = {
      id: 'clean-pack/guide',
      evidenceTier: 'verified-code',
      observedAt: '2026-12-30T10:00:00Z',
      versionScope: 'v1.2.3',
      sourceTrust: 'first-party',
      sourceRef: 'entries/guide.md',
      sha256: 'a'.repeat(64),
    };
    fs.writeFileSync(provPath, `${JSON.stringify(cleanRow)}\n`, 'utf8');
    const okRes = lintPack(pack);
    assert.equal(okRes.ok, true, JSON.stringify(okRes.findings));

    const dirtyRow = {
      ...cleanRow,
      versionScope: ['Verified manually', 'during release review', 'yesterday afternoon.'].join(' '),
    };
    fs.writeFileSync(provPath, `${JSON.stringify(dirtyRow)}\n`, 'utf8');
    const dirtyRes = lintPack(pack);
    assert.equal(dirtyRes.ok, false);
    assert.equal(
      dirtyRes.findings.some((f) => f.file === 'index/provenance.jsonl' && f.rule === 'prose-value'),
      true,
      JSON.stringify(dirtyRes.findings)
    );
  });

  withTempPack((pack) => {
    const mdPath = path.join(pack, 'entries', 'guide.md');
    const header = {
      id: 'clean-pack/guide',
      title: 'Clean Guide',
      category: 'guide',
      tags: ['clean'],
      phrases: ['clean guide'],
      updatedAt: '2026-12-30T10:00:00Z',
      evidenceTier: 'verified-live',
      provenance: {
        sourceRef: ['Observed this behavior', 'directly in production', 'last Tuesday.'].join(' '),
        observedAt: '2026-12-30T10:00:00Z',
        versionScope: 'v1.0.0',
        sourceTrust: 'first-party',
      },
    };
    fs.writeFileSync(mdPath, `<!-- kb: ${JSON.stringify(header)} -->\n# Clean Guide\n`, 'utf8');
    const res = lintPack(pack);
    assert.equal(res.ok, false);
    assert.equal(
      res.findings.some((f) => f.file === 'entries/guide.md' && f.rule === 'prose-value'),
      true,
      JSON.stringify(res.findings)
    );
  });
});
