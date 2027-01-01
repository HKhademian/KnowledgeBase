import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  ALL_INSTRUCTION_FILES,
  DEFAULT_DOCS_PACK_FIXTURE,
  PACK_INSTRUCTION_IDS,
  SHARED_INSTRUCTION_FILES,
  materializeFromPack,
  verifyInstructionParity,
} from '../../src/bootstrap/templates.mjs';
import { checkDoc02InstructionParity } from '../../src/doctor/checks.mjs';
import { buildPackIndexes } from '../../src/pack/indexer.mjs';
import { lintPack } from '../../scripts/check-prose-in-json.mjs';

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

describe('PA-054: Self-hosted docs pack & PACK_INSTRUCTION_IDS', () => {
  it('fixture kb-docs-pack passes prose-in-json lint with 0 findings and has all PACK_INSTRUCTION_IDS entries', () => {
    const lint = lintPack(DEFAULT_DOCS_PACK_FIXTURE);
    assert.equal(lint.ok, true, JSON.stringify(lint.findings, null, 2));
    assert.equal(lint.findings.length, 0);

    assert.deepEqual(PACK_INSTRUCTION_IDS, {
      'AGENTS.md': 'kb-docs/agent-instructions',
      'CLAUDE.md': 'kb-docs/agent-instructions',
      'GEMINI.md': 'kb-docs/agent-instructions',
      'LOCKS.md': 'kb-docs/locks',
      'SKILL.md': 'kb-docs/skill',
    });
  });

  it('materializes 5 instruction files byte-identically from the mounted fixture pack with sha256 parity', async () => {
    const targetDir = makeTempDir('kb-selfhost-');
    try {
      const mat = materializeFromPack(DEFAULT_DOCS_PACK_FIXTURE, targetDir);
      assert.equal(Object.keys(mat.files).length, ALL_INSTRUCTION_FILES.length);

      const agentPackBytes = fs.readFileSync(
        path.join(DEFAULT_DOCS_PACK_FIXTURE, 'agent-instructions.md')
      );
      const locksPackBytes = fs.readFileSync(path.join(DEFAULT_DOCS_PACK_FIXTURE, 'locks.md'));
      const skillPackBytes = fs.readFileSync(path.join(DEFAULT_DOCS_PACK_FIXTURE, 'skill.md'));

      for (const file of SHARED_INSTRUCTION_FILES) {
        const diskBytes = fs.readFileSync(path.join(targetDir, file));
        assert.equal(diskBytes.equals(agentPackBytes), true, `${file} must be byte-identical to pack entry`);
        assert.equal(sha256(diskBytes), sha256(agentPackBytes));
      }
      assert.equal(
        fs.readFileSync(path.join(targetDir, 'LOCKS.md')).equals(locksPackBytes),
        true
      );
      assert.equal(
        fs.readFileSync(path.join(targetDir, 'SKILL.md')).equals(skillPackBytes),
        true
      );

      const parity = verifyInstructionParity(targetDir, { packDir: DEFAULT_DOCS_PACK_FIXTURE });
      assert.equal(parity.ok, true);
      assert.equal(parity.packParity, true);

      const doc02 = await checkDoc02InstructionParity({
        instructionDir: targetDir,
        docsPackDir: DEFAULT_DOCS_PACK_FIXTURE,
      });
      assert.equal(doc02.status, 'pass', doc02.detail);
    } finally {
      fs.rmSync(targetDir, { recursive: true, force: true });
    }
  });

  it('fails DOC-02 naming missing entry IDs when mounted pack lacks instruction entries (never silently passes)', async () => {
    const root = makeTempDir('kb-incomplete-pack-');
    const incompletePack = path.join(root, 'pack');
    const targetDir = path.join(root, 'ws');
    fs.mkdirSync(incompletePack, { recursive: true });
    fs.mkdirSync(targetDir, { recursive: true });

    try {
      fs.writeFileSync(
        path.join(incompletePack, 'pack.jsonl'),
        `${JSON.stringify({
          schemaVersion: 1,
          packId: 'kb-docs',
          title: 'Incomplete Docs Pack',
          version: '1.0.0',
          trust: 'official',
          entryCount: 1,
          updatedAt: '2026-12-31T09:00:00Z',
        })}\n`,
        'utf8'
      );
      fs.writeFileSync(
        path.join(incompletePack, 'README.md'),
        '<!-- kb: {"id":"kb-docs/readme","title":"Readme","category":"guide","tags":["readme"],"phrases":["readme"],"updatedAt":"2026-12-31T09:00:00Z"} -->\n# Readme\n',
        'utf8'
      );
      buildPackIndexes(incompletePack, { write: true });

      const doc02 = await checkDoc02InstructionParity({
        instructionDir: targetDir,
        docsPackDir: incompletePack,
      });
      assert.equal(doc02.status, 'fail');
      assert.match(doc02.detail, /kb-docs\/agent-instructions/);
      assert.match(doc02.detail, /kb-docs\/locks/);
      assert.match(doc02.detail, /kb-docs\/skill/);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('contains zero compiled instruction template prose in src/bootstrap/templates.mjs', () => {
    const source = fs.readFileSync(
      new URL('../../src/bootstrap/templates.mjs', import.meta.url),
      'utf8'
    );
    assert.doesNotMatch(
      source,
      /CANONICAL_(SHARED_INSTRUCTIONS|LOCKS_TEMPLATE|SKILL_TEMPLATE)|getCanonicalTemplates\(/
    );
  });
});
