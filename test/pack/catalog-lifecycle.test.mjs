import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import { runCli } from '../../src/cli/main.mjs';
import { createCoreToolDispatcher } from '../../src/mcp/tools.mjs';
import {
  CATALOG_FINDING_CODES,
  detectCycles,
  validateCatalog,
} from '../../src/pack/catalog.mjs';

function makeTempDir(prefix = 'kb-cat-life-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeCapture() {
  let out = '';
  let err = '';
  return {
    stdout: { write: (s) => { out += String(s); } },
    stderr: { write: (s) => { err += String(s); } },
    get out() { return out; },
    get err() { return err; },
  };
}

describe('PA-051: Catalog lifecycle CLI and validate finding codes', () => {
  it('supports init, add-edge, remove-edge, validate, diff, stats, tree via CLI', async () => {
    const home = makeTempDir('kb-cat-home-');
    const dirA = makeTempDir('kb-cat-a-');
    const dirB = makeTempDir('kb-cat-b-');
    try {
      const capInitA = makeCapture();
      assert.equal(
        await runCli(['--home', home, '--json', 'catalog', 'init', dirA, '--id', 'cat-a', '--title', 'Catalog A', '--trust', 'team'], {
          stdout: capInitA.stdout,
          stderr: capInitA.stderr,
          home,
        }),
        0
      );
      assert.equal(JSON.parse(capInitA.out).catalog.catalogId, 'cat-a');

      const capInitB = makeCapture();
      assert.equal(
        await runCli(['--home', home, '--json', 'catalog', 'init', dirB, '--id', 'cat-b', '--title', 'Catalog B', '--trust', 'team'], {
          stdout: capInitB.stdout,
          stderr: capInitB.stderr,
          home,
        }),
        0
      );

      // add-edge
      const capAdd = makeCapture();
      assert.equal(
        await runCli(
          [
            '--home',
            home,
            '--json',
            'catalog',
            'add-edge',
            dirA,
            '--uri',
            'https://git.example.com/org/pack-a.git',
            '--trust',
            'project',
            '--pack-id',
            'pack-a',
            '--label',
            'Pack A',
          ],
          { stdout: capAdd.stdout, stderr: capAdd.stderr, home }
        ),
        0
      );
      assert.equal(JSON.parse(capAdd.out).added, true);

      // validate clean
      const capVal = makeCapture();
      assert.equal(
        await runCli(['--home', home, '--json', 'catalog', 'validate', dirA], {
          stdout: capVal.stdout,
          stderr: capVal.stderr,
          home,
        }),
        0
      );
      assert.equal(JSON.parse(capVal.out).ok, true);

      // stats
      const capStats = makeCapture();
      assert.equal(
        await runCli(['--home', home, '--json', 'catalog', 'stats', dirA], {
          stdout: capStats.stdout,
          stderr: capStats.stderr,
          home,
        }),
        0
      );
      assert.equal(JSON.parse(capStats.out).repoCount, 1);

      // tree
      const capTree = makeCapture();
      assert.equal(
        await runCli(['--home', home, '--json', 'catalog', 'tree', dirA], {
          stdout: capTree.stdout,
          stderr: capTree.stderr,
          home,
        }),
        0
      );
      assert.equal(JSON.parse(capTree.out).nodes.length, 1);

      // diff
      const capDiff = makeCapture();
      assert.equal(
        await runCli(['--home', home, '--json', 'catalog', 'diff', dirB, dirA], {
          stdout: capDiff.stdout,
          stderr: capDiff.stderr,
          home,
        }),
        0
      );
      assert.equal(JSON.parse(capDiff.out).addedRepos.length, 1);

      // remove-edge
      const capRm = makeCapture();
      assert.equal(
        await runCli(
          [
            '--home',
            home,
            '--json',
            'catalog',
            'remove-edge',
            dirA,
            '--uri',
            'https://git.example.com/org/pack-a.git',
          ],
          { stdout: capRm.stdout, stderr: capRm.stderr, home }
        ),
        0
      );
      assert.equal(JSON.parse(capRm.out).removed, true);
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
      fs.rmSync(dirA, { recursive: true, force: true });
      fs.rmSync(dirB, { recursive: true, force: true });
    }
  });

  it('validateCatalog detects cycle, trust_escalation, broken_ref, and stale_head', () => {
    assert.deepStrictEqual(CATALOG_FINDING_CODES, [
      'cycle',
      'trust_escalation',
      'broken_ref',
      'stale_head',
    ]);

    const cycles = detectCycles([
      { from: 'a', to: 'b' },
      { from: 'b', to: 'c' },
      { from: 'c', to: 'a' },
    ]);
    assert.equal(cycles.length, 1);

    const report = validateCatalog(
      {
        schemaVersion: 1,
        catalogId: 'root',
        title: 'Root',
        trust: 'project',
        updatedAt: '2026-12-30T10:00:00Z',
        repos: [
          {
            uri: 'https://git.example.com/org/official-child.git',
            trust: 'official',
            packId: 'child-a',
            pinnedRef: 'a'.repeat(40),
          },
        ],
        sources: ['missing-pack'],
      },
      {
        edges: [
          { from: 'child-a', to: 'child-b' },
          { from: 'child-b', to: 'child-a' },
        ],
        liveHeads: {
          'child-a': { activeSha: 'b'.repeat(40) },
        },
      }
    );

    assert.equal(report.ok, false);
    assert.ok(report.codes.includes('cycle'));
    assert.ok(report.codes.includes('trust_escalation'));
    assert.ok(report.codes.includes('broken_ref'));
    assert.ok(report.codes.includes('stale_head'));
  });

  it('catalog context requires --budget and fails with KB_BUDGET_REQUIRED when omitted', async () => {
    const home = makeTempDir('kb-cat-ctx-');
    try {
      const capMissing = makeCapture();
      const code = await runCli(['--home', home, '--json', 'catalog', 'context'], {
        stdout: capMissing.stdout,
        stderr: capMissing.stderr,
        home,
      });
      assert.equal(code, 1);
      assert.equal(JSON.parse(capMissing.out).error.code, 'KB_BUDGET_REQUIRED');

      const dispatcher = createCoreToolDispatcher({ home, useDaemon: false });
      await assert.rejects(() => dispatcher.dispatch('kb_context', {}), {
        code: 'KB_BUDGET_REQUIRED',
      });

      const capOk = makeCapture();
      const okCode = await runCli(['--home', home, '--json', 'catalog', 'context', '--budget', '500'], {
        stdout: capOk.stdout,
        stderr: capOk.stderr,
        home,
      });
      assert.equal(okCode, 0);
      assert.equal(JSON.parse(capOk.out).budget, 500);
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });
});
