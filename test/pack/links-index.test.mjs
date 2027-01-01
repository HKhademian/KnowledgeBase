import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import { buildPackIndexes, verifyPackIndexes } from '../../src/pack/indexer.mjs';
import {
  checkLinkDensity,
  extractLinks,
  getBacklinks,
  verifyLinks,
} from '../../src/pack/links.mjs';
import { runCli } from '../../src/cli/main.mjs';

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writePack(dir, manifest, entries, tombstones = null) {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'pack.jsonl'), `${JSON.stringify(manifest)}\n`, 'utf8');
  for (const [relPath, content] of Object.entries(entries)) {
    const abs = path.join(dir, ...relPath.split('/'));
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf8');
  }
  if (tombstones !== null) {
    fs.writeFileSync(
      path.join(dir, 'tombstones.jsonl'),
      tombstones.map((t) => JSON.stringify(t)).join('\n') + (tombstones.length ? '\n' : ''),
      'utf8'
    );
  }
}

function captureIo() {
  let out = '';
  let err = '';
  return {
    stdout: { write(chunk) { out += String(chunk); } },
    stderr: { write(chunk) { err += String(chunk); } },
    get out() { return out; },
    get err() { return err; },
  };
}

describe('PA-057: Dual extractor, derived index/links.jsonl, and explicit verification states', () => {
  it('extracts header refs/edges/supersedes at line 1 and body links from line 2 while skipping fenced and indented code blocks', () => {
    const header = {
      id: 'demo/source',
      title: 'Source',
      category: 'guide',
      tags: ['links'],
      phrases: ['links'],
      updatedAt: '2026-12-31T10:00:00Z',
      refs: ['kb://entry/demo/dup'],
      edges: [{ rel: 'depends_on', target: 'kb://entry/demo/base' }],
      supersedes: ['kb://entry/demo/old'],
    };
    const md = [
      `<!-- kb: ${JSON.stringify(header)} -->`,
      'See kb://entry/demo/line2.',
      'Duplicate body link [dup](kb://entry/demo/dup) should keep line: 1 (duplicate dropped).',
      'Trailing punctuation (kb://entry/demo/paren) and kb://entry/demo/period.',
      '```md',
      'kb://entry/demo/in-fence',
      '```',
      '',
      '    kb://entry/demo/in-indented',
      '',
      '~~~',
      '[tilde](kb://entry/demo/in-tilde-fence)',
      '~~~',
      '',
    ].join('\n');

    const extracted = extractLinks(md);
    assert.equal(extracted.errors.length, 0);

    const byTarget = new Map(extracted.links.map((r) => [`${r.rel}:${r.to}`, r]));
    assert.equal(byTarget.get('depends_on:kb://entry/demo/base')?.line, 1);
    assert.equal(byTarget.get('supersedes:kb://entry/demo/old')?.line, 1);
    assert.equal(byTarget.get('see_also:kb://entry/demo/dup')?.line, 1);
    assert.equal(byTarget.get('see_also:kb://entry/demo/line2')?.line, 2);
    assert.equal(byTarget.get('see_also:kb://entry/demo/paren')?.line, 4);
    assert.equal(byTarget.get('see_also:kb://entry/demo/period')?.line, 4);
    assert.equal(byTarget.has('see_also:kb://entry/demo/in-fence'), false);
    assert.equal(byTarget.has('see_also:kb://entry/demo/in-indented'), false);
    assert.equal(byTarget.has('see_also:kb://entry/demo/in-tilde-fence'), false);

    // Every emitted row is lean: exactly { from, rel, to, line }.
    for (const row of extracted.links) {
      assert.deepEqual(Object.keys(row).sort(), ['from', 'line', 'rel', 'to']);
    }
  });

  it('builds deterministic index/links.jsonl passing density gate D3 and supports reverse backlinks', () => {
    const dir = makeTempDir('kb-links-idx-');
    try {
      const targetHeader = {
        id: 'demo/target',
        title: 'Target',
        category: 'guide',
        tags: ['t'],
        phrases: ['target'],
        updatedAt: '2026-12-31T10:00:00Z',
      };
      const sourceHeader = {
        id: 'demo/source',
        title: 'Source',
        category: 'guide',
        tags: ['s'],
        phrases: ['source'],
        updatedAt: '2026-12-31T10:00:00Z',
        refs: ['kb://entry/demo/target'],
      };
      writePack(
        dir,
        {
          schemaVersion: 1,
          packId: 'demo',
          title: 'Demo',
          version: '1.0.0',
          trust: 'local',
          entryCount: 2,
          updatedAt: '2026-12-31T10:00:00Z',
        },
        {
          'source.md': `<!-- kb: ${JSON.stringify(sourceHeader)} -->\n# Source\n\nSee [target](kb://entry/demo/target).\n`,
          'target.md': `<!-- kb: ${JSON.stringify(targetHeader)} -->\n# Target\n\n## Overview\n`,
        }
      );

      const built1 = buildPackIndexes(dir, { write: true });
      const linksPath = path.join(dir, 'index', 'links.jsonl');
      assert.equal(fs.existsSync(linksPath), true);
      const bytes1 = fs.readFileSync(linksPath);

      const built2 = buildPackIndexes(dir, { write: true });
      assert.equal(fs.readFileSync(linksPath).equals(bytes1), true);
      assert.equal(verifyPackIndexes(dir).ok, true);

      const density = checkLinkDensity(built1.serialized.links, built1.links);
      assert.equal(density.ok, true);

      const backlinks = getBacklinks(built2.links, 'kb://entry/demo/target');
      assert.equal(backlinks.rows.length, 1);
      assert.equal(backlinks.rows[0].from, 'kb://entry/demo/source');
      assert.equal(backlinks.rows[0].line, 1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('reports resolved, tombstoned (with replacedBy), unmounted, and dangling states, and fails pack lint --strict', async () => {
    const dir = makeTempDir('kb-links-states-');
    const home = makeTempDir('kb-links-home-');
    try {
      const aHeader = {
        id: 'demo/a',
        title: 'A',
        category: 'guide',
        tags: ['a'],
        phrases: ['entry a'],
        updatedAt: '2026-12-31T10:00:00Z',
        edges: [
          { rel: 'see_also', target: 'kb://entry/demo/b#details' },
          { rel: 'cites', target: 'kb://entry/demo/old-entry' },
          { rel: 'depends_on', target: 'kb://entry/other-pack/item' },
        ],
      };
      const bHeader = {
        id: 'demo/b',
        title: 'B',
        category: 'guide',
        tags: ['b'],
        phrases: ['entry b'],
        updatedAt: '2026-12-31T10:00:00Z',
      };
      writePack(
        dir,
        {
          schemaVersion: 1,
          packId: 'demo',
          title: 'Demo',
          version: '1.0.0',
          trust: 'local',
          entryCount: 2,
          updatedAt: '2026-12-31T10:00:00Z',
        },
        {
          'a.md': `<!-- kb: ${JSON.stringify(aHeader)} -->\n# A\n`,
          'b.md': `<!-- kb: ${JSON.stringify(bHeader)} -->\n# B\n\n## Details\n`,
        },
        [
          {
            id: 'demo/old-entry',
            reasonCode: 'superseded',
            deletedAt: '2026-12-31T10:00:00Z',
            emitterPackId: 'demo',
            replacedBy: 'demo/b',
            targetTrust: 'local',
          },
        ]
      );
      buildPackIndexes(dir, { write: true });

      const clean = verifyLinks(dir, { strict: true });
      assert.equal(clean.ok, true);
      assert.equal(clean.counts.resolved, 1);
      assert.equal(clean.counts.tombstoned, 1);
      assert.equal(clean.counts.unmounted, 1);
      assert.equal(clean.counts.dangling, 0);

      const tombstonedRow = clean.results.find((r) => r.state === 'tombstoned');
      assert.equal(tombstonedRow.replacedBy, 'kb://entry/demo/b');

      const unmountedRow = clean.results.find((r) => r.state === 'unmounted');
      assert.equal(unmountedRow.packId, 'other-pack');

      // Remove target entry b.md -> inbound ref becomes dangling and --strict fails.
      fs.rmSync(path.join(dir, 'b.md'));
      const broken = verifyLinks(dir, { strict: true });
      assert.equal(broken.ok, false);
      assert.equal(broken.counts.dangling, 1);

      const cap = captureIo();
      const code = await runCli(
        ['--home', home, '--json', 'pack', 'lint', '--dir', dir, '--strict'],
        { stdout: cap.stdout, stderr: cap.stderr, home }
      );
      assert.notEqual(code, 0);
      const json = JSON.parse(cap.out);
      assert.equal(json.ok, false);
      assert.equal(json.links.counts.dangling, 1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
      fs.rmSync(home, { recursive: true, force: true });
    }
  });
});
