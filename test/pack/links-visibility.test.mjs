import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import { upsertSource } from '../../src/config/registries.mjs';
import { decodeCursor } from '../../src/pack/cursor.mjs';
import { buildPackIndexes } from '../../src/pack/indexer.mjs';
import {
  REDACTED_MARKER,
  extractLinks,
  getBacklinks,
  pageLinkRows,
  redactTargets,
  redactText,
  verifyLinks,
} from '../../src/pack/links.mjs';
import { createCoreToolDispatcher } from '../../src/mcp/tools.mjs';
import { runCli } from '../../src/cli/main.mjs';
import { runLinkCheck } from '../../scripts/check-links.mjs';

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('PA-058: --public-only redaction, cross-instance safety, and check-links CI gate', () => {
  it('strips private target ids, titles, error echoes, backlink from ids, and nextCursor under publicOnly', () => {
    const privateId = 'secret-pack/private-roadmap';
    const privateUri = `kb://entry/${privateId}`;
    const privateTitle = 'Confidential Q4 Roadmap';
    const opts = {
      publicOnly: true,
      privateIds: [privateId],
      titleMap: {
        [privateId]: privateTitle,
        'pub/guide': 'Public Guide',
      },
    };

    const rows = [
      {
        from: 'kb://entry/pub/guide',
        rel: 'see_also',
        to: privateUri,
        line: 2,
        title: privateTitle,
        state: 'dangling',
        code: 'KB_URI_MALFORMED',
        message: `Target ${privateUri}?x=1 failed validation for ${privateId} (${privateTitle})`,
      },
      {
        from: privateUri,
        rel: 'cites',
        to: 'kb://entry/pub/guide',
        line: 4,
        fromTitle: privateTitle,
        title: 'Public Guide',
        state: 'resolved',
      },
      {
        from: 'kb://entry/pub/other',
        rel: 'see_also',
        to: 'kb://entry/pub/guide',
        line: 5,
        state: 'resolved',
      },
    ];

    const redacted = redactText(redactTargets(rows, opts), opts);
    const targetRow = redacted[0];
    const fromRow = redacted[1];
    assert.equal(targetRow.to, REDACTED_MARKER);
    assert.equal(targetRow.title, undefined);
    assert.equal(targetRow.message.includes(privateId), false);
    assert.equal(targetRow.message.includes(privateTitle), false);
    assert.equal(fromRow.from, REDACTED_MARKER);
    assert.equal(fromRow.title, 'Public Guide');

    // Backlink walk with page limit 1 produces a nextCursor whose decoded payload holds ZERO private ids.
    const backlinks = getBacklinks(rows, 'kb://entry/pub/guide', { ...opts, limit: 1 });
    assert.equal(backlinks.rows.length, 1);
    assert.equal(backlinks.rows[0].from, REDACTED_MARKER);
    assert.equal(backlinks.truncated, true);
    assert.equal(typeof backlinks.nextCursor, 'string');
    const decoded = decodeCursor(backlinks.nextCursor);
    assert.equal(JSON.stringify(decoded).includes(privateId), false);
    assert.equal(Buffer.from(backlinks.nextCursor, 'base64url').toString('utf8').includes(privateId), false);

    // Direct pageLinkRows redaction check as well
    const paged = pageLinkRows(rows, { ...opts, limit: 1 });
    assert.equal(paged.truncated, true);
    assert.equal(JSON.stringify(decodeCursor(paged.nextCursor)).includes(privateId), false);
  });

  it('reports cross-instance links as unmounted with slug only (no IPC hop)', () => {
    const report = verifyLinks(
      {
        packs: [
          {
            packId: 'pub',
            entries: [{ id: 'pub/doc', title: 'Doc', headings: [] }],
            entryDocs: [
              {
                packId: 'pub',
                entryId: 'pub/doc',
                path: 'doc.md',
                header: {
                  id: 'pub/doc',
                  title: 'Doc',
                  category: 'guide',
                  tags: ['x'],
                  phrases: ['doc'],
                  updatedAt: '2026-12-31T10:00:00Z',
                  refs: ['kb://instance/other-inst'],
                },
                text: '# Doc\n',
              },
            ],
          },
        ],
      },
      { currentInstance: 'default', strict: true }
    );

    assert.equal(report.ok, true);
    assert.equal(report.counts.unmounted, 1);
    assert.equal(report.results[0].state, 'unmounted');
    assert.equal(report.results[0].instanceSlug, 'other-inst');
  });

  it('enforces publicOnly in MCP kb_search and kb_read without leaking private ids or titles', async () => {
    const home = makeTempDir('kb-vis-home-');
    const packDir = makeTempDir('kb-vis-pack-');
    try {
      fs.writeFileSync(
        path.join(packDir, 'pack.jsonl'),
        `${JSON.stringify({
          schemaVersion: 1,
          packId: 'vis',
          title: 'Visibility Pack',
          version: '1.0.0',
          trust: 'local',
          entryCount: 2,
          updatedAt: '2026-12-31T10:00:00Z',
        })}\n`,
        'utf8'
      );
      const pubHeader = {
        id: 'vis/public',
        title: 'Public Entry',
        category: 'guide',
        tags: ['pub'],
        phrases: ['public entry'],
        updatedAt: '2026-12-31T10:00:00Z',
      };
      const privHeader = {
        id: 'vis/private-secret',
        title: 'Private Secret Title',
        category: 'guide',
        tags: ['priv'],
        phrases: ['private secret'],
        updatedAt: '2026-12-31T10:00:00Z',
      };
      fs.writeFileSync(
        path.join(packDir, 'public.md'),
        `<!-- kb: ${JSON.stringify(pubHeader)} -->\n# Public\n\nDo not leak kb://entry/vis/private-secret.\n`,
        'utf8'
      );
      fs.writeFileSync(
        path.join(packDir, 'private.md'),
        `<!-- kb: ${JSON.stringify(privHeader)} -->\n# Private\n\nSecret body.\n`,
        'utf8'
      );
      buildPackIndexes(packDir, { write: true });
      upsertSource(
        {
          id: 'vis',
          backend: 'static',
          transport: 'static-fs',
          uri: packDir,
          trust: 'local',
          mode: 'ro',
          enabled: true,
          packId: 'vis',
        },
        { home }
      );

      const dispatcher = createCoreToolDispatcher({
        home,
        useDaemon: false,
        privateIds: ['vis/private-secret'],
        titleMap: { 'vis/private-secret': 'Private Secret Title' },
      });

      const search = await dispatcher.dispatch('kb_search', { sourceId: 'vis', publicOnly: true });
      assert.equal(search.entries.length, 1);
      assert.equal(search.entries[0].id, 'vis/public');
      assert.equal(JSON.stringify(search).includes('private-secret'), false);
      assert.equal(JSON.stringify(search).includes('Private Secret Title'), false);

      const readPub = await dispatcher.dispatch('kb_read', {
        sourceId: 'vis',
        entryId: 'vis/public',
        publicOnly: true,
      });
      assert.equal(readPub.content.includes('private-secret'), false);

      await assert.rejects(
        () =>
          dispatcher.dispatch('kb_read', {
            sourceId: 'vis',
            entryId: 'vis/private-secret',
            publicOnly: true,
          }),
        (err) => !String(err.message).includes('private-secret')
      );
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
      fs.rmSync(packDir, { recursive: true, force: true });
    }
  });

  it('runs scripts/check-links.mjs --strict against clean and broken packs', () => {
    const dir = makeTempDir('kb-check-links-');
    try {
      fs.writeFileSync(
        path.join(dir, 'pack.jsonl'),
        `${JSON.stringify({
          schemaVersion: 1,
          packId: 'ci-pack',
          title: 'CI Pack',
          version: '1.0.0',
          trust: 'local',
          entryCount: 1,
          updatedAt: '2026-12-31T10:00:00Z',
        })}\n`,
        'utf8'
      );
      const header = {
        id: 'ci-pack/broken',
        title: 'Broken',
        category: 'guide',
        tags: ['ci'],
        phrases: ['ci'],
        updatedAt: '2026-12-31T10:00:00Z',
        refs: ['kb://entry/ci-pack/missing'],
      };
      fs.writeFileSync(path.join(dir, 'broken.md'), `<!-- kb: ${JSON.stringify(header)} -->\n# Broken\n`, 'utf8');

      const strictRes = runLinkCheck(['--dir', dir, '--strict']);
      assert.equal(strictRes.ok, false);
      assert.equal(strictRes.counts.dangling, 1);

      const nonStrictRes = runLinkCheck(['--dir', dir]);
      assert.equal(nonStrictRes.ok, true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('redacts private entry ids from dangling error messages under publicIds and isPublicId allowlist modes', () => {
    const context = {
      packs: [
        {
          packId: 'demo',
          entries: [
            { id: 'demo/public', title: 'Public Guide', headings: ['intro'] },
            {
              id: 'demo/secret',
              title: 'Secret Architecture Notes',
              headings: ['overview'],
              sha256: 'a'.repeat(64),
              version: '1.0.0',
            },
          ],
          entryDocs: [
            {
              packId: 'demo',
              entryId: 'demo/public',
              path: 'public.md',
              header: {
                id: 'demo/public',
                title: 'Public Guide',
                category: 'guide',
                tags: ['pub'],
                phrases: ['public'],
                updatedAt: '2026-12-31T10:00:00Z',
                edges: [
                  { rel: 'see_also', target: 'kb://entry/demo/secret#missing-heading' },
                  { rel: 'cites', target: 'kb://entry/demo/missing-secret' },
                  { rel: 'depends_on', target: 'kb://entry/demo/secret@ver:9.9.9' },
                  { rel: 'relates_to', target: 'kb://entry/demo/secret@sha:bbbbbbbbbbbb' },
                ],
              },
              text: '# Public Guide\n\n## Intro\n',
            },
          ],
        },
      ],
    };

    for (const [mode, visOpts] of [
      ['publicIds', { publicIds: ['demo/public'] }],
      ['isPublicId', { isPublicId: (id) => id === 'demo/public' }],
    ]) {
      const report = verifyLinks(context, {
        publicOnly: true,
        includeTitles: true,
        strict: true,
        ...visOpts,
      });
      assert.equal(report.ok, false, `${mode} should still fail strict on dangling refs`);
      assert.equal(report.counts.dangling, 4, `${mode} should report all 4 dangling refs`);

      const codes = new Set(report.results.map((r) => r.code));
      assert.equal(codes.has('KB_LINK_MISSING_HEADING'), true, `${mode} missing heading code`);
      assert.equal(codes.has('KB_LINK_MISSING_ENTRY'), true, `${mode} missing entry code`);
      assert.equal(codes.has('KB_LINK_REV_MISMATCH'), true, `${mode} rev mismatch code`);

      const serialized = JSON.stringify(report);
      assert.equal(serialized.includes('demo/secret'), false, `${mode} leaked demo/secret`);
      assert.equal(serialized.includes('demo/missing-secret'), false, `${mode} leaked demo/missing-secret`);
      assert.equal(
        serialized.includes('Secret Architecture Notes'),
        false,
        `${mode} leaked private title`
      );
      for (const row of report.results) {
        assert.equal(row.to, REDACTED_MARKER);
        assert.equal(row.title, undefined);
      }
    }

    // Standalone redactTargets / redactText with allowlist mode must also scrub message echoes.
    const rawDangling = [
      {
        from: 'kb://entry/demo/public',
        rel: 'see_also',
        to: 'kb://entry/demo/secret#missing-heading',
        line: 1,
        state: 'dangling',
        code: 'KB_LINK_MISSING_HEADING',
        message: "Heading '#missing-heading' not found in 'demo/secret'",
      },
    ];
    for (const visOpts of [
      { publicOnly: true, publicIds: ['demo/public'] },
      { publicOnly: true, isPublicId: (id) => id === 'demo/public' },
    ]) {
      const viaTargets = redactTargets(rawDangling, visOpts);
      assert.equal(JSON.stringify(viaTargets).includes('demo/secret'), false);
      const viaText = redactText(rawDangling, visOpts);
      assert.equal(JSON.stringify(viaText).includes('demo/secret'), false);
    }
  });

  it('supports --instance after pack lint subcommand', async () => {
    const home = makeTempDir('kb-lint-inst-home-');
    const packDir = makeTempDir('kb-lint-inst-pack-');
    try {
      fs.writeFileSync(
        path.join(packDir, 'pack.jsonl'),
        `${JSON.stringify({
          schemaVersion: 1,
          packId: 'inst-pack',
          title: 'Instance Pack',
          version: '1.0.0',
          trust: 'local',
          entryCount: 1,
          updatedAt: '2026-12-31T10:00:00Z',
        })}\n`,
        'utf8'
      );
      const header = {
        id: 'inst-pack/doc',
        title: 'Doc',
        category: 'guide',
        tags: ['inst'],
        phrases: ['instance'],
        updatedAt: '2026-12-31T10:00:00Z',
        refs: ['kb://instance/kb_work-1'],
      };
      fs.writeFileSync(path.join(packDir, 'doc.md'), `<!-- kb: ${JSON.stringify(header)} -->\n# Doc\n`, 'utf8');
      buildPackIndexes(packDir, { write: true });

      const capture = () => {
        let out = '';
        let err = '';
        return {
          stdout: { write(chunk) { out += String(chunk); } },
          stderr: { write(chunk) { err += String(chunk); } },
          get out() { return out; },
          get err() { return err; },
        };
      };

      const capMatch = capture();
      const codeMatch = await runCli(
        ['--home', home, '--json', 'pack', 'lint', '--dir', packDir, '--instance', 'kb_work-1'],
        { stdout: capMatch.stdout, stderr: capMatch.stderr, home }
      );
      assert.equal(codeMatch, 0, capMatch.err);
      const matchJson = JSON.parse(capMatch.out);
      assert.equal(matchJson.links.counts.resolved, 1);
      assert.equal(matchJson.links.counts.unmounted, 0);

      const capOther = capture();
      const codeOther = await runCli(
        ['--home', home, '--json', 'pack', 'lint', '--dir', packDir, '--instance', 'other-inst'],
        { stdout: capOther.stdout, stderr: capOther.stderr, home }
      );
      assert.equal(codeOther, 0, capOther.err);
      const otherJson = JSON.parse(capOther.out);
      assert.equal(otherJson.links.counts.resolved, 0);
      assert.equal(otherJson.links.counts.unmounted, 1);
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
      fs.rmSync(packDir, { recursive: true, force: true });
    }
  });

  it('skips inline single-backtick and multi-backtick code spans while extracting real kb:// links on the same line', () => {
    const header = {
      id: 'demo/doc',
      title: 'Inline Code Span Test',
      category: 'guide',
      tags: ['links'],
      phrases: ['inline code spans'],
      updatedAt: '2026-12-31T10:00:00Z',
    };
    const md = [
      `<!-- kb: ${JSON.stringify(header)} -->`,
      '# Doc',
      '',
      'Syntax examples `kb://`, `kb://entry/pack/a/../b`, `` `kb://schemas/rom` ``, and `[ignored](kb://entry/demo/ignored)`.',
      'Real bare link kb://entry/demo/real-one and [real md](kb://entry/demo/real-two) next to `kb://entry/demo/in-code`.',
      '',
    ].join('\n');

    const res = extractLinks(md);
    assert.deepEqual(res.errors, []);
    assert.deepEqual(
      res.links.map((r) => r.to),
      ['kb://entry/demo/real-one', 'kb://entry/demo/real-two']
    );
  });
});
