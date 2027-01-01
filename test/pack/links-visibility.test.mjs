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
  getBacklinks,
  pageLinkRows,
  redactTargets,
  redactText,
  verifyLinks,
} from '../../src/pack/links.mjs';
import { createCoreToolDispatcher } from '../../src/mcp/tools.mjs';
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
});
