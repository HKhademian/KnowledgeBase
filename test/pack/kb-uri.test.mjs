import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import {
  EDGE_RELATIONS,
  ENTITY_TYPES,
  KB_URI_MALFORMED,
  KB_URI_UNRESOLVABLE_ID,
  KbUriError,
  REL_TYPES,
  entryIdToKbUri,
  formatKbUri,
  isCanonicalKbUri,
  parseKbUri,
} from '../../src/pack/uri.mjs';
import {
  ENTRY_EDGE_SCHEMA,
  HEADER_SCHEMA,
  validateSchema,
} from '../../src/core/schemas.mjs';
import { buildPackIndexes, PackIndexError } from '../../src/pack/indexer.mjs';

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('PA-056: Canonical kb:// URI grammar, formatter, typed edges[], and index-time validation', () => {
  it('parses canonical URIs across all 5 entity types and formatKbUri round-trips byte-for-byte', () => {
    assert.deepEqual(ENTITY_TYPES, ['entry', 'pack', 'source', 'instance', 'catalog']);
    assert.deepEqual(EDGE_RELATIONS, ['supersedes', 'depends_on', 'relates_to', 'cites', 'see_also']);
    assert.deepEqual(REL_TYPES, EDGE_RELATIONS);

    const entryUri = 'kb://entry/pack/a@sha:0123456789ab#heading-slug';
    const parsedEntry = parseKbUri(entryUri);
    assert.deepEqual(parsedEntry, {
      uri: entryUri,
      entityType: 'entry',
      entityId: 'pack/a',
      packId: 'pack',
      slug: 'a',
      path: null,
      rev: 'sha:0123456789ab',
      fragment: 'heading-slug',
    });
    assert.equal(formatKbUri(parsedEntry), entryUri);
    assert.equal(isCanonicalKbUri(entryUri), true);

    const cases = [
      'kb://entry/core-pack/getting-started',
      'kb://entry/core-pack/guide@ver:1.2.3-rc.1+build.4',
      'kb://entry/core-pack/guide#overview',
      'kb://pack/core-pack',
      'kb://pack/core-pack/docs/sub/file.md',
      'kb://pack/core-pack/a/b/c/d/e/f/g',
      'kb://source/local-docs',
      'kb://instance/default',
      'kb://instance/kb_work-1',
      'kb://catalog/main-catalog',
    ];
    for (const uri of cases) {
      const parsed = parseKbUri(uri);
      assert.equal(formatKbUri(parsed), uri, `round-trip failed for ${uri}`);
    }

    // 128-character packId parses cleanly
    const packId128 = 'p'.repeat(128);
    const uri128 = `kb://pack/${packId128}`;
    assert.equal(parseKbUri(uri128).packId, packId128);
    assert.equal(formatKbUri({ entityType: 'pack', packId: packId128 }), uri128);
  });

  it('rejects hard bans, percent-encoding without decoding, upper-case revisions, and denylisted instance slugs', () => {
    const malformedCases = [
      ['empty', ''],
      ['non-kb scheme', 'https://example.com/a'],
      ['upper-case scheme', 'KB://entry/pack/a'],
      ['empty remainder', 'kb://'],
      ['leading slash after scheme', 'kb:///entry/pack/a'],
      ['empty segment double slash', 'kb://entry//pack/a'],
      ['trailing slash', 'kb://entry/pack/a/'],
      ['dot traversal', 'kb://entry/pack/a/../b'],
      ['single dot segment', 'kb://entry/./a'],
      ['percent lower dot-dot', 'kb://entry/pack/%2e%2e/x'],
      ['percent upper dot-dot', 'kb://entry/pack/%2E%2E/x'],
      ['double percent encoding', 'kb://entry/pack/%252e%252e/x'],
      ['percent nul', 'kb://entry/pack/a%00b'],
      ['backslash', 'kb://entry/pack/a\\b'],
      ['nul byte', 'kb://entry/pack/a\0b'],
      ['control char', 'kb://entry/pack/a\nb'],
      ['query string', 'kb://entry/pack/a?x=1'],
      ['revision after fragment', 'kb://entry/pack/a#h@sha:0123456789ab'],
      ['duplicate @', 'kb://entry/pack/a@ver:1@ver:2'],
      ['duplicate #', 'kb://entry/pack/a#one#two'],
      ['port in authority', 'kb://entry:80/pack/a'],
      ['userinfo in authority', 'kb://user@entry/pack/a'],
      ['upper-case ver revision', 'kb://pack/p@ver:1.0.0-RC1'],
      ['upper-case sha revision', 'kb://entry/pack/a@sha:0123456789AB'],
      ['short sha revision', 'kb://entry/pack/a@sha:01234567'],
      ['removed heading entityType', 'kb://heading/pack/a/intro'],
      ['entry too few segments', 'kb://entry/pack'],
      ['entry too many segments', 'kb://entry/pack/a/b'],
      ['source extra segment', 'kb://source/a/b'],
      ['catalog extra segment', 'kb://catalog/a/b'],
      ['instance extra segment', 'kb://instance/a/b'],
      ['pack too many segments', 'kb://pack/p/1/2/3/4/5/6/7/8'],
      ['instance __proto__', 'kb://instance/__proto__'],
      ['instance constructor', 'kb://instance/constructor'],
      ['instance prototype', 'kb://instance/prototype'],
      ['instance con', 'kb://instance/con'],
      ['instance with dot', 'kb://instance/with.dot'],
      ['instance too long', `kb://instance/${'a'.repeat(33)}`],
      ['129-char packId', `kb://pack/${'p'.repeat(129)}`],
      ['over 512 chars total', `kb://pack/${'p'.repeat(128)}/${'a'.repeat(128)}/${'b'.repeat(128)}/${'c'.repeat(128)}`],
    ];

    for (const [label, uri] of malformedCases) {
      assert.throws(
        () => parseKbUri(uri),
        (err) => err instanceof KbUriError && err.code === KB_URI_MALFORMED,
        `expected KB_URI_MALFORMED for ${label}: ${uri}`
      );
      assert.equal(isCanonicalKbUri(uri), false);
    }
  });

  it('refuses legacy multi-segment and >128-char entry ids with KB_URI_UNRESOLVABLE_ID', () => {
    assert.throws(
      () => formatKbUri({ entityType: 'entry', entityId: 'pack/a/b' }),
      (err) => err instanceof KbUriError && err.code === KB_URI_UNRESOLVABLE_ID
    );
    assert.throws(
      () => entryIdToKbUri(`pack/${'s'.repeat(129)}`),
      (err) => err instanceof KbUriError && err.code === KB_URI_UNRESOLVABLE_ID
    );
    assert.throws(
      () => formatKbUri({ entityType: 'entry', packId: 'p'.repeat(129), slug: 'ok' }),
      (err) => err instanceof KbUriError && err.code === KB_URI_UNRESOLVABLE_ID
    );
  });

  it('validates ENTRY_EDGE_SCHEMA and HEADER_SCHEMA edges[]/refs[]/supersedes[]', () => {
    assert.equal(ENTRY_EDGE_SCHEMA.additionalProperties, false);
    assert.equal(
      validateSchema('entryEdge', { rel: 'depends_on', target: 'kb://entry/pack/base' }).ok,
      true
    );
    assert.equal(
      validateSchema('entryEdge', { rel: 'invalid_rel', target: 'kb://entry/pack/base' }).ok,
      false
    );
    assert.equal(
      validateSchema('entryEdge', { rel: 'cites', target: 'https://example.com/nope' }).ok,
      false
    );
    assert.equal(
      validateSchema(HEADER_SCHEMA, {
        id: 'pack/doc',
        title: 'Doc',
        category: 'guide',
        tags: ['t'],
        phrases: ['doc'],
        updatedAt: '2026-12-31T10:00:00Z',
        refs: ['kb://entry/pack/other'],
        edges: [{ rel: 'depends_on', target: 'kb://entry/pack/base' }],
        supersedes: ['kb://entry/pack/old'],
      }).ok,
      true
    );
    assert.equal(
      validateSchema(HEADER_SCHEMA, {
        id: 'pack/doc',
        title: 'Doc',
        category: 'guide',
        tags: ['t'],
        phrases: ['doc'],
        updatedAt: '2026-12-31T10:00:00Z',
        edges: ['kb://entry/pack/string-is-not-edge'],
      }).ok,
      false
    );
  });

  it('validates header kb:// targets at index time in buildPackIndexes', () => {
    const dir = makeTempDir('kb-uri-idx-');
    try {
      fs.writeFileSync(
        path.join(dir, 'pack.jsonl'),
        `${JSON.stringify({
          schemaVersion: 1,
          packId: 'uri-pack',
          title: 'URI Pack',
          version: '1.0.0',
          trust: 'local',
          entryCount: 1,
          updatedAt: '2026-12-31T10:00:00Z',
        })}\n`,
        'utf8'
      );
      const badHeader = {
        id: 'uri-pack/doc',
        title: 'Doc',
        category: 'guide',
        tags: ['uri'],
        phrases: ['uri test'],
        updatedAt: '2026-12-31T10:00:00Z',
        edges: [{ rel: 'depends_on', target: 'kb://entry/uri-pack/%2e%2e/secret' }],
      };
      fs.writeFileSync(path.join(dir, 'doc.md'), `<!-- kb: ${JSON.stringify(badHeader)} -->\n# Doc\n`, 'utf8');

      assert.throws(
        () => buildPackIndexes(dir, { write: false }),
        (err) => err instanceof PackIndexError && err.code === KB_URI_MALFORMED
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
