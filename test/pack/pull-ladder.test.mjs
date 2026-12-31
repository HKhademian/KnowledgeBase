import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';

import { serializeJsonl } from '../../src/core/jsonl.mjs';
import { createRequestHandler } from '../../src/mcp/stdio-server.mjs';
import { createCoreToolDispatcher } from '../../src/mcp/tools.mjs';
import { buildPackIndexes } from '../../src/pack/indexer.mjs';
import { createFixturePack, makeSandbox, runKb, parseJson } from '../cli/helpers.mjs';

function makePack(packDir, packId, count) {
  const entries = [];
  for (let i = 0; i < count; i += 1) {
    entries.push({
      relPath: `entries/entry-${String(i).padStart(2, '0')}.md`,
      header: {
        id: `${packId}/entry-${String(i).padStart(2, '0')}`,
        title: `Entry ${String(i).padStart(2, '0')}`,
        category: i % 2 === 0 ? 'operations' : 'architecture',
        tags: ['scale', `bucket-${i % 3}`],
        phrases: [`exact phrase ${packId} ${i}`],
        updatedAt: new Date(Date.UTC(2026, 11, 30, 12, 0, 0) - i * 60000).toISOString(),
        status: 'active',
        version: '1.0.0',
      },
      bodyMd: `# Entry ${i}\n\nBody text ${i}.\n`,
    });
  }
  return createFixturePack(packDir, { packId, title: `${packId} title`, trust: 'team', entries });
}

function makeHandler(kbHome) {
  const dispatcher = createCoreToolDispatcher({ home: kbHome, useDaemon: false });
  const handler = createRequestHandler({ dispatcher, version: '0.1.0', env: {}, log: () => {} });
  let nextId = 1;
  async function rpc(method, params) {
    return handler({ jsonrpc: '2.0', id: nextId++, method, ...(params !== undefined ? { params } : {}) });
  }
  async function init() {
    await rpc('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 't', version: '1' } });
  }
  async function callTool(name, args = {}) {
    const response = await rpc('tools/call', { name, arguments: args });
    const result = response.result;
    const text = result.content[0].text;
    const data = JSON.parse(text);
    const mirrored = JSON.parse(result.content[result.content.length - 1].text)._meta;
    return {
      result,
      isError: result.isError === true,
      data,
      meta: mirrored,
      payloadBytes: Buffer.byteLength(text, 'utf8'),
    };
  }
  return { init, callTool };
}

test('PA-045: global limit 20/50 across merged sources, facets/brief, and no duplicates when paging', async () => {
  const sandbox = makeSandbox('kb-pull-');
  try {
    const packA = path.join(sandbox.root, 'pack-a');
    const packB = path.join(sandbox.root, 'pack-b');
    makePack(packA, 'pack-a', 15);
    makePack(packB, 'pack-b', 15);
    const rows = [
      { id: 'pack-a', backend: 'static', transport: 'static-fs', uri: packA, trust: 'team', mode: 'ro', enabled: true, pinnedRef: null, authRef: null, tags: [], packId: 'pack-a' },
      { id: 'pack-b', backend: 'static', transport: 'static-fs', uri: packB, trust: 'team', mode: 'ro', enabled: true, pinnedRef: null, authRef: null, tags: [], packId: 'pack-b' },
    ];
    fs.writeFileSync(path.join(sandbox.kbHome, 'sources.jsonl'), serializeJsonl(rows, { schema: 'source' }), { encoding: 'utf8', mode: 0o600 });

    const client = makeHandler(sandbox.kbHome);
    await client.init();

    const defaultPage = await client.callTool('kb_search', {});
    assert.equal(defaultPage.isError, false, JSON.stringify(defaultPage.data));
    assert.equal(defaultPage.data.entries.length, 20);
    assert.equal(defaultPage.meta.truncated, true);
    assert.equal(defaultPage.meta.truncatedBy, 'limit');
    assert.equal(defaultPage.meta.totalMatches, 30);
    assert.equal(typeof defaultPage.meta.nextCursor, 'string');

    const tooLarge = await client.callTool('kb_search', { limit: 51 });
    assert.equal(tooLarge.isError, true);
    assert.equal(tooLarge.data.error.code, 'KB_INVALID_TOOL_ARGS');

    const first = await client.callTool('kb_search', { sortBy: 'id', limit: 3 });
    assert.equal(first.meta.truncatedBy, 'limit');
    const ids = first.data.entries.map((entry) => entry.id);
    let cursor = first.meta.nextCursor;
    while (cursor) {
      const page = await client.callTool('kb_search', { sortBy: 'id', limit: 3, cursor });
      for (const entry of page.data.entries) ids.push(entry.id);
      cursor = page.meta.nextCursor;
    }
    assert.equal(ids.length, 30);
    assert.equal(new Set(ids).size, 30, 'paging must return every id exactly once with no duplicates');
    assert.deepEqual(ids, [...ids].sort());

    const projection = await client.callTool('kb_search', {
      fields: ['id', 'title'],
      limit: 2,
      sortBy: 'id',
    });
    assert.deepEqual(Object.keys(projection.data.entries[0]).sort(), ['id', 'title']);

    const phrase = await client.callTool('kb_search', { phrase: 'exact phrase pack-a 1' });
    assert.equal(phrase.data.entries.length, 1);
    assert.equal(phrase.data.entries[0].id, 'pack-a/entry-01');
    const dated = await client.callTool('kb_search', {
      updatedAfter: '2026-12-30T11:59:00Z',
      updatedBefore: '2026-12-30T12:00:00Z',
      sortBy: 'updatedAt',
    });
    assert.equal(dated.data.entries.length, 4);

    const brief = await runKb(['--home', sandbox.kbHome, 'catalog', 'brief', '--json']);
    assert.equal(brief.code, 0, brief.stderr);
    const briefRows = parseJson(brief.stdout).packs;
    assert.equal(briefRows.length, 2);
    assert.equal(briefRows.every((row) => row.mounted === true && row.packId.startsWith('pack-')), true);
    const facets = await runKb(['--home', sandbox.kbHome, 'catalog', 'facets', '--pack', 'pack-a', '--json']);
    assert.equal(facets.code, 0, facets.stderr);
    assert.equal(parseJson(facets.stdout).facets.category.operations, 8);
  } finally {
    sandbox.cleanup();
  }
});

test('PA-045/P1-2: kb_sources_list stays within 4,096 B with 12+ long-URI sources and reports maxBytes truncation', async () => {
  const sandbox = makeSandbox('kb-sources-cap-');
  try {
    const baseDir = path.join(sandbox.root, 'sources-with-a-very-long-directory-name-for-cap-check');
    fs.mkdirSync(baseDir, { recursive: true });
    const rows = [];
    for (let i = 0; i < 20; i += 1) {
      const packId = `source-${String(i).padStart(2, '0')}`;
      const dir = path.join(baseDir, `${packId}-${'x'.repeat(30)}`);
      fs.mkdirSync(dir, { recursive: true });
      const manifest = {
        schemaVersion: 1,
        packId,
        title: `Pack Title ${i}`,
        version: '1.0.0',
        trust: 'team',
        entryCount: 0,
        updatedAt: '2026-12-30T10:00:00Z',
      };
      fs.writeFileSync(path.join(dir, 'pack.jsonl'), serializeJsonl([manifest], { schema: 'pack' }), 'utf8');
      rows.push({
        id: packId,
        backend: 'static',
        transport: 'static-fs',
        uri: dir,
        trust: 'team',
        mode: 'ro',
        enabled: true,
        pinnedRef: null,
        authRef: null,
        tags: [],
        packId,
      });
    }
    fs.writeFileSync(path.join(sandbox.kbHome, 'sources.jsonl'), serializeJsonl(rows, { schema: 'source' }), {
      encoding: 'utf8',
      mode: 0o600,
    });
    const client = makeHandler(sandbox.kbHome);
    await client.init();
    const res = await client.callTool('kb_sources_list', {});
    assert.equal(res.isError, false, JSON.stringify(res.data));
    assert.ok(res.payloadBytes <= 4096, `kb_sources_list payload ${res.payloadBytes} B exceeds 4096 B`);
    assert.equal(res.meta.truncated, true);
    assert.equal(res.meta.truncatedBy, 'maxBytes');
    assert.equal(res.meta.totalMatches, 20);
    assert.equal(res.data.counts.sources, 20);
    assert.ok(res.data.sources.length < 20);
  } finally {
    sandbox.cleanup();
  }
});

test('PA-045: cursor is opaque, bound to query + index revision, and fails KB_CURSOR_STALE after a write', async () => {
  const sandbox = makeSandbox('kb-pull-stale-');
  try {
    const packDir = path.join(sandbox.root, 'pack');
    makePack(packDir, 'pack-a', 10);
    fs.writeFileSync(
      path.join(sandbox.kbHome, 'sources.jsonl'),
      serializeJsonl(
        [{ id: 'pack-a', backend: 'static', transport: 'static-fs', uri: packDir, trust: 'team', mode: 'ro', enabled: true, pinnedRef: null, authRef: null, tags: [], packId: 'pack-a' }],
        { schema: 'source' }
      ),
      { encoding: 'utf8', mode: 0o600 }
    );
    const client = makeHandler(sandbox.kbHome);
    await client.init();
    const page = await client.callTool('kb_search', { sortBy: 'id', limit: 3 });
    assert.equal(page.meta.truncatedBy, 'limit');
    assert.match(page.meta.nextCursor, /^[A-Za-z0-9_-]+$/);

    const malformed = await client.callTool('kb_search', { cursor: 'not*base64' });
    assert.equal(malformed.isError, true);
    assert.equal(malformed.data.error.code, 'KB_INVALID_TOOL_ARGS');

    const mdPath = path.join(packDir, 'entries', 'entry-00.md');
    const original = fs.readFileSync(mdPath, 'utf8');
    fs.writeFileSync(mdPath, original.replace('# Entry 0', '# Entry 0 Updated'), 'utf8');
    buildPackIndexes(packDir, { write: true });
    const stale = await client.callTool('kb_search', { sortBy: 'id', limit: 3, cursor: page.meta.nextCursor });
    assert.equal(stale.isError, true);
    assert.equal(stale.data.error.code, 'KB_CURSOR_STALE');
  } finally {
    sandbox.cleanup();
  }
});

test('PA-045: maxBytes cuts mid-page with truncatedBy maxBytes and cursor resumes without skip or repeat', async () => {
  const sandbox = makeSandbox('kb-pull-bytes-');
  try {
    const packDir = path.join(sandbox.root, 'pack');
    makePack(packDir, 'pack-a', 12);
    fs.writeFileSync(
      path.join(sandbox.kbHome, 'sources.jsonl'),
      serializeJsonl(
        [{ id: 'pack-a', backend: 'static', transport: 'static-fs', uri: packDir, trust: 'team', mode: 'ro', enabled: true, pinnedRef: null, authRef: null, tags: [], packId: 'pack-a' }],
        { schema: 'source' }
      ),
      { encoding: 'utf8', mode: 0o600 }
    );
    const client = makeHandler(sandbox.kbHome);
    await client.init();
    const first = await client.callTool('kb_search', { sortBy: 'id', limit: 20, maxBytes: 1200 });
    assert.equal(first.meta.truncated, true);
    assert.equal(first.meta.truncatedBy, 'maxBytes');
    assert.ok(first.meta.nextCursor);
    assert.ok(first.meta.bytes <= 1200);
    const ids = first.data.entries.map((entry) => entry.id);
    let cursor = first.meta.nextCursor;
    while (cursor) {
      const next = await client.callTool('kb_search', { sortBy: 'id', limit: 20, maxBytes: 1200, cursor });
      for (const entry of next.data.entries) ids.push(entry.id);
      cursor = next.meta.nextCursor;
    }
    assert.equal(new Set(ids).size, ids.length, 'maxBytes paging must have no duplicates');
    assert.equal(ids.length, 12);
  } finally {
    sandbox.cleanup();
  }
});

test('PA-045: kb_context requires --budget and reports omitted content deterministically', async () => {
  const sandbox = makeSandbox('kb-pull-context-');
  try {
    const packDir = path.join(sandbox.root, 'pack');
    makePack(packDir, 'pack-a', 4);
    fs.writeFileSync(
      path.join(sandbox.kbHome, 'sources.jsonl'),
      serializeJsonl(
        [{ id: 'pack-a', backend: 'static', transport: 'static-fs', uri: packDir, trust: 'team', mode: 'ro', enabled: true, pinnedRef: null, authRef: null, tags: [], packId: 'pack-a' }],
        { schema: 'source' }
      ),
      { encoding: 'utf8', mode: 0o600 }
    );
    const client = makeHandler(sandbox.kbHome);
    await client.init();
    const missing = await client.callTool('kb_context', {});
    assert.equal(missing.isError, true);
    assert.equal(missing.data.error.code, 'KB_BUDGET_REQUIRED');
    const cliMissing = await runKb(['--home', sandbox.kbHome, '--json', 'catalog', 'context']);
    assert.equal(cliMissing.code, 1);
    assert.equal(parseJson(cliMissing.stdout).error.code, 'KB_BUDGET_REQUIRED');

    const filled = await client.callTool('kb_context', { budget: 2000 });
    assert.equal(filled.isError, false, JSON.stringify(filled.data));
    assert.equal(filled.data.budget, 2000);
    assert.ok(Array.isArray(filled.data.packs));
    assert.ok(Array.isArray(filled.data.items));
    assert.equal(typeof filled.data.omitted.entries, 'number');
  } finally {
    sandbox.cleanup();
  }
});
