import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';

import { serializeJsonl } from '../../src/core/jsonl.mjs';
import { extractSection, scanMarkdown } from '../../src/core/markdown-scan.mjs';
import { createRequestHandler } from '../../src/mcp/stdio-server.mjs';
import { createCoreToolDispatcher } from '../../src/mcp/tools.mjs';
import { createFixturePack, makeSandbox } from '../cli/helpers.mjs';

function setupReadSandbox(entries) {
  const sandbox = makeSandbox('kb-read-');
  const packDir = path.join(sandbox.root, 'pack');
  createFixturePack(packDir, { packId: 'read-pack', title: 'Read Pack', trust: 'team', entries });
  fs.writeFileSync(
    path.join(sandbox.kbHome, 'sources.jsonl'),
    serializeJsonl(
      [{ id: 'read-pack', backend: 'static', transport: 'static-fs', uri: packDir, trust: 'team', mode: 'ro', enabled: true, pinnedRef: null, authRef: null, tags: [], packId: 'read-pack' }],
      { schema: 'source' }
    ),
    { encoding: 'utf8', mode: 0o600 }
  );
  const dispatcher = createCoreToolDispatcher({ home: sandbox.kbHome, useDaemon: false });
  const handler = createRequestHandler({ dispatcher, version: '0.1.0', env: {}, log: () => {} });
  let nextId = 1;
  async function callTool(name, args = {}) {
    const response = await handler({
      jsonrpc: '2.0',
      id: nextId++,
      method: 'tools/call',
      params: { name, arguments: args },
    });
    const result = response.result;
    const text = result.content[0].text;
    return {
      isError: result.isError === true,
      data: JSON.parse(text),
      meta: JSON.parse(result.content[result.content.length - 1].text)._meta,
      payloadBytes: Buffer.byteLength(text, 'utf8'),
    };
  }
  async function init() {
    await handler({
      jsonrpc: '2.0',
      id: nextId++,
      method: 'initialize',
      params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 't', version: '1' } },
    });
  }
  return { sandbox, init, callTool };
}

test('PA-046: shared scanner skips fenced and indented code, resolves duplicate slugs, and counts header line', async () => {
  const body = [
    '# Top Heading',
    '```js',
    '# Hidden Fenced',
    '```',
    '',
    '    # Hidden Indented',
    '',
    '## Repeat',
    '## Repeat',
    '~~~',
    '# Hidden Tilde',
    '~~~',
    '',
  ].join('\n');
  const doc = `<!-- kb: {"id":"read-pack/scanner","title":"Scanner","category":"guide","tags":["scan"],"phrases":["scanner"],"updatedAt":"2026-12-30T10:00:00Z"} -->\n${body}`;
  const scan = scanMarkdown(doc);
  assert.deepEqual(
    scan.headings.map((heading) => ({ level: heading.level, slug: heading.slug, line: heading.line })),
    [
      { level: 1, slug: 'top-heading', line: 2 },
      { level: 2, slug: 'repeat', line: 9 },
      { level: 2, slug: 'repeat-2', line: 10 },
    ]
  );
  assert.equal(extractSection(doc, 'top-heading').content.includes('Hidden Fenced'), true);
  assert.equal(extractSection(doc, 'repeat-2').content.startsWith('## Repeat'), true);
});

test('PA-046: kb_read outline, section, line-range and maxBytes UTF-8-safe truncation with nextCursor', async () => {
  const bigBody = [
    '# Big Entry',
    '😀'.repeat(3000),
    '',
    '## Alpha',
    'Alpha paragraph text.',
    '',
    '## Beta',
    'Beta paragraph text.',
    '',
  ].join('\n');
  const outlineBody = [
    '# Top',
    '```',
    '# Fenced Hidden',
    '```',
    '',
    '    # Indented Hidden',
    '',
    '## Repeat',
    '## Repeat',
    '',
  ].join('\n');
  const entries = [
    {
      relPath: 'entries/large.md',
      header: {
        id: 'read-pack/large',
        title: 'Large Entry',
        category: 'guide',
        tags: ['big'],
        phrases: ['big entry'],
        updatedAt: '2026-12-30T10:00:00Z',
      },
      bodyMd: bigBody,
    },
    {
      relPath: 'entries/outline.md',
      header: {
        id: 'read-pack/outline',
        title: 'Outline Entry',
        category: 'guide',
        tags: ['outline'],
        phrases: ['outline entry'],
        updatedAt: '2026-12-30T10:00:00Z',
      },
      bodyMd: outlineBody,
    },
  ];
  const { sandbox, init, callTool } = setupReadSandbox(entries);
  try {
    await init();
    const outline = await callTool('kb_read', { sourceId: 'read-pack', entryId: 'read-pack/outline', outline: true });
    assert.equal(outline.isError, false, JSON.stringify(outline.data));
    assert.deepEqual(outline.data.outline.map((h) => h.slug), ['top', 'repeat', 'repeat-2']);
    assert.equal(outline.data.outline.some((h) => h.slug.includes('hidden')), false);

    const section = await callTool('kb_read', {
      sourceId: 'read-pack',
      entryId: 'read-pack/large',
      section: 'beta',
    });
    assert.equal(section.isError, false, JSON.stringify(section.data));
    assert.match(section.data.content, /Beta paragraph text/);

    const range = await callTool('kb_read', {
      sourceId: 'read-pack',
      entryId: 'read-pack/large',
      lineRange: '6:9',
    });
    assert.equal(range.isError, false, JSON.stringify(range.data));
    assert.match(range.data.content, /## Beta/);

    const capped = await callTool('kb_read', {
      sourceId: 'read-pack',
      entryId: 'read-pack/large',
      maxBytes: 2048,
    });
    assert.equal(capped.isError, false, JSON.stringify(capped.data));
    assert.ok(capped.payloadBytes <= 2048, `payload bytes ${capped.payloadBytes} exceed maxBytes`);
    assert.equal(capped.meta.truncated, true);
    assert.equal(capped.meta.truncatedBy, 'maxBytes');
    assert.equal(typeof capped.meta.nextCursor, 'string');
    assert.equal(capped.data.content.includes('\uFFFD'), false);
    assert.equal(capped.data.content.includes('\uFFFE'), false);

    const next = await callTool('kb_read', {
      sourceId: 'read-pack',
      entryId: 'read-pack/large',
      maxBytes: 2048,
      cursor: capped.meta.nextCursor,
    });
    assert.equal(next.isError, false, JSON.stringify(next.data));
    assert.ok(next.payloadBytes <= 2048);
    assert.notEqual(next.data.content, capped.data.content);

    const defaultCap = await callTool('kb_read', {
      sourceId: 'read-pack',
      entryId: 'read-pack/large',
    });
    assert.equal(defaultCap.meta.truncatedBy, 'maxBytes');
    assert.ok(defaultCap.payloadBytes <= 8192);

    const impossible = await callTool('kb_read', {
      sourceId: 'read-pack',
      entryId: 'read-pack/large',
      maxBytes: 1,
    });
    assert.equal(impossible.isError, true);
    assert.equal(impossible.data.error.code, 'KB_INVALID_TOOL_ARGS');
  } finally {
    sandbox.cleanup();
  }
});
