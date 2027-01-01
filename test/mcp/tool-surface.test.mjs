import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { writeMcpConfig } from '../../src/bootstrap/mcp-writers.mjs';
import { upsertSource } from '../../src/config/registries.mjs';
import { SCHEMAS, TOOL_SURFACE_SCHEMA, validateSchema } from '../../src/core/schemas.mjs';
import { resolveToolProfile } from '../../src/mcp/runtime.mjs';
import { createRequestHandler, runStdioServer } from '../../src/mcp/stdio-server.mjs';
import { MemoryTokenStore, TokenWall } from '../../src/mcp/token-wall.mjs';
import {
  CORE_MCP_TOOLS,
  CORE_TOOL_NAMES,
  TOOL_SURFACES,
  createCoreToolDispatcher,
  validateToolSurface,
} from '../../src/mcp/tools.mjs';
import { KB_BIN, createFixturePack, makeSandbox } from '../cli/helpers.mjs';

const READ_TOOLS = [
  'kb_sources_list',
  'kb_search',
  'kb_read',
  'kb_context',
  'kb_source_doctor',
];

async function initHandler(handler) {
  const res = await handler({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'tool-surface-test', version: '1.0.0' },
    },
  });
  assert.equal(res.error, undefined);
  return res.result;
}

async function callHandlerTool(handler, id, name, args = {}) {
  const res = await handler({
    jsonrpc: '2.0',
    id,
    method: 'tools/call',
    params: { name, arguments: args },
  });
  assert.equal(res.error, undefined, `unexpected JSON-RPC error: ${JSON.stringify(res.error)}`);
  const text = res.result.content?.[0]?.text ?? '';
  return {
    raw: res.result,
    isError: res.result.isError === true,
    data: text ? JSON.parse(text) : null,
  };
}

describe('PU-P2-16: TOOL_SURFACE_SCHEMA, profiles, scope, confirm, unified token, workspace containment', () => {
  it('PA-065: validates TOOL_SURFACE_SCHEMA on all 14 tools and rejects invalid surfaces', () => {
    assert.equal(SCHEMAS.toolSurface, TOOL_SURFACE_SCHEMA);
    assert.equal(TOOL_SURFACE_SCHEMA.$id, 'kb://schemas/toolSurface');
    assert.equal(CORE_TOOL_NAMES.length, 14);

    for (const tool of CORE_MCP_TOOLS) {
      const surface = TOOL_SURFACES[tool.name];
      assert.ok(surface, `missing surface for ${tool.name}`);
      const res = validateSchema('toolSurface', surface);
      assert.equal(res.ok, true, `${tool.name} surface invalid: ${JSON.stringify(res.errors)}`);
      assert.equal('access' in tool, false, `${tool.name} must not expose access in tools/list`);
      assert.equal('requiresScope' in tool, false, `${tool.name} must not expose requiresScope in tools/list`);
      assert.equal('confirm' in tool, false, `${tool.name} must not expose confirm in tools/list`);
      assert.equal('workspaceBound' in tool, false, `${tool.name} must not expose workspaceBound in tools/list`);
    }

    assert.throws(
      () =>
        validateToolSurface({
          name: 'dup_scope',
          access: 'read',
          requiresScope: ['sourceId', 'sourceId'],
          confirm: 'none',
          workspaceBound: false,
        }),
      { code: 'KB_TOOL_SURFACE_INVALID' }
    );

    assert.throws(
      () =>
        validateToolSurface({
          name: 'bad_access',
          access: 'admin',
          requiresScope: ['sourceId'],
          confirm: 'none',
          workspaceBound: true,
        }),
      { code: 'KB_TOOL_SURFACE_INVALID' }
    );

    assert.throws(
      () =>
        validateToolSurface({
          name: 'unbound_write',
          access: 'write',
          requiresScope: ['sourceId'],
          confirm: 'exact-id',
          workspaceBound: false,
        }),
      { code: 'KB_TOOL_SURFACE_INVALID' }
    );
  });

  it('PA-065: default profile lists 5 read tools only, hides writes, and enforces KB_WRITE_SURFACE_DISABLED on opted-in dispatcher', async () => {
    const sandbox = makeSandbox('kb-surface-ro-');
    try {
      const packDir = path.join(sandbox.root, 'local-pack');
      createFixturePack(packDir, { packId: 'local-pack', title: 'Local Pack', trust: 'local' });
      const bareDir = path.join(sandbox.root, 'notes.git');

      const roDispatcher = createCoreToolDispatcher({
        home: sandbox.kbHome,
        env: {},
        enforceMcpProfile: true,
        useDaemon: false,
      });
      const roHandler = createRequestHandler({
        dispatcher: roDispatcher,
        version: '0.1.0',
        env: {},
        log: () => {},
      });
      await initHandler(roHandler);

      const listRes = await roHandler({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
      const roTools = listRes.result.tools;
      const roNames = roTools.map((t) => t.name);
      assert.equal(roTools.length, 5);
      assert.deepEqual([...roNames].sort(), [...READ_TOOLS].sort());
      assert.ok(roNames.includes('kb_context'));
      assert.ok(roNames.includes('kb_source_doctor'));
      const roBytes = Buffer.byteLength(JSON.stringify(listRes.result), 'utf8');
      assert.ok(roBytes <= 8_192, `read-only tools/list ${roBytes} B exceeds 8192 B`);

      for (const blocked of ['kb_entry_save', 'kb_source_remove']) {
        const res = await callHandlerTool(roHandler, 3, blocked, {});
        assert.equal(res.isError, true);
        assert.equal(res.data.error.code, 'KB_TOOL_NOT_AVAILABLE_IN_PROFILE');
        assert.notEqual(res.data.error.code, 'KB_INVALID_TOOL_ARGS');

        await assert.rejects(
          () => roDispatcher.dispatch(blocked, {}),
          (err) => {
            assert.equal(err.code, 'KB_WRITE_SURFACE_DISABLED');
            assert.match(err.message, /KB_MCP_ENABLE_WRITES/);
            assert.match(err.message, /KB_MCP_WORKSPACE_ROOT/);
            assert.equal(err.message.includes(sandbox.root), false);
            return true;
          }
        );
      }

      // KB_MCP_ENABLE_WRITES=1 without KB_MCP_WORKSPACE_ROOT stays read-only
      const partialEnv = { KB_MCP_ENABLE_WRITES: '1' };
      const partialProfile = resolveToolProfile(partialEnv);
      assert.equal(partialProfile.profile, 'read-only');
      assert.deepEqual(partialProfile.missing, ['KB_MCP_WORKSPACE_ROOT']);

      const partialDispatcher = createCoreToolDispatcher({
        home: sandbox.kbHome,
        env: partialEnv,
        enforceMcpProfile: true,
        useDaemon: false,
      });
      await assert.rejects(
        () => partialDispatcher.dispatch('kb_source_init', { id: 'x', dir: bareDir }),
        (err) => {
          assert.equal(err.code, 'KB_WRITE_SURFACE_DISABLED');
          assert.match(err.message, /KB_MCP_WORKSPACE_ROOT/);
          return true;
        }
      );

      // enforceMcpProfile: false keeps CLI baseline behavior (one-step local save + unscoped search)
      const cliDispatcher = createCoreToolDispatcher({
        home: sandbox.kbHome,
        env: {},
        enforceMcpProfile: false,
        useDaemon: false,
      });
      await cliDispatcher.dispatch('kb_source_init', { id: 'cli-notes', dir: bareDir });
      const saved = await cliDispatcher.dispatch('kb_entry_save', {
        sourceId: 'cli-notes',
        entryId: 'cli-notes/item',
        title: 'CLI Item',
        category: 'ops',
        bodyMd: '# CLI\n',
      });
      assert.equal(saved.result.ok, true);

      upsertSource(
        {
          id: 'static-one',
          backend: 'static',
          transport: 'static-fs',
          uri: packDir,
          trust: 'local',
          mode: 'ro',
          enabled: true,
          pinnedRef: null,
          authRef: null,
          tags: [],
          packId: 'local-pack',
        },
        { home: sandbox.kbHome }
      );
      const searchAll = await cliDispatcher.dispatch('kb_search', {});
      assert.equal(searchAll.sources.length, 2);
    } finally {
      sandbox.cleanup();
    }
  });

  it('PA-065/PA-067: write profile lists 14 tools within 8,192 B and harness MCP writers emit neither opt-in env var', async () => {
    const sandbox = makeSandbox('kb-surface-wr-');
    try {
      const wsDir = path.join(sandbox.root, 'ws');
      fs.mkdirSync(wsDir, { recursive: true });
      const env = { KB_MCP_ENABLE_WRITES: '1', KB_MCP_WORKSPACE_ROOT: wsDir };

      const dispatcher = createCoreToolDispatcher({
        home: sandbox.kbHome,
        env,
        enforceMcpProfile: true,
        useDaemon: false,
      });
      const handler = createRequestHandler({
        dispatcher,
        version: '0.1.0',
        env,
        log: () => {},
      });
      await initHandler(handler);

      const listRes = await handler({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
      assert.equal(listRes.result.tools.length, 14);
      const writeBytes = Buffer.byteLength(JSON.stringify(listRes.result), 'utf8');
      assert.ok(writeBytes <= 8_192, `write tools/list ${writeBytes} B exceeds 8192 B`);

      for (const tool of listRes.result.tools) {
        const surface = TOOL_SURFACES[tool.name];
        if (surface.access === 'write' || surface.access === 'destructive') {
          assert.ok(tool.inputSchema.properties.confirm, `${tool.name} must declare confirm`);
          assert.equal(tool.inputSchema.required.includes('confirm'), false, `${tool.name} confirm must be optional`);
        }
      }

      const cfgPath = path.join(wsDir, 'mcp.json');
      await writeMcpConfig(
        'json-mcpServers',
        { command: process.execPath, args: [KB_BIN, 'mcp'], env: { KB_HOME: sandbox.kbHome } },
        { filePath: cfgPath }
      );
      const rendered = fs.readFileSync(cfgPath, 'utf8');
      assert.equal(rendered.includes('KB_MCP_ENABLE_WRITES'), false);
      assert.equal(rendered.includes('KB_MCP_WORKSPACE_ROOT'), false);
    } finally {
      sandbox.cleanup();
    }
  });

  it('PA-066/PA-067: enforces explicit scope, label ambiguity, exact confirm, unified dryRunToken, and workspace containment', async () => {
    const sandbox = makeSandbox('kb-surface-gates-');
    try {
      const wsDir = path.join(sandbox.root, 'workspace');
      const outsideDir = path.join(sandbox.root, 'outside');
      const separateKbHome = path.join(sandbox.root, 'external-kb-home');
      fs.mkdirSync(wsDir, { recursive: true });
      fs.mkdirSync(outsideDir, { recursive: true });
      fs.mkdirSync(separateKbHome, { recursive: true, mode: 0o700 });

      const insidePack = path.join(wsDir, 'inside-pack');
      const packB = path.join(wsDir, 'pack-b');
      const packC = path.join(wsDir, 'pack-c');
      createFixturePack(insidePack, { packId: 'inside-pack', title: 'Inside Pack', trust: 'local' });
      createFixturePack(packB, { packId: 'pack-b', title: 'Pack B', trust: 'local' });
      createFixturePack(packC, { packId: 'pack-c', title: 'Pack C', trust: 'local' });
      const outsidePack = path.join(outsideDir, 'outside-pack');
      createFixturePack(outsidePack, { packId: 'outside-pack', title: 'Outside Pack', trust: 'local' });

      const symlinkEscape = path.join(wsDir, 'escape-link');
      fs.symlinkSync(outsidePack, symlinkEscape);

      const env = { KB_MCP_ENABLE_WRITES: '1', KB_MCP_WORKSPACE_ROOT: wsDir };
      let nowMs = 1_700_000_000_000;
      const wall = new TokenWall({ store: new MemoryTokenStore(), now: () => nowMs });
      const dispatcher = createCoreToolDispatcher({
        home: separateKbHome,
        env,
        wall,
        enforceMcpProfile: true,
        useDaemon: false,
      });

      // Init local bare repo inside workspace while kbHome lies outside workspace
      const insideBare = path.join(wsDir, 'notes.git');
      const initPreview = await dispatcher.dispatch('kb_source_init', {
        id: 'notes',
        dir: insideBare,
        confirm: 'notes',
        dryRun: true,
      });
      assert.equal(initPreview.dryRun, true);
      const initDone = await dispatcher.dispatch('kb_source_init', {
        id: 'notes',
        dir: insideBare,
        confirm: 'notes',
        dryRunToken: initPreview.dryRunToken,
      });
      assert.equal(initDone.confirmed, true);
      const sourcesPath = path.join(separateKbHome, 'sources.jsonl');
      assert.equal(fs.existsSync(sourcesPath), true);
      const beforeSources = fs.readFileSync(sourcesPath, 'utf8');
      assert.match(beforeSources, /"id":"notes"/);

      // Outside path and symlink escape fail KB_PATH_OUTSIDE_WORKSPACE and leave sources.jsonl untouched
      const outsideBare = path.join(outsideDir, 'escaped.git');
      await assert.rejects(
        () => dispatcher.dispatch('kb_source_init', { id: 'esc', dir: outsideBare, confirm: 'esc', dryRun: true }),
        { code: 'KB_PATH_OUTSIDE_WORKSPACE' }
      );
      assert.equal(fs.existsSync(outsideBare), false);

      await assert.rejects(
        () =>
          dispatcher.dispatch('kb_source_add', {
            id: 'esc-add',
            backend: 'static',
            transport: 'static-fs',
            uri: symlinkEscape,
            trust: 'local',
            mode: 'ro',
            confirm: 'esc-add',
            dryRun: true,
          }),
        { code: 'KB_PATH_OUTSIDE_WORKSPACE' }
      );
      assert.equal(fs.readFileSync(sourcesPath, 'utf8'), beforeSources);

      // Add three sources (two sharing a label for ambiguity check)
      for (const [id, uri, label] of [
        ['src-a', insidePack, 'shared-label'],
        ['src-b', packB, 'shared-label'],
        ['src-c', packC, 'unique-label'],
      ]) {
        const preview = await dispatcher.dispatch('kb_source_add', {
          id,
          backend: 'static',
          transport: 'static-fs',
          uri,
          trust: 'local',
          mode: 'ro',
          label,
          confirm: id,
          dryRun: true,
        });
        await dispatcher.dispatch('kb_source_add', {
          id,
          backend: 'static',
          transport: 'static-fs',
          uri,
          trust: 'local',
          mode: 'ro',
          label,
          confirm: id,
          dryRunToken: preview.dryRunToken,
        });
      }

      // Scope required on kb_search and kb_sync
      await assert.rejects(() => dispatcher.dispatch('kb_search', {}), { code: 'KB_SCOPE_TARGET_REQUIRED' });
      await assert.rejects(() => dispatcher.dispatch('kb_sync', {}), { code: 'KB_SCOPE_TARGET_REQUIRED' });

      // Ambiguous label vs unknown target vs unique label
      await assert.rejects(
        () => dispatcher.dispatch('kb_search', { sourceId: 'shared-label' }),
        { code: 'KB_AMBIGUOUS_TARGET' }
      );
      await assert.rejects(
        () => dispatcher.dispatch('kb_search', { sourceId: 'does-not-exist' }),
        { code: 'KB_TARGET_NOT_FOUND' }
      );
      const uniqueSearch = await dispatcher.dispatch('kb_search', { sourceId: 'unique-label' });
      assert.equal(uniqueSearch.sources.length, 1);
      assert.equal(uniqueSearch.sources[0].scope.sourceId, 'src-c');

      // Handler-level confirm checks on kb_entry_remove
      const saveArgs = {
        sourceId: 'notes',
        entryId: 'notes/item-one',
        title: 'Item One',
        category: 'ops',
        bodyMd: '# Item One\n',
        confirm: 'notes/item-one',
      };
      const saveDry = await dispatcher.dispatch('kb_entry_save', { ...saveArgs, dryRun: true });
      await dispatcher.dispatch('kb_entry_save', { ...saveArgs, dryRunToken: saveDry.dryRunToken });

      // Missing confirm -> KB_CONFIRM_REQUIRED (never KB_INVALID_TOOL_ARGS)
      await assert.rejects(
        () => dispatcher.dispatch('kb_entry_remove', { sourceId: 'notes', entryId: 'notes/item-one' }),
        (err) => {
          assert.equal(err.code, 'KB_CONFIRM_REQUIRED');
          assert.equal(err.message.includes('notes/item-one'), false);
          return true;
        }
      );
      // Non-string confirm -> KB_INVALID_TOOL_ARGS
      await assert.rejects(
        () =>
          dispatcher.dispatch('kb_entry_remove', {
            sourceId: 'notes',
            entryId: 'notes/item-one',
            confirm: 42,
          }),
        { code: 'KB_INVALID_TOOL_ARGS' }
      );
      // Wrong confirm -> KB_CONFIRM_MISMATCH (does not echo expected id)
      await assert.rejects(
        () =>
          dispatcher.dispatch('kb_entry_remove', {
            sourceId: 'notes',
            entryId: 'notes/item-one',
            confirm: 'wrong-id',
          }),
        (err) => {
          assert.equal(err.code, 'KB_CONFIRM_MISMATCH');
          assert.equal(err.message.includes('notes/item-one'), false);
          return true;
        }
      );

      // Two-step token checks: mismatch, expiry, replay, and entryId attachment binding
      const rmArgs = { sourceId: 'notes', entryId: 'notes/item-one', reason: 'cleanup', confirm: 'notes/item-one' };
      const rmDry = await dispatcher.dispatch('kb_entry_remove', { ...rmArgs, dryRun: true });

      // Changed argument fails KB_TOKEN_MISMATCH
      await assert.rejects(
        () =>
          dispatcher.dispatch('kb_entry_remove', {
            ...rmArgs,
            reason: 'duplicate',
            dryRunToken: rmDry.dryRunToken,
          }),
        { code: 'KB_TOKEN_MISMATCH' }
      );

      // EntryId binding in precheck
      assert.throws(
        () => wall.precheck(rmDry.dryRunToken, 'kb_entry_remove', { sourceId: 'notes', entryId: 'notes/other' }),
        { code: 'KB_TOKEN_MISMATCH' }
      );

      // Confirm succeeds once, replay fails KB_TOKEN_REPLAY
      const rmDone = await dispatcher.dispatch('kb_entry_remove', { ...rmArgs, dryRunToken: rmDry.dryRunToken });
      assert.equal(rmDone.confirmed, true);
      await assert.rejects(
        () => dispatcher.dispatch('kb_entry_remove', { ...rmArgs, dryRunToken: rmDry.dryRunToken }),
        { code: 'KB_TOKEN_REPLAY' }
      );

      // Expired token fails KB_TOKEN_EXPIRED
      const expArgs = {
        sourceId: 'notes',
        entryId: 'notes/exp-item',
        title: 'Exp',
        category: 'ops',
        bodyMd: '# Exp\n',
        confirm: 'notes/exp-item',
      };
      const expDry = await dispatcher.dispatch('kb_entry_save', { ...expArgs, dryRun: true });
      nowMs += 6 * 60 * 1000;
      await assert.rejects(
        () => dispatcher.dispatch('kb_entry_save', { ...expArgs, dryRunToken: expDry.dryRunToken }),
        { code: 'KB_TOKEN_EXPIRED' }
      );

      // Scope echo + _meta.kb <= 256 B via request handler
      const handler = createRequestHandler({ dispatcher, version: '0.1.0', env, log: () => {} });
      await initHandler(handler);

      const multiSearch = await callHandlerTool(handler, 10, 'kb_search', { allSources: true });
      assert.equal(multiSearch.isError, false);
      assert.ok(multiSearch.data.sources.length >= 3);
      for (const row of multiSearch.data.sources) {
        assert.ok(row.scope && typeof row.scope.sourceId === 'string');
        assert.equal(row.scope.instance, 'default');
        assert.equal('scope' in multiSearch.raw._meta.kb, false);
      }
      const searchMetaBytes = Buffer.byteLength(JSON.stringify(multiSearch.raw._meta.kb), 'utf8');
      assert.ok(searchMetaBytes <= 256, `search _meta.kb ${searchMetaBytes} B exceeds 256 B`);

      const readRes = await callHandlerTool(handler, 11, 'kb_read', {
        sourceId: 'src-a',
        entryId: 'inside-pack/alpha',
      });
      assert.equal(readRes.isError, false);
      assert.equal(readRes.data.scope.sourceId, 'src-a');
      assert.equal(readRes.data.scope.packId, 'inside-pack');
      assert.equal(readRes.data.scope.instance, 'default');
      assert.equal('scope' in readRes.raw._meta.kb, false);
      const readMetaBytes = Buffer.byteLength(JSON.stringify(readRes.raw._meta.kb), 'utf8');
      assert.ok(readMetaBytes <= 256, `read _meta.kb ${readMetaBytes} B exceeds 256 B`);

      const doctorRes = await callHandlerTool(handler, 12, 'kb_source_doctor', { id: 'src-a' });
      assert.equal(doctorRes.isError, false);
      assert.equal(doctorRes.data.scope.sourceId, 'src-a');

      const ctxRes = await callHandlerTool(handler, 13, 'kb_context', { budget: 1000, sourceId: 'src-a' });
      assert.equal(ctxRes.isError, false);
      assert.equal(ctxRes.data.scope.sourceId, 'src-a');

      // runStdioServer wraps even an un-opted-in dispatcher so MCP stdio always enforces profile
      const rawCliDispatcher = createCoreToolDispatcher({
        home: separateKbHome,
        env: {},
        enforceMcpProfile: false,
        useDaemon: false,
      });
      const dummyStream = { on() {}, once() {}, off() {} };
      const stdioServer = runStdioServer({
        input: dummyStream,
        output: { write() {} },
        log: () => {},
        env: {},
        dispatcher: rawCliDispatcher,
      });
      await initHandler(stdioServer.handle);
      const stdioBlocked = await callHandlerTool(stdioServer.handle, 20, 'kb_entry_save', {});
      assert.equal(stdioBlocked.isError, true);
      assert.equal(stdioBlocked.data.error.code, 'KB_TOOL_NOT_AVAILABLE_IN_PROFILE');
      stdioServer.close();
    } finally {
      sandbox.cleanup();
    }
  });
});
