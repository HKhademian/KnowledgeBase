import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { upsertEndpoint, readEndpoints } from '../../src/config/registries.mjs';
import { ENDPOINT_SCHEMA, validateSchema } from '../../src/core/schemas.mjs';
import { KB_BATTERIES_METHOD, createRequestHandler } from '../../src/mcp/stdio-server.mjs';
import {
  CORE_MCP_TOOLS,
  createCoreToolDispatcher,
  toolsForProfile,
} from '../../src/mcp/tools.mjs';
import {
  CORE_TOOLS_MAX,
  RomEndpointError,
  TOOLS_LIST_MAX_BYTES,
  assertCoreToolBudget,
  projectRomEndpoints,
  validateRomToolNames,
  validateRomToolPrefix,
} from '../../src/rom/endpoint.mjs';

function makeTempHome() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'kb-rom-mcp-'));
}

describe('PA-070 / SEC-ROM-02: Separate ROM MCP servers, endpoints projection, and Core tools/list budget', () => {
  it('enforces Core tools/list <= 14 tools and <= 8,192 B in both read-only (5) and write (14) profiles', async () => {
    assert.equal(TOOLS_LIST_MAX_BYTES, 8_192);
    assert.equal(CORE_TOOLS_MAX, 14);
    assert.ok(CORE_MCP_TOOLS.length <= 14);
    assert.equal(CORE_MCP_TOOLS.length, 14);

    const roTools = toolsForProfile('read-only');
    assert.equal(roTools.length, 5);
    const roBudget = assertCoreToolBudget(roTools);
    assert.ok(roBudget.bytes <= 8192, `RO tools/list ${roBudget.bytes} B exceeds 8192 B`);

    const writeTools = toolsForProfile('write');
    assert.equal(writeTools.length, 14);
    const writeBudget = assertCoreToolBudget(writeTools);
    assert.ok(writeBudget.bytes <= 8192, `Write tools/list ${writeBudget.bytes} B exceeds 8192 B`);

    // Verify no ROM tool prefixes leak into Core tools/list
    for (const tool of CORE_MCP_TOOLS) {
      assert.ok(tool.name.startsWith('kb_'), `Core tool ${tool.name} must start with kb_`);
      assert.equal(tool.name.startsWith('recorder_'), false);
      assert.equal(tool.name.startsWith('vault_'), false);
    }

    // Verify live JSON-RPC tools/list for both profiles
    const home = makeTempHome();
    try {
      const dispatcher = createCoreToolDispatcher({ home, useDaemon: false });

      const roHandler = createRequestHandler({ dispatcher, toolProfile: 'read-only', env: {} });
      await roHandler({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
      const roListRes = await roHandler({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
      assert.equal(roListRes.result.tools.length, 5);
      assert.ok(Buffer.byteLength(JSON.stringify(roListRes.result), 'utf8') <= TOOLS_LIST_MAX_BYTES);

      const rwHandler = createRequestHandler({ dispatcher, toolProfile: 'write', env: {} });
      await rwHandler({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
      const rwListRes = await rwHandler({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
      assert.equal(rwListRes.result.tools.length, 14);
      assert.ok(Buffer.byteLength(JSON.stringify(rwListRes.result), 'utf8') <= TOOLS_LIST_MAX_BYTES);
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  it('SEC-ROM-02: validates endpoint romId/transport, rejects prose keys (description), and enforces <rom>_* prefixes', () => {
    assert.equal(ENDPOINT_SCHEMA.additionalProperties, false);
    assert.ok('romId' in ENDPOINT_SCHEMA.properties);
    assert.ok('transport' in ENDPOINT_SCHEMA.properties);
    assert.equal('description' in ENDPOINT_SCHEMA.properties, false);

    const recorderEp = {
      id: 'recorder-mcp',
      url: 'stdio://kb-rom-recorder',
      battery: 'recorder',
      profile: 'default',
      enabled: true,
      romId: 'recorder',
      transport: 'stdio',
      mcpToolPrefix: 'recorder_',
    };
    const vaultEp = {
      id: 'vault-mcp',
      url: 'https://127.0.0.1:9443/mcp',
      battery: 'vault',
      profile: 'default',
      enabled: true,
      romId: 'vault',
      transport: 'streamable-http',
      mcpToolPrefix: 'vault_',
    };

    assert.equal(validateSchema('endpoint', recorderEp).ok, true);
    assert.equal(validateSchema('endpoint', vaultEp).ok, true);

    // Reject prose key 'description' in endpoint schema and projection
    assert.equal(
      validateSchema('endpoint', { ...recorderEp, description: 'Prose is banned in endpoints.jsonl' }).ok,
      false
    );
    assert.throws(
      () => projectRomEndpoints([{ ...recorderEp, description: 'No prose' }]),
      (err) => err.code === 'KB_ROM_MANIFEST_INVALID'
    );

    // Enforce <rom>_* tool names and forbid kb_* in ROM servers
    assert.equal(validateRomToolPrefix('recorder', 'recorder_'), 'recorder_');
    assert.equal(validateRomToolPrefix('vault', 'vault_'), 'vault_');
    assert.deepEqual(
      validateRomToolNames('recorder', ['recorder_capture', 'recorder_status']),
      ['recorder_capture', 'recorder_status']
    );
    assert.deepEqual(
      validateRomToolNames('vault', ['vault_unlock', 'vault_get']),
      ['vault_unlock', 'vault_get']
    );
    assert.throws(
      () => validateRomToolNames('recorder', ['kb_search']),
      (err) => err instanceof RomEndpointError && err.code === 'KB_ROM_TOOL_NAMESPACE'
    );
    assert.throws(
      () => validateRomToolNames('vault', ['recorder_capture']),
      (err) => err instanceof RomEndpointError && err.code === 'KB_ROM_TOOL_NAMESPACE'
    );

    // Reject Core budget overflow or leaked ROM tool in Core
    assert.throws(
      () => assertCoreToolBudget([...CORE_MCP_TOOLS, { name: 'recorder_capture', description: 'x', inputSchema: {} }]),
      (err) => err instanceof RomEndpointError && err.code === 'KB_TOOLS_LIST_BUDGET'
    );
    assert.throws(
      () => assertCoreToolBudget([{ name: 'vault_unlock', description: 'x', inputSchema: {} }]),
      (err) => err instanceof RomEndpointError && err.code === 'KB_ROM_TOOL_NAMESPACE'
    );
  });

  it('kb/batteries/list returns metadata only (no prose, no tool schemas) with romId and transport', async () => {
    const home = makeTempHome();
    try {
      upsertEndpoint(
        {
          id: 'recorder-mcp',
          url: 'stdio://kb-rom-recorder',
          battery: 'recorder',
          profile: 'default',
          enabled: true,
          romId: 'recorder',
          transport: 'stdio',
          mcpToolPrefix: 'recorder_',
        },
        { home }
      );
      upsertEndpoint(
        {
          id: 'vault-mcp',
          url: 'https://127.0.0.1:9443/mcp',
          battery: 'vault',
          profile: 'default',
          enabled: true,
          romId: 'vault',
          transport: 'streamable-http',
          mcpToolPrefix: 'vault_',
        },
        { home }
      );

      assert.equal(readEndpoints({ home }).length, 2);

      const dispatcher = createCoreToolDispatcher({ home, useDaemon: false });
      const handler = createRequestHandler({ dispatcher, toolProfile: 'read-only', env: {} });
      await handler({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });

      // Core tools/list stays unaffected by registered ROM MCP endpoints
      const listRes = await handler({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
      assert.equal(listRes.result.tools.length, 5);
      assert.ok(listRes.result.tools.every((t) => t.name.startsWith('kb_')));

      // kb/batteries/list returns metadata only
      const batRes = await handler({ jsonrpc: '2.0', id: 3, method: KB_BATTERIES_METHOD, params: {} });
      assert.equal(batRes.result.batteries.length, 2);
      const rec = batRes.result.batteries.find((b) => b.battery === 'recorder');
      assert.equal(rec.romId, 'recorder');
      assert.equal(rec.endpoints[0].transport, 'stdio');
      assert.equal(rec.endpoints[0].mcpToolPrefix, 'recorder_');
      assert.equal('description' in rec.endpoints[0], false);
      assert.equal('inputSchema' in rec.endpoints[0], false);
      assert.equal('tools' in rec, false);
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });
});
