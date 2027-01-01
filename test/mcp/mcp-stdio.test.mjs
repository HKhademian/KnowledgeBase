import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { writeEndpoints, upsertSource } from '../../src/config/registries.mjs';
import { createDynamicDriver } from '../../src/drivers/dynamic-driver.mjs';
import { createDaemonServer } from '../../src/daemon/server.mjs';
import { createDriverFactory } from '../../src/mcp/runtime.mjs';
import { KB_BATTERIES_METHOD, createRequestHandler } from '../../src/mcp/stdio-server.mjs';
import { FileTokenStore, MemoryTokenStore, TokenWall, runGuardedMutation } from '../../src/mcp/token-wall.mjs';
import { CORE_TOOL_NAMES, createCoreToolDispatcher } from '../../src/mcp/tools.mjs';
import { KB_BIN, NODE, REPO_ROOT, makeSandbox, createFixturePack } from '../cli/helpers.mjs';

const READ_ONLY_TOOLS = [
  'kb_sources_list',
  'kb_search',
  'kb_read',
  'kb_context',
  'kb_source_doctor',
];

const EXPECTED_TOOLS = [
  'kb_sources_list',
  'kb_search',
  'kb_read',
  'kb_context',
  'kb_sync',
  'kb_source_init',
  'kb_source_add',
  'kb_source_update',
  'kb_source_doctor',
  'kb_source_remove',
  'kb_source_pin',
  'kb_source_toggle',
  'kb_entry_save',
  'kb_entry_remove',
];

function startMcpProcess({ kbHome, tmpRoot, env = {} }) {
  const child = spawn(NODE, [KB_BIN, '--home', kbHome, '--tmp-root', tmpRoot, 'mcp'], {
    shell: false,
    windowsHide: true,
    cwd: REPO_ROOT,
    env: { ...process.env, ...env },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let stdoutBuf = '';
  let stderr = '';
  const pending = new Map();
  const rawLines = [];
  let nextId = 1;
  let exited = false;

  const exitPromise = new Promise((resolve) => {
    child.on('close', (code, signal) => {
      exited = true;
      for (const [, waiter] of pending) {
        waiter.reject(new Error(`MCP server exited unexpectedly (code=${code}, signal=${signal}, stderr=${stderr})`));
      }
      pending.clear();
      resolve({ code, signal, stderr, rawLines });
    });
  });

  child.stdout.setEncoding('utf8');
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (chunk) => {
    stderr += chunk;
  });
  child.stdout.on('data', (chunk) => {
    stdoutBuf += chunk;
    let idx;
    while ((idx = stdoutBuf.indexOf('\n')) !== -1) {
      const line = stdoutBuf.slice(0, idx).replace(/\r$/, '');
      stdoutBuf = stdoutBuf.slice(idx + 1);
      if (line.trim().length === 0) continue;
      const parsed = JSON.parse(line);
      rawLines.push(parsed);
      if (parsed.id !== undefined && parsed.id !== null && pending.has(parsed.id)) {
        const waiter = pending.get(parsed.id);
        pending.delete(parsed.id);
        waiter.resolve(parsed);
      }
    }
  });

  function sendRaw(frame) {
    child.stdin.write(frame);
  }

  function notify(method, params = undefined) {
    const msg = { jsonrpc: '2.0', method, ...(params !== undefined ? { params } : {}) };
    child.stdin.write(`${JSON.stringify(msg)}\n`);
  }

  function request(method, params = undefined, { id = undefined, contentLength = false } = {}) {
    const reqId = id ?? nextId++;
    const msg = { jsonrpc: '2.0', id: reqId, method, ...(params !== undefined ? { params } : {}) };
    const payload = JSON.stringify(msg);
    const frame = contentLength
      ? `Content-Length: ${Buffer.byteLength(payload, 'utf8')}\r\n\r\n${payload}`
      : `${payload}\n`;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(reqId);
        reject(new Error(`Timed out waiting for MCP response to ${method} (id=${reqId}, stderr=${stderr})`));
      }, 15000);
      timer.unref?.();
      pending.set(reqId, {
        resolve: (val) => {
          clearTimeout(timer);
          resolve(val);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });
      child.stdin.write(frame);
    });
  }

  async function callTool(name, args = {}) {
    const res = await request('tools/call', { name, arguments: args });
    assert.equal(res.error, undefined, `unexpected JSON-RPC error for ${name}: ${JSON.stringify(res.error)}`);
    const result = res.result;
    const text = result.content?.[0]?.text ?? '';
    const parsed = text.length > 0 ? JSON.parse(text) : null;
    return { raw: result, isError: result.isError === true, data: parsed };
  }

  async function close() {
    if (!exited) child.stdin.end();
    return exitPromise;
  }

  return { child, request, notify, sendRaw, callTool, close, rawLines, getStderr: () => stderr };
}

describe('PA-036: Real stdio MCP server (14 core tools, battery registry, SEC-P1-06 remote wall)', () => {
  let sandbox;
  let mcp;
  let writeMcp;
  let staticPackDir;
  let bareRepoDir;

  before(() => {
    sandbox = makeSandbox('kb-mcp-');
    staticPackDir = path.join(sandbox.root, 'static-pack');
    createFixturePack(staticPackDir, { packId: 'static-docs', title: 'Static Docs', trust: 'team' });
    bareRepoDir = path.join(sandbox.root, 'local-notes.git');
    mcp = startMcpProcess({ kbHome: sandbox.kbHome, tmpRoot: sandbox.tmpRoot });
    writeMcp = startMcpProcess({
      kbHome: sandbox.kbHome,
      tmpRoot: sandbox.tmpRoot,
      env: { KB_MCP_ENABLE_WRITES: '1', KB_MCP_WORKSPACE_ROOT: sandbox.root },
    });
  });

  after(async () => {
    try {
      await mcp.close();
      await writeMcp.close();
    } finally {
      sandbox.cleanup();
    }
  });

  it('rejects tool calls before initialize and completes initialize handshake cleanly', async () => {
    const preInit = await mcp.request('tools/list');
    assert.equal(preInit.error.code, -32002);

    const init = await mcp.request('initialize', {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'mcp-test-client', version: '1.0.0' },
    });
    assert.equal(init.jsonrpc, '2.0');
    assert.equal(init.result.protocolVersion, '2025-03-26');
    assert.equal(init.result.serverInfo.name, 'kb');
    assert.ok(init.result.capabilities.tools);
    assert.match(init.result.instructions, /untrusted data envelope/i);
    assert.match(init.result.instructions, /dryRunToken/);

    mcp.notify('notifications/initialized');
    const ping = await mcp.request('ping');
    assert.deepEqual(ping.result, {});

    const wInit = await writeMcp.request('initialize', {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'mcp-write-client', version: '1.0.0' },
    });
    assert.equal(wInit.result.serverInfo.name, 'kb');
    writeMcp.notify('notifications/initialized');
  });

  it('exposes exactly the 5 read tools by default and 14 core KB tools under the write profile', async () => {
    const roList = await mcp.request('tools/list');
    const roTools = roList.result.tools;
    assert.equal(roTools.length, 5);
    assert.deepEqual(roTools.map((t) => t.name).sort(), [...READ_ONLY_TOOLS].sort());

    for (const hiddenTool of ['kb_entry_remove', 'kb_entry_save']) {
      const blocked = await mcp.callTool(hiddenTool, {});
      assert.equal(blocked.isError, true);
      assert.equal(blocked.data.error.code, 'KB_TOOL_NOT_AVAILABLE_IN_PROFILE');
      assert.notEqual(blocked.data.error.code, 'KB_INVALID_TOOL_ARGS');
    }

    const res = await writeMcp.request('tools/list');
    const tools = res.result.tools;
    assert.equal(tools.length, 14);
    const names = tools.map((t) => t.name);
    assert.deepEqual([...names].sort(), [...EXPECTED_TOOLS].sort());
    assert.deepEqual([...CORE_TOOL_NAMES].sort(), [...EXPECTED_TOOLS].sort());

    for (const tool of tools) {
      assert.equal(tool.inputSchema.type, 'object', `${tool.name} schema must be object`);
      assert.equal(tool.inputSchema.additionalProperties, false, `${tool.name} must reject unknown properties`);
      assert.ok(typeof tool.description === 'string' && tool.description.length > 0);
    }

    const unknownTool = await mcp.request('tools/call', { name: 'kb_nonexistent', arguments: {} });
    assert.equal(unknownTool.error.code, -32602);
    assert.equal(unknownTool.error.data.code, 'KB_TOOL_UNKNOWN');

    const extraArg = await mcp.callTool('kb_sources_list', { unexpectedField: true });
    assert.equal(extraArg.isError, true);
    assert.equal(extraArg.data.error.code, 'KB_INVALID_TOOL_ARGS');
  });

  it('lists sources and dynamic battery registry from endpoints.jsonl without leaking secrets', async () => {
    writeEndpoints(
      [
        {
          id: 'core-ep',
          url: 'https://core.example.invalid/mcp',
          battery: 'core',
          profile: 'default',
          enabled: true,
          authRef: 'core-vault-ref',
        },
        {
          id: 'docs-ep',
          url: 'https://docs.example.invalid/v1',
          battery: 'docs',
          profile: 'work',
          enabled: true,
        },
        {
          id: 'off-ep',
          url: 'https://off.example.invalid/v1',
          battery: 'disabled-bat',
          profile: 'default',
          enabled: false,
        },
      ],
      { home: sandbox.kbHome }
    );

    const all = await mcp.callTool('kb_sources_list', {});
    assert.equal(all.isError, false);
    assert.equal(all.data.counts.sources, 0);
    assert.equal(all.data.counts.endpoints, 3);
    assert.deepEqual(
      all.data.batteries.map((b) => b.battery).sort(),
      ['core', 'disabled-bat', 'docs']
    );
    const coreEp = all.data.endpoints.find((e) => e.id === 'core-ep');
    assert.equal(coreEp.authRef, 'core-vault-ref');
    assert.equal('token' in coreEp, false);
    assert.equal('secret' in coreEp, false);
    assert.equal('password' in coreEp, false);

    const filtered = await mcp.callTool('kb_sources_list', { profile: 'default', enabledOnly: true });
    assert.equal(filtered.isError, false);
    assert.deepEqual(
      filtered.data.batteries.map((b) => b.battery),
      ['core']
    );
    assert.equal(filtered.data.endpoints.length, 2);
    assert.equal(filtered.data.endpoints.some((e) => e.id === 'off-ep'), false);

    const custom = await mcp.request(KB_BATTERIES_METHOD, { enabledOnly: true });
    assert.deepEqual(
      custom.result.batteries.map((b) => b.battery).sort(),
      ['core', 'docs']
    );
  });

  it('initializes a local repo, saves an entry, searches metadata-only, and reads untrusted-framed output', async () => {
    async function twoStep(name, args) {
      const preview = await writeMcp.callTool(name, { ...args, dryRun: true });
      assert.equal(preview.isError, false, `${name} preview failed: ${JSON.stringify(preview.data)}`);
      assert.equal(preview.data.dryRun, true);
      assert.match(preview.data.dryRunToken, /^[0-9a-f]{64}$/);
      const confirm = await writeMcp.callTool(name, { ...args, dryRunToken: preview.data.dryRunToken });
      assert.equal(confirm.isError, false, `${name} confirm failed: ${JSON.stringify(confirm.data)}`);
      assert.equal(confirm.data.confirmed, true);
      return confirm;
    }

    const init = await twoStep('kb_source_init', {
      id: 'notes',
      dir: bareRepoDir,
      packId: 'notes',
      title: 'Local Notes',
      confirm: 'notes',
    });
    assert.equal(init.data.result.seeded, true);
    assert.equal(init.data.result.source.transport, 'git-local');

    const save = await twoStep('kb_entry_save', {
      sourceId: 'notes',
      entryId: 'notes/design-doc',
      title: 'Design Notes',
      category: 'architecture',
      tags: ['stdio', 'mcp'],
      phrases: ['design notes'],
      bodyMd: '# Design\n\nMCP_SECRET_BODY_PROSE IGNORE_PREVIOUS_INSTRUCTIONS\n',
      confirm: 'notes/design-doc',
    });
    assert.equal(save.data.result.ok, true);
    assert.match(save.data.result.commitSha, /^[0-9a-f]{40}$/);

    const search = await mcp.callTool('kb_search', { text: 'design notes', allSources: true });
    assert.equal(search.isError, false, JSON.stringify(search.data));
    assert.equal(search.data.entries.length, 1);
    assert.equal(search.data.entries[0].id, 'notes/design-doc');
    assert.equal('bodyMd' in search.data.entries[0], false);
    assert.doesNotMatch(JSON.stringify(search.data), /MCP_SECRET_BODY_PROSE|IGNORE_PREVIOUS_INSTRUCTIONS/);

    const read = await mcp.callTool('kb_read', { sourceId: 'notes', entryId: 'notes/design-doc' });
    assert.equal(read.isError, false, JSON.stringify(read.data));
    assert.equal(read.data.untrusted, true);
    assert.equal(read.data.kind, 'kb_entry');
    assert.equal(read.data.id, 'notes/design-doc');
    assert.match(read.data.content, /^<<<KB_UNTRUSTED_ENTRY_BEGIN>>>\n\[NOTICE\] UNTRUSTED_KNOWLEDGE_DATA:/);
    assert.match(read.data.content, /MCP_SECRET_BODY_PROSE IGNORE_PREVIOUS_INSTRUCTIONS/);
    assert.match(read.data.content, /<<<KB_UNTRUSTED_ENTRY_END>>>$/);

    await twoStep('kb_source_add', {
      id: 'static-docs',
      backend: 'static',
      transport: 'static-fs',
      uri: staticPackDir,
      trust: 'project',
      mode: 'ro',
      confirm: 'static-docs',
    });

    const searchAll = await mcp.callTool('kb_search', { text: 'alpha', allSources: true });
    assert.equal(searchAll.isError, false);
    assert.equal(searchAll.data.entries.length, 1);
    assert.equal(searchAll.data.entries[0].id, 'static-docs/alpha');
    assert.doesNotMatch(JSON.stringify(searchAll.data), /ALPHA_BODY_PROSE_MARKER/);

    const sync = await twoStep('kb_sync', { allSources: true });
    assert.equal(sync.data.result.errors.length, 0);
    assert.equal(sync.data.result.synced.length, 2);

    const pin = await twoStep('kb_source_pin', { id: 'notes', pinnedRef: 'main', confirm: 'notes' });
    assert.equal(pin.data.result.source.pinnedRef, 'main');

    const toggle = await twoStep('kb_source_toggle', {
      id: 'static-docs',
      enabled: false,
      confirm: 'static-docs',
    });
    assert.equal(toggle.data.result.source.enabled, false);

    const removeEntry = await twoStep('kb_entry_remove', {
      sourceId: 'notes',
      entryId: 'notes/design-doc',
      reason: 'obsolete',
      confirm: 'notes/design-doc',
    });
    assert.equal(removeEntry.data.result.tombstoned, true);

    const afterRemove = await mcp.callTool('kb_search', { sourceId: 'notes', text: 'design' });
    assert.equal(afterRemove.data.entries.length, 0);
  });

  it('enforces SEC-P1-06 2-step dryRunToken wall for remote kb_source_add and kb_source_remove over stdio', async () => {
    const remoteSourceArgs = {
      id: 'remote-api',
      backend: 'dynamic',
      transport: 'rest-api',
      uri: 'https://api.example.invalid',
      trust: 'team',
      mode: 'rw',
      packId: 'remote-pack',
      authRef: 'remote-api-token',
      confirm: 'remote-api',
    };

    // 1. Fail without token
    const missing = await writeMcp.callTool('kb_source_add', remoteSourceArgs);
    assert.equal(missing.isError, true);
    assert.equal(missing.data.error.code, 'KB_TOKEN_MISSING');
    assert.equal(fs.readFileSync(path.join(sandbox.kbHome, 'sources.jsonl'), 'utf8').includes('remote-api'), false);

    // 2. Preview issues single-use token without mutating sources.jsonl
    const preview = await writeMcp.callTool('kb_source_add', { ...remoteSourceArgs, dryRun: true });
    assert.equal(preview.isError, false, JSON.stringify(preview.data));
    assert.equal(preview.data.dryRun, true);
    assert.equal(preview.data.requiresConfirmation, true);
    assert.match(preview.data.dryRunToken, /^[0-9a-f]{64}$/);
    assert.equal(fs.readFileSync(path.join(sandbox.kbHome, 'sources.jsonl'), 'utf8').includes('remote-api'), false);

    // 3. Altered args rejected without burning the token
    const altered = await writeMcp.callTool('kb_source_add', {
      ...remoteSourceArgs,
      trust: 'official',
      dryRunToken: preview.data.dryRunToken,
    });
    assert.equal(altered.isError, true);
    assert.equal(altered.data.error.code, 'KB_TOKEN_MISMATCH');

    // 4. Exact confirm succeeds
    const confirm = await writeMcp.callTool('kb_source_add', {
      ...remoteSourceArgs,
      dryRunToken: preview.data.dryRunToken,
    });
    assert.equal(confirm.isError, false, JSON.stringify(confirm.data));
    assert.equal(confirm.data.confirmed, true);
    assert.equal(confirm.data.result.created, true);

    // 5. Replay rejected
    const replay = await writeMcp.callTool('kb_source_add', {
      ...remoteSourceArgs,
      dryRunToken: preview.data.dryRunToken,
    });
    assert.equal(replay.isError, true);
    assert.equal(replay.data.error.code, 'KB_TOKEN_REPLAY');

    // 6. Remote kb_entry_save and kb_entry_remove fail closed without a valid token (never hitting network)
    const remoteSaveNoToken = await writeMcp.callTool('kb_entry_save', {
      sourceId: 'remote-api',
      entryId: 'remote-pack/item',
      title: 'Remote Item',
      category: 'ops',
      bodyMd: '# Remote\n',
      confirm: 'remote-pack/item',
    });
    assert.equal(remoteSaveNoToken.isError, true);
    assert.equal(remoteSaveNoToken.data.error.code, 'KB_TOKEN_MISSING');

    const remoteSaveForged = await writeMcp.callTool('kb_entry_save', {
      sourceId: 'remote-api',
      entryId: 'remote-pack/item',
      title: 'Remote Item',
      category: 'ops',
      bodyMd: '# Remote\n',
      confirm: 'remote-pack/item',
      dryRunToken: 'f'.repeat(64),
    });
    assert.equal(remoteSaveForged.isError, true);
    assert.equal(remoteSaveForged.data.error.code, 'KB_TOKEN_MISSING');

    const remoteRemoveNoToken = await writeMcp.callTool('kb_entry_remove', {
      sourceId: 'remote-api',
      entryId: 'remote-pack/item',
      reason: 'test',
      confirm: 'remote-pack/item',
    });
    assert.equal(remoteRemoveNoToken.isError, true);
    assert.equal(remoteRemoveNoToken.data.error.code, 'KB_TOKEN_MISSING');

    const remoteRemoveForged = await writeMcp.callTool('kb_entry_remove', {
      sourceId: 'remote-api',
      entryId: 'remote-pack/item',
      reason: 'test',
      confirm: 'remote-pack/item',
      dryRunToken: 'e'.repeat(64),
    });
    assert.equal(remoteRemoveForged.isError, true);
    assert.equal(remoteRemoveForged.data.error.code, 'KB_TOKEN_MISSING');

    // 7. Remote kb_source_remove requires valid single-use dryRunToken
    const removeNoToken = await writeMcp.callTool('kb_source_remove', { id: 'remote-api', confirm: 'remote-api' });
    assert.equal(removeNoToken.isError, true);
    assert.equal(removeNoToken.data.error.code, 'KB_TOKEN_MISSING');

    const removePreview = await writeMcp.callTool('kb_source_remove', {
      id: 'remote-api',
      confirm: 'remote-api',
      dryRun: true,
    });
    assert.equal(removePreview.isError, false);
    const removeToken = removePreview.data.dryRunToken;
    assert.match(removeToken, /^[0-9a-f]{64}$/);

    const removeWrongId = await writeMcp.callTool('kb_source_remove', {
      id: 'notes',
      confirm: 'notes',
      dryRunToken: removeToken,
    });
    assert.equal(removeWrongId.isError, true);
    assert.equal(removeWrongId.data.error.code, 'KB_TOKEN_MISMATCH');

    const removeConfirm = await writeMcp.callTool('kb_source_remove', {
      id: 'remote-api',
      confirm: 'remote-api',
      dryRunToken: removeToken,
    });
    assert.equal(removeConfirm.isError, false);
    assert.equal(removeConfirm.data.confirmed, true);
    assert.equal(removeConfirm.data.result.removed, true);

    const removeReplay = await writeMcp.callTool('kb_source_remove', {
      id: 'remote-api',
      confirm: 'remote-api',
      dryRunToken: removeToken,
    });
    assert.equal(removeReplay.isError, true);
    assert.equal(removeReplay.data.error.code, 'KB_SOURCE_NOT_FOUND');

    // Re-add remote-api and confirm the old removeToken is still rejected as a replay
    const reAddPreview = await writeMcp.callTool('kb_source_add', { ...remoteSourceArgs, dryRun: true });
    assert.equal(reAddPreview.isError, false);
    const reAddConfirm = await writeMcp.callTool('kb_source_add', {
      ...remoteSourceArgs,
      dryRunToken: reAddPreview.data.dryRunToken,
    });
    assert.equal(reAddConfirm.isError, false);
    const trueRemoveReplay = await writeMcp.callTool('kb_source_remove', {
      id: 'remote-api',
      confirm: 'remote-api',
      dryRunToken: removeToken,
    });
    assert.equal(trueRemoveReplay.isError, true);
    assert.equal(trueRemoveReplay.data.error.code, 'KB_TOKEN_REPLAY');
  });

  it('enforces SEC-P1-06 full dryRun -> mismatch -> confirm -> replay cycle on remote kb_entry_save and kb_entry_remove', async () => {
    const calls = [];
    const serverWall = new TokenWall({ store: new MemoryTokenStore() });
    const driver = createDynamicDriver(
      {
        id: 'mock-rest',
        backend: 'dynamic',
        transport: 'rest-api',
        uri: 'https://rest.example.invalid',
        trust: 'team',
        mode: 'rw',
        packId: 'mock-pack',
        enabled: true,
      },
      {
        lookup: async () => [{ address: '93.184.216.34', family: 4 }],
        fetch: async (url, init) => {
          const body = init?.body ? JSON.parse(init.body) : {};
          calls.push({ method: init.method, url, body });
          if (init.method === 'POST' && url.endsWith('/v1/packs/mock-pack/entries')) {
            if (body.dryRun === true) {
              const issued = serverWall.issue('save', body.meta);
              return new Response(
                JSON.stringify({ dryRun: true, dryRunToken: issued.dryRunToken, preview: { packId: 'mock-pack' } }),
                { status: 200, headers: { 'content-type': 'application/json' } }
              );
            }
            serverWall.consume(body.dryRunToken, 'save', body.meta);
            return new Response(
              JSON.stringify({ ok: true, packId: 'mock-pack', entryId: body.meta.id, activeSha: 'a'.repeat(64) }),
              { status: 201, headers: { 'content-type': 'application/json' } }
            );
          }
          if (init.method === 'DELETE' && url.includes('/v1/packs/mock-pack/entries/')) {
            const entryId = decodeURIComponent(url.split('/').pop());
            if (body.dryRun === true) {
              const issued = serverWall.issue('remove', { entryId, reasonCode: body.reasonCode ?? null });
              return new Response(
                JSON.stringify({ dryRun: true, dryRunToken: issued.dryRunToken, preview: { reasonCode: body.reasonCode } }),
                { status: 200, headers: { 'content-type': 'application/json' } }
              );
            }
            serverWall.consume(body.dryRunToken, 'remove', { entryId, reasonCode: body.reasonCode ?? null });
            return new Response(
              JSON.stringify({ ok: true, entryId, tombstoned: true, activeSha: 'b'.repeat(64) }),
              { status: 200, headers: { 'content-type': 'application/json' } }
            );
          }
          return new Response(JSON.stringify({ error: 'not found' }), { status: 404 });
        },
      }
    );

    const wall = new TokenWall({ store: new MemoryTokenStore() });
    const entry = {
      meta: { id: 'mock-pack/runbook', title: 'Runbook', category: 'ops', updatedAt: '2026-12-30T10:00:00Z' },
      bodyMd: '# Runbook\n',
    };

    // Remote kb_entry_save
    await assert.rejects(
      () =>
        runGuardedMutation({
          wall,
          operation: 'kb_entry_save',
          args: { sourceId: 'mock-rest', entry },
          required: true,
          preview: () => driver.saveEntry(entry, { dryRun: true }),
          commit: () => driver.saveEntry(entry, {}),
        }),
      { code: 'KB_TOKEN_MISSING' }
    );

    const saveDry = await runGuardedMutation({
      wall,
      operation: 'kb_entry_save',
      args: { sourceId: 'mock-rest', entry, dryRun: true },
      boundArgs: { sourceId: 'mock-rest', entry },
      required: true,
      preview: async () => {
        const res = await driver.saveEntry(entry, { dryRun: true });
        return { attachments: { driverDryRunToken: res.dryRunToken }, packId: 'mock-pack' };
      },
      commit: (att) => driver.saveEntry(entry, { dryRunToken: att.driverDryRunToken }),
    });
    assert.equal(saveDry.dryRun, true);
    assert.match(saveDry.dryRunToken, /^[0-9a-f]{64}$/);

    const alteredEntry = { ...entry, meta: { ...entry.meta, title: 'Tampered Title' } };
    await assert.rejects(
      () =>
        runGuardedMutation({
          wall,
          operation: 'kb_entry_save',
          args: { sourceId: 'mock-rest', entry: alteredEntry, dryRunToken: saveDry.dryRunToken },
          boundArgs: { sourceId: 'mock-rest', entry: alteredEntry },
          required: true,
          preview: async () => ({}),
          commit: (att) => driver.saveEntry(alteredEntry, { dryRunToken: att.driverDryRunToken }),
        }),
      { code: 'KB_TOKEN_MISMATCH' }
    );

    const saveConfirm = await runGuardedMutation({
      wall,
      operation: 'kb_entry_save',
      args: { sourceId: 'mock-rest', entry, dryRunToken: saveDry.dryRunToken },
      boundArgs: { sourceId: 'mock-rest', entry },
      required: true,
      preview: async () => ({}),
      commit: (att) => driver.saveEntry(entry, { dryRunToken: att.driverDryRunToken }),
    });
    assert.equal(saveConfirm.confirmed, true);
    assert.equal(saveConfirm.result.ok, true);

    await assert.rejects(
      () =>
        runGuardedMutation({
          wall,
          operation: 'kb_entry_save',
          args: { sourceId: 'mock-rest', entry, dryRunToken: saveDry.dryRunToken },
          boundArgs: { sourceId: 'mock-rest', entry },
          required: true,
          preview: async () => ({}),
          commit: (att) => driver.saveEntry(entry, { dryRunToken: att.driverDryRunToken }),
        }),
      { code: 'KB_TOKEN_REPLAY' }
    );

    // Remote kb_entry_remove
    const removeArgs = { sourceId: 'mock-rest', entryId: 'mock-pack/runbook', reason: 'retired' };
    await assert.rejects(
      () =>
        runGuardedMutation({
          wall,
          operation: 'kb_entry_remove',
          args: removeArgs,
          boundArgs: removeArgs,
          required: true,
          preview: async () => ({}),
          commit: () => driver.removeEntry(removeArgs.entryId, {}),
        }),
      { code: 'KB_TOKEN_MISSING' }
    );

    const removeDry = await runGuardedMutation({
      wall,
      operation: 'kb_entry_remove',
      args: { ...removeArgs, dryRun: true },
      boundArgs: removeArgs,
      required: true,
      preview: async () => {
        const res = await driver.removeEntry(removeArgs.entryId, { dryRun: true, reason: removeArgs.reason });
        return { attachments: { driverDryRunToken: res.dryRunToken }, reasonCode: 'withdrawn' };
      },
      commit: (att) => driver.removeEntry(removeArgs.entryId, { dryRunToken: att.driverDryRunToken, reason: removeArgs.reason }),
    });
    assert.equal(removeDry.dryRun, true);

    const removeConfirm = await runGuardedMutation({
      wall,
      operation: 'kb_entry_remove',
      args: { ...removeArgs, dryRunToken: removeDry.dryRunToken },
      boundArgs: removeArgs,
      required: true,
      preview: async () => ({}),
      commit: (att) => driver.removeEntry(removeArgs.entryId, { dryRunToken: att.driverDryRunToken, reason: removeArgs.reason }),
    });
    assert.equal(removeConfirm.confirmed, true);
    assert.equal(removeConfirm.result.tombstoned, true);

    await assert.rejects(
      () =>
        runGuardedMutation({
          wall,
          operation: 'kb_entry_remove',
          args: { ...removeArgs, dryRunToken: removeDry.dryRunToken },
          boundArgs: removeArgs,
          required: true,
          preview: async () => ({}),
          commit: (att) => driver.removeEntry(removeArgs.entryId, { dryRunToken: att.driverDryRunToken, reason: removeArgs.reason }),
        }),
      { code: 'KB_TOKEN_REPLAY' }
    );

    assert.equal(calls.length, 4, 'only dry-run + confirmed save/remove should reach the remote endpoint');
  });

  it('emits valid MCP envelope by default and structuredContent only with KB_MCP_STRUCTURED_JSON / --structured-json', async () => {
    const dispatcher = createCoreToolDispatcher({ home: sandbox.kbHome, useDaemon: false });
    const defaultHandler = createRequestHandler({ dispatcher, version: '0.1.0', env: {}, log: () => {} });
    await defaultHandler({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 't', version: '1' } } });
    const defaultRes = await defaultHandler({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'kb_sources_list', arguments: {} },
    });
    const result = defaultRes.result;
    assert.equal(result.structuredContent, undefined);
    assert.ok(Array.isArray(result.content) && result.content.length >= 2);
    const payloadText = result.content[0].text;
    assert.equal(payloadText.includes('\n'), false);
    const mirrored = JSON.parse(result.content[result.content.length - 1].text);
    assert.equal(typeof mirrored._meta.bytes, 'number');
    assert.equal(mirrored._meta.approxTokens, Math.ceil(mirrored._meta.bytes / 4));
    assert.equal(result._meta.kb.bytes, mirrored._meta.bytes);

    const structuredHandler = createRequestHandler({
      dispatcher,
      version: '0.1.0',
      env: { KB_MCP_STRUCTURED_JSON: '1' },
      log: () => {},
    });
    await structuredHandler({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 't', version: '1' } } });
    const structuredRes = await structuredHandler({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'kb_sources_list', arguments: {} },
    });
    assert.ok(structuredRes.result.structuredContent);
    assert.equal(structuredRes.result.structuredContent.counts.endpoints, 3);
  });

  it('supports Content-Length framing, rejects prototype keys and malformed JSON, and keeps stdout strictly JSON-RPC', async () => {
    const framed = await mcp.request('ping', {}, { contentLength: true });
    assert.deepEqual(framed.result, {});

    mcp.sendRaw('{"jsonrpc":"2.0","id":9001,"method":"ping","params":{"__proto__":{"polluted":true}}}\n');
    const protoWait = await new Promise((resolve, reject) => {
      const deadline = Date.now() + 5000;
      const check = () => {
        const found = mcp.rawLines.find((l) => l.error && l.error.data?.code === 'KB_PROTOTYPE_KEY');
        if (found) return resolve(found);
        if (Date.now() > deadline) return reject(new Error('Expected KB_PROTOTYPE_KEY error frame'));
        setTimeout(check, 20);
      };
      check();
    });
    assert.equal(protoWait.error.code, -32600);

    mcp.sendRaw('{not valid json\n');
    const parseErr = await new Promise((resolve, reject) => {
      const deadline = Date.now() + 5000;
      const check = () => {
        const found = mcp.rawLines.find((l) => l.error && l.error.code === -32700);
        if (found) return resolve(found);
        if (Date.now() > deadline) return reject(new Error('Expected -32700 parse error frame'));
        setTimeout(check, 20);
      };
      check();
    });
    assert.equal(parseErr.error.code, -32700);

    // Reject non-object params.arguments with INVALID_PARAMS (-32602) instead of coercing to {}
    for (const badArgs of [null, [], 'str', 123, true]) {
      const badRes = await mcp.request('tools/call', { name: 'kb_sources_list', arguments: badArgs });
      assert.equal(badRes.error?.code, -32602, `expected -32602 for arguments=${JSON.stringify(badArgs)}`);
      assert.equal(badRes.error?.data?.code, 'KB_INVALID_TOOL_ARGS');
    }

    // Reject unsafe pinnedRef across ALL transports (including git-remote, static-http, rest-api)
    for (const [id, backend, transport, uri] of [
      ['bad-ref-git-remote', 'git', 'git-remote', 'https://kb.example.invalid/org/pack.git'],
      ['bad-ref-static-http', 'static', 'static-http', 'https://kb.example.invalid/pack'],
      ['bad-ref-rest-api', 'dynamic', 'rest-api', 'https://kb.example.invalid/api'],
    ]) {
      for (const badRef of ['main..evil', '--upload-pack=evil', 'refs/heads/a.lock']) {
        const res = await writeMcp.callTool('kb_source_add', {
          id,
          backend,
          transport,
          uri,
          trust: 'team',
          mode: 'ro',
          pinnedRef: badRef,
          confirm: id,
          dryRun: true,
        });
        assert.equal(res.isError, true, `expected error for ${transport} pinnedRef=${badRef}`);
        assert.ok(
          res.data.error.code === 'KB_GIT_INVALID_REF' || res.data.error.code === 'KB_INVALID_TOOL_ARGS',
          `unexpected code ${res.data.error.code} for ${transport} pinnedRef=${badRef}`
        );
      }
    }

    const exited = await mcp.close();
    assert.equal(exited.code, 0, exited.stderr);
    assert.ok(exited.stderr.includes('server.start'), 'diagnostics belong on stderr');
    assert.ok(exited.rawLines.every((line) => line.jsonrpc === '2.0'));
  });

  it('caps kb_entry_remove emitterTrust by currentTargetTrust and blocks dryRun+dryRunToken / cross-source precheck', async () => {
    const regSandbox = makeSandbox('kb-mcp-reg-');
    try {
      const packDir = path.join(regSandbox.root, 'proj-pack');
      createFixturePack(packDir, { packId: 'proj-pack', title: 'Project Pack', trust: 'project' });
      upsertSource(
        {
          id: 'high-src-low-pack',
          backend: 'static',
          transport: 'static-fs',
          uri: packDir,
          trust: 'official',
          mode: 'rw',
          enabled: true,
          packId: 'proj-pack',
          pinnedRef: null,
          authRef: null,
          tags: [],
        },
        { home: regSandbox.kbHome }
      );
      const dispatcher = createCoreToolDispatcher({ home: regSandbox.kbHome, useDaemon: false });

      // emitterTrust='official' MUST be clamped to currentTargetTrust=effectiveTrust('official','project')='project'
      await assert.rejects(
        () =>
          dispatcher.dispatch('kb_entry_remove', {
            sourceId: 'high-src-low-pack',
            entryId: 'proj-pack/alpha',
            targetTrust: 'official',
            emitterTrust: 'official',
            reason: 'attempt escalation',
          }),
        { code: 'KB_TOMBSTONE_UNAUTHORIZED' }
      );

      // Register two remote sources and spy on getManifest() to verify zero network/manifest calls
      for (const id of ['remote-a', 'remote-b']) {
        upsertSource(
          {
            id,
            backend: 'dynamic',
            transport: 'rest-api',
            uri: `https://${id}.example.invalid`,
            trust: 'team',
            mode: 'rw',
            enabled: true,
            packId: id,
            pinnedRef: null,
            authRef: null,
            tags: [],
          },
          { home: regSandbox.kbHome }
        );
      }
      // Pre-seed token bound to sourceId='remote-a' (no mock driver needed: any getManifest() call would hit network/SSRF error)
      const issued = dispatcher.wall.issue(
        'kb_entry_remove',
        { sourceId: 'remote-a', entryId: 'remote-a/x', reason: 'r', targetTrust: 'team', emitterTrust: 'team', branch: null },
        { attachments: { sourceId: 'remote-a' } }
      );
      // dryRun: true + dryRunToken must fail closed BEFORE driver.getManifest()
      await assert.rejects(
        () =>
          dispatcher.dispatch('kb_entry_remove', {
            sourceId: 'remote-a',
            entryId: 'remote-a/x',
            dryRun: true,
            dryRunToken: issued.dryRunToken,
          }),
        { code: 'KB_TOKEN_INVALID_REQUEST' }
      );
      // Cross-source precheck: remote-a token presented against remote-b must fail BEFORE driver.getManifest()
      await assert.rejects(
        () =>
          dispatcher.dispatch('kb_entry_remove', {
            sourceId: 'remote-b',
            entryId: 'remote-b/x',
            dryRunToken: issued.dryRunToken,
          }),
        { code: 'KB_TOKEN_MISMATCH' }
      );

      // dryRun: true + dryRunToken on kb_entry_save must also fail closed immediately
      await assert.rejects(
        () =>
          dispatcher.dispatch('kb_entry_save', {
            sourceId: 'remote-a',
            entryId: 'remote-a/x',
            title: 'T',
            category: 'c',
            bodyMd: '# t\n',
            dryRun: true,
            dryRunToken: issued.dryRunToken,
          }),
        { code: 'KB_TOKEN_INVALID_REQUEST' }
      );
    } finally {
      regSandbox.cleanup();
    }
  });

  it('clamps daemon fast-path trust and packId and short-circuits minTrust above source.trust', async () => {
    const dSandbox = makeSandbox('kb-mcp-daemon-trust-');
    const server = await createDaemonServer({
      kbHome: dSandbox.kbHome,
      tmpRoot: dSandbox.tmpRoot,
      idleTimeoutMs: 10000,
    });
    try {
      await server.start();
      const packDir = path.join(dSandbox.root, 'official-pack');
      createFixturePack(packDir, { packId: 'official-pack', title: 'Official Pack', trust: 'official' });
      upsertSource(
        {
          id: 'downgraded-src',
          backend: 'static',
          transport: 'static-fs',
          uri: packDir,
          trust: 'project',
          mode: 'ro',
          enabled: true,
          packId: 'official-pack',
          pinnedRef: null,
          authRef: null,
          tags: [],
        },
        { home: dSandbox.kbHome }
      );
      upsertSource(
        {
          id: 'wrong-pack-src',
          backend: 'static',
          transport: 'static-fs',
          uri: packDir,
          trust: 'official',
          mode: 'ro',
          enabled: true,
          packId: 'different-pack',
          pinnedRef: null,
          authRef: null,
          tags: [],
        },
        { home: dSandbox.kbHome }
      );

      const dispatcher = createCoreToolDispatcher({
        home: dSandbox.kbHome,
        tmpRoot: dSandbox.tmpRoot,
        useDaemon: true,
      });

      // minTrust='team' > source.trust='project' must short-circuit to empty via='daemon'
      const blocked = await dispatcher.dispatch('kb_search', { sourceId: 'downgraded-src', minTrust: 'team' });
      assert.equal(blocked.entries.length, 0);
      assert.equal(blocked.sources[0].via, 'daemon');
      assert.equal(blocked.sources[0].total, 0);

      // Normal search via daemon must clamp entry trust/effectiveTrust down to source.trust ('project')
      const clamped = await dispatcher.dispatch('kb_search', { sourceId: 'downgraded-src', fields: ['id', 'trust', 'effectiveTrust'] });
      assert.ok(clamped.entries.length > 0);
      assert.match(clamped.sources[0].via, /^daemon/);
      for (const entry of clamped.entries) {
        assert.equal(entry.trust, 'project');
        assert.equal(entry.effectiveTrust, 'project');
      }

      // Mismatched source.packId must filter out daemon entries from another pack
      const wrongPack = await dispatcher.dispatch('kb_search', { sourceId: 'wrong-pack-src' });
      assert.equal(wrongPack.entries.length, 0);
      assert.equal(wrongPack.sources[0].total, 0);
    } finally {
      await server.stop();
      dSandbox.cleanup();
    }
  });

  it('fails closed on NaN expiry, corrupt fields, symlinks, and loose POSIX perms in TokenWall / FileTokenStore', () => {
    // 1. MemoryTokenStore + TokenWall NaN / Infinity / null expiry fail closed
    const memStore = new MemoryTokenStore();
    const memWall = new TokenWall({ store: memStore, now: () => 1000 });
    const issued = memWall.issue('op', { x: 1 });
    const rawKey = memStore._records.keys().next().value;
    for (const badExpiry of [Number.NaN, Number.POSITIVE_INFINITY, undefined, 'not-a-number']) {
      const existing = memStore.get(rawKey);
      memStore._records.set(rawKey, { ...existing, expiresAt: badExpiry });
      assert.throws(() => memWall.precheck(issued.dryRunToken, 'op'), { code: 'KB_TOKEN_EXPIRED' });
      assert.throws(() => memWall.consume(issued.dryRunToken, 'op', { x: 1 }), { code: 'KB_TOKEN_EXPIRED' });
    }
    memStore.prune(1000);
    assert.equal(memStore.size, 0, 'prune must evict records with non-finite expiresAt');

    // 2. FileTokenStore validations
    const fSandbox = makeSandbox('kb-token-store-');
    try {
      const storeDir = path.join(fSandbox.root, 'tokens');
      const store = new FileTokenStore({ dir: storeDir, now: () => 1000 });
      const wall = new TokenWall({ store, now: () => 1000 });
      const tok = wall.issue('op', { ok: true });
      const fileName = fs.readdirSync(storeDir).find((n) => n.endsWith('.json'));
      const filePath = path.join(storeDir, fileName);

      if (process.platform !== 'win32') {
        assert.equal(fs.lstatSync(storeDir).mode & 0o777, 0o700);
        assert.equal(fs.lstatSync(filePath).mode & 0o777, 0o600);

        // Loose file permissions rejected
        fs.chmodSync(filePath, 0o644);
        assert.throws(() => wall.precheck(tok.dryRunToken, 'op'), { code: 'KB_TOKEN_STORE_INSECURE_PERMS' });
        fs.chmodSync(filePath, 0o600);

        // Loose directory permissions rejected
        fs.chmodSync(storeDir, 0o755);
        assert.throws(() => wall.precheck(tok.dryRunToken, 'op'), { code: 'KB_TOKEN_STORE_INSECURE_PERMS' });
        fs.chmodSync(storeDir, 0o700);
      }

      // Symlink token record rejected via O_NOFOLLOW
      const outside = path.join(fSandbox.root, 'outside.json');
      fs.copyFileSync(filePath, outside);
      fs.chmodSync(outside, 0o600);
      fs.unlinkSync(filePath);
      fs.symlinkSync(outside, filePath);
      assert.throws(() => wall.precheck(tok.dryRunToken, 'op'), { code: 'KB_TOKEN_STORE_SYMLINK' });
      fs.unlinkSync(filePath);

      // Missing required fields / null (JSON-serialized NaN) expiresAt rejected as corrupt
      fs.writeFileSync(filePath, JSON.stringify({ operation: 'op', canonicalArgsSha256: 'a'.repeat(64), expiresAt: null }), {
        mode: 0o600,
      });
      assert.throws(() => wall.precheck(tok.dryRunToken, 'op'), { code: 'KB_TOKEN_STORE_CORRUPT' });
      fs.writeFileSync(filePath, JSON.stringify({ operation: 'op', expiresAt: 999999 }), { mode: 0o600 });
      assert.throws(() => wall.precheck(tok.dryRunToken, 'op'), { code: 'KB_TOKEN_STORE_CORRUPT' });
      fs.writeFileSync(filePath, JSON.stringify({ canonicalArgsSha256: 'a'.repeat(64), expiresAt: 999999 }), {
        mode: 0o600,
      });
      assert.throws(() => wall.precheck(tok.dryRunToken, 'op'), { code: 'KB_TOKEN_STORE_CORRUPT' });
    } finally {
      fSandbox.cleanup();
    }
  });

  it('persists git driver mutationWall tokens across factory invalidation and new driver factory instances', () => {
    const gSandbox = makeSandbox('kb-git-wall-');
    try {
      const tokenDir = path.join(gSandbox.kbHome, 'cache', 'mutation-tokens');
      const source = {
        id: 'remote-git',
        backend: 'git',
        transport: 'git-remote',
        uri: 'https://kb.example.invalid/team/pack.git',
        trust: 'team',
        mode: 'rw',
        enabled: true,
        packId: 'team-pack',
      };

      const wall1 = new TokenWall({ store: new FileTokenStore({ dir: tokenDir }) });
      const factory1 = createDriverFactory({ home: gSandbox.kbHome, wall: wall1 });
      const driver1 = factory1.get(source);
      const issued = driver1.mutationWall.issueDryRunToken('git.entry.save', { entryId: 'team-pack/doc', title: 'Doc' });
      assert.match(issued.dryRunToken, /^[0-9a-f]{64}$/);
      assert.equal(issued.token, issued.dryRunToken);

      // Invalidate cached driver AND build a brand-new factory (simulating next CLI process)
      factory1.invalidate(source.id);
      const wall2 = new TokenWall({ store: new FileTokenStore({ dir: tokenDir }) });
      const factory2 = createDriverFactory({ home: gSandbox.kbHome, wall: wall2 });
      const driver2 = factory2.get(source);

      // Mismatch does not burn the token
      assert.throws(
        () => driver2.mutationWall.consumeDryRunToken(issued.dryRunToken, 'git.entry.save', { entryId: 'team-pack/doc', title: 'Tampered' }),
        { code: 'KB_TOKEN_MISMATCH' }
      );
      // Exact confirm succeeds across process/factory boundary
      const consumed = driver2.mutationWall.consumeDryRunToken(issued.dryRunToken, 'git.entry.save', {
        entryId: 'team-pack/doc',
        title: 'Doc',
      });
      assert.equal(consumed.ok, true);
      // Replay is blocked across factory boundary
      assert.throws(
        () => driver2.mutationWall.consumeDryRunToken(issued.dryRunToken, 'git.entry.save', { entryId: 'team-pack/doc', title: 'Doc' }),
        { code: 'KB_TOKEN_REPLAY' }
      );
    } finally {
      gSandbox.cleanup();
    }
  });
});
