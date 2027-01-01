import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';

import { MCP_HOST_FORMATS, writeMcpConfig, verifyMcpConfigParity } from '../../src/bootstrap/mcp-writers.mjs';
import { writeSources } from '../../src/config/registries.mjs';
import {
  KB_BIN,
  NODE,
  REPO_ROOT,
  createFixturePack,
  makeSandbox,
  parseJson,
  runKb,
} from '../cli/helpers.mjs';

function startMcpProcess({ kbHome, tmpRoot, instance, env = {} }) {
  const args = ['--home', kbHome, '--tmp-root', tmpRoot];
  if (instance !== undefined) args.push('--instance', instance);
  args.push('mcp');
  const child = spawn(NODE, [KB_BIN, ...args], {
    shell: false,
    windowsHide: true,
    cwd: REPO_ROOT,
    env: { ...process.env, ...env },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let stdoutBuf = '';
  let stderr = '';
  const pending = new Map();
  let nextId = 1;
  let exited = false;

  const exitPromise = new Promise((resolve) => {
    child.on('close', (code, signal) => {
      exited = true;
      for (const [, waiter] of pending) {
        waiter.reject(new Error(`MCP server exited unexpectedly (code=${code}, signal=${signal}, stderr=${stderr})`));
      }
      pending.clear();
      resolve({ code, signal, stderr });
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
      if (parsed.id !== undefined && parsed.id !== null && pending.has(parsed.id)) {
        const waiter = pending.get(parsed.id);
        pending.delete(parsed.id);
        waiter.resolve(parsed);
      }
    }
  });

  function request(method, params = undefined) {
    const reqId = nextId++;
    const msg = { jsonrpc: '2.0', id: reqId, method, ...(params !== undefined ? { params } : {}) };
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(reqId);
        reject(new Error(`Timed out waiting for MCP response to ${method} (stderr=${stderr})`));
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
      child.stdin.write(`${JSON.stringify(msg)}\n`);
    });
  }

  async function initialize() {
    const init = await request('initialize', {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'mcp-multi-test', version: '1.0.0' },
    });
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
    return init.result;
  }

  async function callTool(name, args = {}) {
    const res = await request('tools/call', { name, arguments: args });
    assert.equal(res.error, undefined, `unexpected JSON-RPC error: ${JSON.stringify(res.error)}`);
    const result = res.result;
    const text = result.content?.[0]?.text ?? '';
    return { raw: result, isError: result.isError === true, data: text ? JSON.parse(text) : null };
  }

  async function close() {
    if (!exited) child.stdin.end();
    return exitPromise;
  }

  return { request, initialize, callTool, close, getStderr: () => stderr };
}

describe('multi-instance MCP stdio routing and host writer server naming', () => {
  let sandbox;
  let packDir;
  let defaultMcp;
  let workMcp;
  let envMcp;

  before(async () => {
    sandbox = makeSandbox('kb-mcp-multi-');
    packDir = path.join(sandbox.root, 'static-pack');
    createFixturePack(packDir, { packId: 'multi-pack', title: 'Multi Pack', trust: 'local' });

    writeSources(
      [
        {
          id: 'default-source',
          backend: 'static',
          transport: 'static-fs',
          uri: packDir,
          trust: 'local',
          mode: 'ro',
          enabled: true,
        },
      ],
      { home: sandbox.kbHome }
    );
    writeSources(
      [
        {
          id: 'work-source',
          backend: 'static',
          transport: 'static-fs',
          uri: packDir,
          trust: 'local',
          mode: 'ro',
          enabled: true,
        },
      ],
      { home: sandbox.kbHome, instance: 'work' }
    );

    defaultMcp = startMcpProcess({ kbHome: sandbox.kbHome, tmpRoot: sandbox.tmpRoot });
    workMcp = startMcpProcess({
      kbHome: sandbox.kbHome,
      tmpRoot: sandbox.tmpRoot,
      instance: 'work',
    });
    envMcp = startMcpProcess({
      kbHome: sandbox.kbHome,
      tmpRoot: sandbox.tmpRoot,
      env: { KB_INSTANCE: 'work' },
    });

    await defaultMcp.initialize();
    await workMcp.initialize();
    await envMcp.initialize();
  });

  after(async () => {
    try {
      await defaultMcp.close();
      await workMcp.close();
      await envMcp.close();
    } finally {
      sandbox.cleanup();
    }
  });

  it('isolates kb_sources_list per MCP server instance and exposes per-instance serverInfo names', async () => {
    const defaultList = await defaultMcp.callTool('kb_sources_list', {});
    assert.equal(defaultList.isError, false);
    assert.deepEqual(defaultList.data.sources.map((s) => s.id), ['default-source']);

    const workList = await workMcp.callTool('kb_sources_list', {});
    assert.equal(workList.isError, false);
    assert.deepEqual(workList.data.sources.map((s) => s.id), ['work-source']);

    const envList = await envMcp.callTool('kb_sources_list', {});
    assert.deepEqual(envList.data.sources.map((s) => s.id), ['work-source']);

    const defaultInit = await defaultMcp.request('initialize', {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'probe', version: '1.0.0' },
    });
    assert.equal(defaultInit.result.serverInfo.name, 'kb');
    const workInit = await workMcp.request('initialize', {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'probe', version: '1.0.0' },
    });
    assert.equal(workInit.result.serverInfo.name, 'kb-work');
    assert.equal(workInit.result.serverInfo.metadata.instance, 'work');

    const defaultSearch = await defaultMcp.callTool('kb_search', { allSources: true });
    assert.equal(defaultSearch.isError, false);
    assert.equal(defaultSearch.data.sources[0].scope.instance, 'default');
    const workSearch = await workMcp.callTool('kb_search', { allSources: true });
    assert.equal(workSearch.isError, false);
    assert.equal(workSearch.data.sources[0].scope.instance, 'work');
    const envDoctor = await envMcp.callTool('kb_source_doctor', { id: 'work-source' });
    assert.equal(envDoctor.isError, false);
    assert.equal(envDoctor.data.scope.instance, 'work');
  });

  it('rejects an invalid --instance for mcp with E_INVALID_INSTANCE and zero writes', async () => {
    const missingHome = path.join(sandbox.root, 'mcp-never-created');
    const res = await runKb(
      ['--home', missingHome, '--instance', 'Bad/Instance', '--json', 'mcp'],
      { env: { KB_INSTANCE: '' } }
    );
    assert.equal(res.code, 1);
    assert.equal(parseJson(res.stdout).error.code, 'E_INVALID_INSTANCE');
    assert.equal(fs.existsSync(missingHome), false);
  });

  it('all 5 host writers emit default kb / named kb-<instance> server names with --instance or KB_INSTANCE', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-mcp-writers-'));
    try {
      const base = {
        command: process.execPath,
        args: [KB_BIN, 'mcp'],
        env: { KB_HOME: '/synthetic/kb-home' },
      };
      for (const format of MCP_HOST_FORMATS) {
        // Default instance -> server name kb
        const defaultSpec = { ...base, instance: 'default' };
        const defaultOut = await writeMcpConfig(format, defaultSpec, {
          filePath: format === 'vscode' || format === 'json-mcpServers' || format === 'toml'
            ? path.join(tmpDir, `default-${format}.${format === 'toml' ? 'toml' : 'json'}`)
            : undefined,
        });
        if (format === 'vscode') {
          const parsed = JSON.parse(fs.readFileSync(defaultOut.filePath, 'utf8'));
          assert.ok(parsed.servers.kb);
          assert.ok(parsed.servers.kb.args.includes('--instance'));
          assert.equal(parsed.servers.kb.env.KB_INSTANCE, 'default');
        } else if (format === 'json-mcpServers') {
          const parsed = JSON.parse(fs.readFileSync(defaultOut.filePath, 'utf8'));
          assert.ok(parsed.mcpServers.kb);
          assert.equal(parsed.mcpServers.kb.env.KB_INSTANCE, 'default');
        } else if (format === 'toml') {
          const text = fs.readFileSync(defaultOut.filePath, 'utf8');
          assert.ok(text.includes('[mcp_servers.kb]'));
          assert.ok(text.includes('KB_INSTANCE = "default"'));
        } else if (format === 'cli-json-add') {
          assert.ok(defaultOut.args.includes('kb'));
          const payload = JSON.parse(defaultOut.args[defaultOut.args.length - 1]);
          assert.ok(payload.args.includes('--instance'));
          assert.equal(payload.env.KB_INSTANCE, 'default');
        } else {
          assert.equal(defaultOut.descriptor.name, 'kb');
          assert.ok(defaultOut.descriptor.args.includes('--instance'));
          assert.equal(defaultOut.descriptor.env.KB_INSTANCE, 'default');
        }

        // Named instance -> server name kb-<instance>, explicit name override still honored
        const workSpec = { ...base, instance: 'work' };
        const workFile =
          format === 'vscode' || format === 'json-mcpServers' || format === 'toml'
            ? path.join(tmpDir, `work-${format}.${format === 'toml' ? 'toml' : 'json'}`)
            : undefined;
        const workOut = await writeMcpConfig(format, workSpec, { filePath: workFile });
        if (format === 'vscode' || format === 'json-mcpServers') {
          const parsed = JSON.parse(fs.readFileSync(workOut.filePath, 'utf8'));
          const container = format === 'vscode' ? parsed.servers : parsed.mcpServers;
          assert.ok(container['kb-work'], `${format} must use kb-work`);
          assert.ok(!container.kb, `${format} must not overwrite kb`);
          assert.ok(container['kb-work'].args.includes('work'));
          assert.equal(container['kb-work'].env.KB_INSTANCE, 'work');
          assert.equal(
            verifyMcpConfigParity(format, workSpec, { filePath: workOut.filePath }).ok,
            true
          );
        } else if (format === 'toml') {
          const text = fs.readFileSync(workOut.filePath, 'utf8');
          assert.ok(text.includes('[mcp_servers.kb-work]'));
          assert.ok(text.includes('[mcp_servers.kb-work.env]'));
          assert.ok(text.includes('KB_INSTANCE = "work"'));
          assert.equal(
            verifyMcpConfigParity(format, workSpec, { filePath: workOut.filePath }).ok,
            true
          );
        } else if (format === 'cli-json-add') {
          assert.ok(workOut.args.includes('kb-work'));
          const payload = JSON.parse(workOut.args[workOut.args.length - 1]);
          assert.ok(payload.args.includes('--instance'));
          assert.ok(payload.args.includes('work'));
          assert.equal(payload.env.KB_INSTANCE, 'work');
        } else {
          assert.equal(workOut.descriptor.name, 'kb-work');
          assert.ok(workOut.descriptor.args.includes('work'));
          assert.equal(workOut.descriptor.env.KB_INSTANCE, 'work');
        }

        const customOut = await writeMcpConfig(format, {
          ...workSpec,
          name: 'kb-work-custom',
        });
        if (format === 'cli-json-add') {
          assert.ok(customOut.args.includes('kb-work-custom'));
        } else if (format === 'native-api') {
          assert.equal(customOut.descriptor.name, 'kb-work-custom');
        } else {
          assert.ok(customOut.content.includes('kb-work-custom'));
        }
      }

      // Multiple instances can coexist in a single JSON config without overwriting kb
      const sharedPath = path.join(tmpDir, 'shared-mcp.json');
      await writeMcpConfig('json-mcpServers', { ...base, instance: 'default' }, { filePath: sharedPath });
      await writeMcpConfig('json-mcpServers', { ...base, instance: 'research' }, { filePath: sharedPath });
      const shared = JSON.parse(fs.readFileSync(sharedPath, 'utf8'));
      assert.ok(shared.mcpServers.kb);
      assert.ok(shared.mcpServers['kb-research']);
      assert.equal(shared.mcpServers['kb-research'].env.KB_INSTANCE, 'research');
      assert.equal(
        verifyMcpConfigParity('json-mcpServers', { ...base, instance: 'research' }, { filePath: sharedPath }).ok,
        true
      );

      // Invalid instance must fail closed in host writers
      await assert.rejects(
        () => writeMcpConfig('native-api', { ...base, instance: '../bad' }),
        (err) => err.code === 'E_INVALID_INSTANCE'
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
