import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';

import {
  bindingsFilePath,
  sourcesFilePath,
  writeDaemonConfig,
  writeDaemonMetadata,
} from '../../src/config/registries.mjs';
import {
  checkDoc07RegistrySchemas,
  checkDoc08DaemonIpc,
  checkDoc11McpWiring,
} from '../../src/doctor/checks.mjs';
import { createFixturePack, makeSandbox, parseJson, runKb } from './helpers.mjs';

const STATUS_FIELDS = [
  'expiresAt',
  'idleTimeoutMs',
  'instance',
  'lastActivityAt',
  'pid',
  'running',
  'schemaVersion',
  'socketPath',
  'state',
  'transport',
];

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

describe('multi-instance CLI, instance bindings, daemon lifecycle, and doctor awareness', () => {
  let sandbox;
  let packDir;

  before(() => {
    sandbox = makeSandbox('kb-cli-multi-');
    packDir = path.join(sandbox.root, 'static-pack');
    createFixturePack(packDir, { packId: 'local-pack', title: 'Local Pack', trust: 'local' });
  });

  after(() => {
    sandbox.cleanup();
  });

  it('rejects invalid --instance and KB_INSTANCE with E_INVALID_INSTANCE and zero filesystem writes', async () => {
    const missingHome = path.join(sandbox.root, 'never-created-home');
    const explicitBad = await runKb(
      ['--home', missingHome, '--tmp-root', sandbox.tmpRoot, '--instance', '../escape', '--json', 'source', 'list'],
      { env: { KB_INSTANCE: '' } }
    );
    assert.equal(explicitBad.code, 1);
    const badJson = parseJson(explicitBad.stdout);
    assert.equal(badJson.error.code, 'E_INVALID_INSTANCE');
    assert.equal(fs.existsSync(missingHome), false);
    assert.equal(fs.existsSync(sandbox.tmpRoot), true);
    assert.deepEqual(
      fs.readdirSync(sandbox.tmpRoot).filter((name) => name.startsWith('kb-')),
      []
    );

    const envBad = await runKb(
      ['--home', missingHome, '--tmp-root', sandbox.tmpRoot, '--json', 'source', 'list'],
      { env: { KB_INSTANCE: 'Bad Instance' } }
    );
    assert.equal(envBad.code, 1);
    assert.equal(parseJson(envBad.stdout).error.code, 'E_INVALID_INSTANCE');
    assert.equal(fs.existsSync(missingHome), false);

    const denied = await runKb(
      ['--home', missingHome, '--tmp-root', sandbox.tmpRoot, '--json', 'daemon', 'start', '--instance', 'constructor'],
      { env: {} }
    );
    assert.equal(denied.code, 1);
    assert.equal(parseJson(denied.stdout).error.code, 'E_INVALID_INSTANCE');
    assert.equal(fs.existsSync(missingHome), false);
  });

  it('routes instance-scoped registries and resolves directory bindings with flag/env overrides', async () => {
    const home = path.join(sandbox.root, 'bind-home');
    const ws = path.join(sandbox.root, 'bound-workspace');
    fs.mkdirSync(home, { mode: 0o700 });
    fs.mkdirSync(ws, { mode: 0o700 });

    const addDefault = await runKb([
      '--home',
      home,
      '--json',
      'source',
      'add',
      'default-src',
      '--backend',
      'static',
      '--transport',
      'static-fs',
      '--uri',
      packDir,
      '--trust',
      'local',
      '--mode',
      'ro',
    ]);
    assert.equal(addDefault.code, 0, addDefault.stderr);

    const addWork = await runKb([
      '--home',
      home,
      '--instance',
      'work',
      '--json',
      'source',
      'add',
      'work-src',
      '--backend',
      'static',
      '--transport',
      'static-fs',
      '--uri',
      packDir,
      '--trust',
      'local',
      '--mode',
      'ro',
    ]);
    assert.equal(addWork.code, 0, addWork.stderr);
    assert.equal(fs.existsSync(sourcesFilePath({ home, instance: 'work' })), true);
    assert.notEqual(
      sourcesFilePath({ home, instance: 'work' }),
      sourcesFilePath({ home, instance: 'default' })
    );

    const listDefault = parseJson(
      (await runKb(['--home', home, '--json', 'source', 'list'], { env: { KB_INSTANCE: '' } })).stdout
    );
    assert.deepEqual(listDefault.sources.map((s) => s.id), ['default-src']);
    const listWork = parseJson(
      (await runKb(['--home', home, '--json', 'source', 'list'], {
        env: envWith('KB_INSTANCE', 'work'),
      })).stdout
    );
    assert.deepEqual(listWork.sources.map((s) => s.id), ['work-src']);

    const bind = await runKb([
      '--home',
      home,
      '--json',
      'instance',
      'bind',
      'work',
      '--dir',
      ws,
      '--idle-timeout',
      '30m',
    ]);
    assert.equal(bind.code, 0, bind.stderr);
    const bindResult = parseJson(bind.stdout);
    assert.equal(bindResult.created, true);
    assert.equal(
      bindResult.binding.dir,
      process.platform === 'win32' ? fs.realpathSync(ws).toLowerCase() : fs.realpathSync(ws)
    );
    assert.equal(bindResult.binding.idleTimeout, '30m');
    if (process.platform !== 'win32') {
      assert.equal(fs.lstatSync(bindingsFilePath({ home })).mode & 0o777, 0o600);
    }

    const invalidBind = await runKb([
      '--home',
      home,
      '--json',
      'instance',
      'bind',
      'work',
      '--dir',
      ws,
      '--idle-timeout',
      '0m',
    ]);
    assert.equal(invalidBind.code, 1);
    assert.equal(parseJson(invalidBind.stdout).error.code, 'E_INVALID_IDLE_TIMEOUT');

    const bindings = parseJson(
      (await runKb(['--home', home, '--json', 'instance', 'bindings'])).stdout
    );
    assert.equal(bindings.bindings.length, 1);
    assert.equal(bindings.bindings[0].instance, 'work');

    // Bound cwd selects the bound instance
    const viaBinding = parseJson(
      (await runKb(['--home', home, '--json', 'source', 'list'], {
        cwd: ws,
        env: { KB_INSTANCE: '' },
      })).stdout
    );
    assert.deepEqual(viaBinding.sources.map((s) => s.id), ['work-src']);

    // Env overrides binding; explicit flag overrides env
    const viaEnv = parseJson(
      (await runKb(['--home', home, '--json', 'source', 'list'], {
        cwd: ws,
        env: { KB_INSTANCE: 'other' },
      })).stdout
    );
    assert.deepEqual(viaEnv.sources, []);
    const viaFlag = parseJson(
      (await runKb(['--home', home, '--instance', 'default', '--json', 'source', 'list'], {
        cwd: ws,
        env: { KB_INSTANCE: 'other' },
      })).stdout
    );
    assert.deepEqual(viaFlag.sources.map((s) => s.id), ['default-src']);

    const unbind = parseJson(
      (await runKb(['--home', home, '--json', 'instance', 'unbind', '--dir', ws])).stdout
    );
    assert.equal(unbind.removed, true);
    assert.equal(unbind.bindings.length, 0);
  });

  it('starts, lists, reports exact status fields, detects already-running, and stops named instances', async () => {
    const home = path.join(sandbox.root, 'daemon-home');
    fs.mkdirSync(home, { mode: 0o700 });

    const stopAllCleanup = async () => {
      await runKb(['--home', home, '--tmp-root', sandbox.tmpRoot, 'daemon', 'stop', '--all', '--json']);
    };
    try {
      const startWork = await runKb([
        '--home',
        home,
        '--tmp-root',
        sandbox.tmpRoot,
        'daemon',
        'start',
        '--instance',
        'work',
        '--idle-timeout',
        '2h',
        '--json',
      ]);
      assert.equal(startWork.code, 0, startWork.stderr + startWork.stdout);
      const started = parseJson(startWork.stdout);
      assert.equal(started.started, true);
      assert.equal(started.instance, 'work');

      const status = await runKb([
        '--home',
        home,
        '--tmp-root',
        sandbox.tmpRoot,
        'daemon',
        'status',
        '--instance',
        'work',
        '--json',
      ]);
      assert.equal(status.code, 0, status.stderr);
      const statusJson = parseJson(status.stdout);
      assert.deepEqual(Object.keys(statusJson).sort(), STATUS_FIELDS);
      assert.equal(statusJson.schemaVersion, 1);
      assert.equal(statusJson.instance, 'work');
      assert.equal(statusJson.running, true);
      assert.equal(statusJson.state, 'running');
      assert.equal(typeof statusJson.pid, 'number');
      assert.equal(statusJson.transport, process.platform === 'win32' ? 'named-pipe' : 'unix-socket');
      assert.equal(statusJson.idleTimeoutMs, 7_200_000);
      assert.equal(typeof statusJson.lastActivityAt, 'string');
      assert.equal(typeof statusJson.expiresAt, 'string');

      const list = await runKb([
        '--home',
        home,
        '--tmp-root',
        sandbox.tmpRoot,
        'daemon',
        'list',
        '--json',
      ]);
      assert.equal(list.code, 0, list.stderr);
      const listed = parseJson(list.stdout);
      const workEntry = listed.instances.find((i) => i.instance === 'work');
      const defaultEntry = listed.instances.find((i) => i.instance === 'default');
      assert.equal(workEntry.running, true);
      assert.equal(workEntry.idleTimeoutMs, 7_200_000);
      assert.equal(defaultEntry.state, 'stopped');

      const again = await runKb([
        '--home',
        home,
        '--tmp-root',
        sandbox.tmpRoot,
        'daemon',
        'start',
        '--instance',
        'work',
        '--json',
      ]);
      assert.equal(again.code, 1);
      assert.equal(parseJson(again.stdout).error.code, 'E_ALREADY_RUNNING');

      const stop = await runKb([
        '--home',
        home,
        '--tmp-root',
        sandbox.tmpRoot,
        'daemon',
        'stop',
        '--instance',
        'work',
        '--json',
      ]);
      assert.equal(stop.code, 0, stop.stderr);
      assert.equal(parseJson(stop.stdout).stopped, true);

      const stopped = await runKb([
        '--home',
        home,
        '--tmp-root',
        sandbox.tmpRoot,
        'daemon',
        'status',
        '--instance',
        'work',
        '--json',
      ]);
      assert.equal(stopped.code, 1);
      const stoppedJson = parseJson(stopped.stdout);
      assert.equal(stoppedJson.state, 'stopped');
      assert.equal(stoppedJson.running, false);
      assert.equal(stoppedJson.pid, null);
      assert.equal(fs.existsSync(path.join(home, 'instances', 'work', 'daemon.token')), false);
      assert.equal(fs.existsSync(path.join(home, 'instances', 'work', 'daemon.json')), false);
    } finally {
      await stopAllCleanup();
    }
  });

  it('scopes daemon stop --all to the current kbHome and supports prune and stop --force', async () => {
    const homeA = path.join(sandbox.root, 'scope-a');
    const homeB = path.join(sandbox.root, 'scope-b');
    fs.mkdirSync(homeA, { mode: 0o700 });
    fs.mkdirSync(homeB, { mode: 0o700 });
    let child = null;
    try {
      const startA = await runKb([
        '--home',
        homeA,
        '--tmp-root',
        sandbox.tmpRoot,
        'daemon',
        'start',
        '--json',
      ]);
      assert.equal(startA.code, 0, startA.stderr);
      const startB = await runKb([
        '--home',
        homeB,
        '--tmp-root',
        sandbox.tmpRoot,
        'daemon',
        'start',
        '--json',
      ]);
      assert.equal(startB.code, 0, startB.stderr);

      const stopA = await runKb([
        '--home',
        homeA,
        '--tmp-root',
        sandbox.tmpRoot,
        'daemon',
        'stop',
        '--all',
        '--json',
      ]);
      assert.equal(stopA.code, 0, stopA.stderr);
      const bg = await runKb([
        '--home',
        homeB,
        '--tmp-root',
        sandbox.tmpRoot,
        'daemon',
        'status',
        '--json',
      ]);
      assert.equal(bg.code, 0, 'stop --all must never touch another kbHome');
      assert.equal(parseJson(bg.stdout).running, true);

      // Prune stale dead locked artifacts under homeA only
      const staleDir = path.join(homeA, 'instances', 'stale');
      fs.mkdirSync(staleDir, { recursive: true, mode: 0o700 });
      const deadPid = 999999;
      fs.writeFileSync(path.join(staleDir, 'daemon.pid'), `${deadPid}\n`, {
        encoding: 'utf8',
        mode: 0o600,
      });
      fs.writeFileSync(path.join(staleDir, 'daemon.token'), `${'e'.repeat(64)}\n`, {
        encoding: 'utf8',
        mode: 0o600,
      });
      if (process.platform !== 'win32') {
        fs.chmodSync(staleDir, 0o700);
        fs.chmodSync(path.join(staleDir, 'daemon.pid'), 0o600);
        fs.chmodSync(path.join(staleDir, 'daemon.token'), 0o600);
      }
      const prune = await runKb([
        '--home',
        homeA,
        '--tmp-root',
        sandbox.tmpRoot,
        'daemon',
        'prune',
        '--json',
      ]);
      assert.equal(prune.code, 0, prune.stderr);
      const pruneRes = parseJson(prune.stdout);
      assert.equal(pruneRes.pruned.some((p) => p.instance === 'stale'), true);
      assert.equal(fs.existsSync(path.join(staleDir, 'daemon.pid')), false);
      assert.equal(fs.existsSync(path.join(staleDir, 'daemon.token')), false);

      // stop --force kills a validated PID and compare-deletes owned runtime files
      const hungDir = path.join(homeA, 'instances', 'hung');
      fs.mkdirSync(hungDir, { recursive: true, mode: 0o700 });
      child = spawn(process.execPath, ['-e', 'setInterval(()=>{},1000)'], {
        shell: false,
        windowsHide: true,
        stdio: 'ignore',
      });
      await sleep(80);
      assert.ok(child.pid > 0);
      fs.writeFileSync(path.join(hungDir, 'daemon.pid'), `${child.pid}\n`, {
        encoding: 'utf8',
        mode: 0o600,
      });
      fs.writeFileSync(path.join(hungDir, 'daemon.token'), `${'f'.repeat(64)}\n`, {
        encoding: 'utf8',
        mode: 0o600,
      });
      writeDaemonMetadata(
        {
          schemaVersion: 1,
          instance: 'hung',
          pid: child.pid,
          startedAt: '2026-12-31T00:00:00Z',
          updatedAt: '2026-12-31T00:00:00Z',
          idleTimeoutMs: 3_600_000,
          lastActivityAt: '2026-12-31T00:00:00Z',
          expiresAt: null,
        },
        { home: homeA, instance: 'hung' }
      );
      if (process.platform !== 'win32') {
        fs.chmodSync(hungDir, 0o700);
        fs.chmodSync(path.join(hungDir, 'daemon.pid'), 0o600);
        fs.chmodSync(path.join(hungDir, 'daemon.token'), 0o600);
      }
      const force = await runKb([
        '--home',
        homeA,
        '--tmp-root',
        sandbox.tmpRoot,
        'daemon',
        'stop',
        '--instance',
        'hung',
        '--force',
        '--json',
      ]);
      assert.equal(force.code, 0, force.stderr + force.stdout);
      const forcedJson = parseJson(force.stdout);
      assert.equal(forcedJson.forced, true);
      assert.equal(forcedJson.stopped, true);
      assert.equal(fs.existsSync(path.join(hungDir, 'daemon.pid')), false);
      assert.equal(fs.existsSync(path.join(hungDir, 'daemon.token')), false);
      assert.equal(fs.existsSync(path.join(hungDir, 'daemon.json')), false);
    } finally {
      if (child && child.exitCode === null) {
        child.kill('SIGKILL');
      }
      await runKb(['--home', homeA, '--tmp-root', sandbox.tmpRoot, 'daemon', 'stop', '--all', '--force', '--json']);
      await runKb(['--home', homeB, '--tmp-root', sandbox.tmpRoot, 'daemon', 'stop', '--all', '--force', '--json']);
    }
  });

  it('detached daemon worker receives --cwd so binding idle TTL applies like foreground', async () => {
    const home = path.join(sandbox.root, 'cwd-binding-home');
    const ws = path.join(sandbox.root, 'cwd-binding-ws');
    fs.mkdirSync(home, { mode: 0o700 });
    fs.mkdirSync(ws, { mode: 0o700 });
    const bind = await runKb([
      '--home',
      home,
      '--json',
      'instance',
      'bind',
      'work',
      '--dir',
      ws,
      '--idle-timeout',
      '30m',
    ]);
    assert.equal(bind.code, 0, bind.stderr + bind.stdout);
    try {
      const start = await runKb(
        [
          '--home',
          home,
          '--tmp-root',
          sandbox.tmpRoot,
          'daemon',
          'start',
          '--instance',
          'work',
          '--json',
        ],
        { cwd: ws, env: { KB_INSTANCE: '' } }
      );
      assert.equal(start.code, 0, start.stderr + start.stdout);
      const started = parseJson(start.stdout);
      assert.equal(started.started, true);
      assert.equal(started.instance, 'work');
      assert.equal(started.idleTimeoutMs, 1_800_000);

      const status = await runKb([
        '--home',
        home,
        '--tmp-root',
        sandbox.tmpRoot,
        'daemon',
        'status',
        '--instance',
        'work',
        '--json',
      ]);
      assert.equal(status.code, 0, status.stderr);
      assert.equal(parseJson(status.stdout).idleTimeoutMs, 1_800_000);
    } finally {
      await runKb([
        '--home',
        home,
        '--tmp-root',
        sandbox.tmpRoot,
        'daemon',
        'stop',
        '--all',
        '--force',
        '--json',
      ]);
    }
  });

  it('daemon stop --force refuses symlinked or foreign-instance daemon.json before killing PID', async () => {
    if (process.platform === 'win32') return;
    const home = path.join(sandbox.root, 'force-refuse-home');
    const dir = path.join(home, 'instances', 'hung');
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.chmodSync(home, 0o700);
    fs.chmodSync(path.join(home, 'instances'), 0o700);
    fs.chmodSync(dir, 0o700);
    let child = null;
    try {
      child = spawn(process.execPath, ['-e', 'setInterval(()=>{},1000)'], {
        shell: false,
        windowsHide: true,
        stdio: 'ignore',
      });
      await sleep(80);
      assert.ok(child.pid > 0);
      fs.writeFileSync(path.join(dir, 'daemon.pid'), `${child.pid}\n`, {
        encoding: 'utf8',
        mode: 0o600,
      });
      fs.chmodSync(path.join(dir, 'daemon.pid'), 0o600);

      const externalMeta = path.join(sandbox.root, 'external-daemon.json');
      fs.writeFileSync(externalMeta, '{"schemaVersion":1}\n', { encoding: 'utf8', mode: 0o600 });
      fs.symlinkSync(externalMeta, path.join(dir, 'daemon.json'));
      const symlinkStop = await runKb([
        '--home',
        home,
        '--tmp-root',
        sandbox.tmpRoot,
        'daemon',
        'stop',
        '--instance',
        'hung',
        '--force',
        '--json',
      ]);
      assert.equal(symlinkStop.code, 1, symlinkStop.stdout + symlinkStop.stderr);
      assert.equal(parseJson(symlinkStop.stdout).error.code, 'KB_REGISTRY_SYMLINK');
      assert.equal(child.exitCode, null, 'symlinked daemon.json must not kill the PID');
      assert.doesNotThrow(() => process.kill(child.pid, 0));
      assert.equal(fs.existsSync(path.join(dir, 'daemon.pid')), true);

      fs.unlinkSync(path.join(dir, 'daemon.json'));
      fs.writeFileSync(
        path.join(dir, 'daemon.json'),
        `${JSON.stringify({
          schemaVersion: 1,
          instance: 'other',
          pid: child.pid,
          startedAt: '2026-12-31T00:00:00Z',
          updatedAt: '2026-12-31T00:00:00Z',
          idleTimeoutMs: 3_600_000,
          lastActivityAt: '2026-12-31T00:00:00Z',
          expiresAt: null,
        })}\n`,
        { encoding: 'utf8', mode: 0o600 }
      );
      fs.chmodSync(path.join(dir, 'daemon.json'), 0o600);
      const foreignStop = await runKb([
        '--home',
        home,
        '--tmp-root',
        sandbox.tmpRoot,
        'daemon',
        'stop',
        '--instance',
        'hung',
        '--force',
        '--json',
      ]);
      assert.equal(foreignStop.code, 1, foreignStop.stdout + foreignStop.stderr);
      assert.equal(parseJson(foreignStop.stdout).error.code, 'KB_REGISTRY_SCHEMA_INVALID');
      assert.equal(child.exitCode, null, 'foreign-instance daemon.json must not kill the PID');
      assert.doesNotThrow(() => process.kill(child.pid, 0));
      assert.equal(fs.existsSync(path.join(dir, 'daemon.pid')), true);
    } finally {
      if (child && child.exitCode === null) child.kill('SIGKILL');
    }
  });

  it('writes per-instance MCP host configs (kb and kb-<instance>) and honors --server-name', async () => {
    const home = path.join(sandbox.root, 'bootstrap-home');
    const ws = path.join(sandbox.root, 'bootstrap-ws');
    fs.mkdirSync(home, { mode: 0o700 });
    fs.mkdirSync(ws, { mode: 0o700 });
    const configPath = path.join(ws, 'mcp.json');

    const bootDefault = await runKb([
      '--home',
      home,
      'bootstrap',
      '--dir',
      ws,
      '--host',
      'json-mcpServers',
      '--config',
      configPath,
      '--json',
    ]);
    assert.equal(bootDefault.code, 0, bootDefault.stderr);
    let parsed = parseJson(fs.readFileSync(configPath, 'utf8'));
    assert.equal(parsed.mcpServers.kb.command, process.execPath);
    assert.ok(parsed.mcpServers.kb.args.includes('--instance'));
    assert.equal(parsed.mcpServers.kb.env.KB_HOME, home);

    const bootWork = await runKb([
      '--home',
      home,
      'bootstrap',
      '--instance',
      'work',
      '--dir',
      ws,
      '--host',
      'json-mcpServers',
      '--config',
      configPath,
      '--json',
    ]);
    assert.equal(bootWork.code, 0, bootWork.stderr + bootWork.stdout);
    parsed = parseJson(fs.readFileSync(configPath, 'utf8'));
    assert.ok(parsed.mcpServers.kb, 'attaching a named instance must not overwrite kb');
    assert.ok(parsed.mcpServers['kb-work']);
    assert.ok(parsed.mcpServers['kb-work'].args.includes('--instance'));
    assert.ok(parsed.mcpServers['kb-work'].args.includes('work'));
    assert.equal(parsed.mcpServers['kb-work'].env.KB_INSTANCE, 'work');

    const bootNamed = await runKb([
      '--home',
      home,
      'bootstrap',
      '--instance',
      'work',
      '--dir',
      ws,
      '--host',
      'json-mcpServers',
      '--config',
      configPath,
      '--server-name',
      'kb-work-custom',
      '--json',
    ]);
    assert.equal(bootNamed.code, 0, bootNamed.stderr + bootNamed.stdout);
    parsed = parseJson(fs.readFileSync(configPath, 'utf8'));
    assert.ok(parsed.mcpServers['kb-work-custom']);
    assert.ok(parsed.mcpServers['kb-work']);
  });

  it('doctor validates per-instance schemas, bindings WARN, TTL mismatch INFO, and per-instance MCP wiring', async () => {
    const home = path.join(sandbox.root, 'doctor-home');
    const workDir = path.join(home, 'instances', 'work');
    fs.mkdirSync(workDir, { recursive: true, mode: 0o700 });
    if (process.platform !== 'win32') {
      fs.chmodSync(home, 0o700);
      fs.chmodSync(path.join(home, 'instances'), 0o700);
      fs.chmodSync(workDir, 0o700);
    }

    // Nonexistent binding dir yields DOC-07 WARN, not crash
    const missingDir = path.join(sandbox.root, 'vanished-dir');
    fs.writeFileSync(
      bindingsFilePath({ home }),
      `${JSON.stringify({
        dir: missingDir,
        instance: 'work',
        updatedAt: '2026-12-31T00:00:00Z',
      })}\n`,
      { encoding: 'utf8', mode: 0o600 }
    );
    if (process.platform !== 'win32') fs.chmodSync(bindingsFilePath({ home }), 0o600);
    const doc07 = await checkDoc07RegistrySchemas({ home, env: {} });
    assert.equal(doc07.status, 'warn');
    assert.match(doc07.detail, /WARN/);
    fs.unlinkSync(bindingsFilePath({ home }));

    // Config vs running daemon.json TTL mismatch emits INFO
    writeDaemonConfig(
      {
        schemaVersion: 1,
        instance: 'work',
        idleTimeout: '30m',
        updatedAt: '2026-12-31T00:00:00Z',
      },
      { home, instance: 'work' }
    );
    writeDaemonMetadata(
      {
        schemaVersion: 1,
        instance: 'work',
        pid: 12345,
        startedAt: '2026-12-31T00:00:00Z',
        updatedAt: '2026-12-31T00:00:00Z',
        idleTimeoutMs: 3_600_000,
        lastActivityAt: '2026-12-31T00:00:00Z',
        expiresAt: null,
      },
      { home, instance: 'work' }
    );
    const doc08Info = await checkDoc08DaemonIpc({
      home,
      env: {},
      tmpRoot: sandbox.tmpRoot,
      instance: 'work',
    });
    assert.equal(doc08Info.status, 'pass');
    assert.match(doc08Info.detail, /INFO/);

    // Higher-precedence env TTL matching the running daemon suppresses spurious INFO
    const doc08EnvMatch = await checkDoc08DaemonIpc({
      home,
      env: { KB_DAEMON_IDLE_TIMEOUT: '60m' },
      tmpRoot: sandbox.tmpRoot,
      instance: 'work',
    });
    assert.equal(doc08EnvMatch.status, 'pass');
    assert.doesNotMatch(doc08EnvMatch.detail, /INFO/);

    // DOC-08 --all verifies named instance directory mode 0700
    if (process.platform !== 'win32') {
      const looseDir = path.join(home, 'instances', 'loose');
      fs.mkdirSync(looseDir, { recursive: true, mode: 0o700 });
      fs.chmodSync(looseDir, 0o755);
      const doc08AllLoose = await checkDoc08DaemonIpc({
        home,
        env: {},
        tmpRoot: sandbox.tmpRoot,
        all: true,
      });
      assert.equal(doc08AllLoose.status, 'fail');
      assert.match(doc08AllLoose.detail, /loose/);
      assert.match(doc08AllLoose.detail, /0700/);
      fs.chmodSync(looseDir, 0o700);
      const doc08AllFixed = await checkDoc08DaemonIpc({
        home,
        env: {},
        tmpRoot: sandbox.tmpRoot,
        all: true,
      });
      assert.equal(doc08AllFixed.status, 'pass');
      fs.rmSync(looseDir, { recursive: true, force: true });
    }

    // Explicit 0/never disabled idle timeout emits DOC-08 WARN
    writeDaemonConfig(
      {
        schemaVersion: 1,
        instance: 'work',
        idleTimeout: 'never',
        updatedAt: '2026-12-31T00:00:00Z',
      },
      { home, instance: 'work' }
    );
    const doc08Warn = await checkDoc08DaemonIpc({
      home,
      env: {},
      tmpRoot: sandbox.tmpRoot,
      instance: 'work',
    });
    assert.equal(doc08Warn.status, 'warn');
    assert.match(doc08Warn.detail, /WARN/);

    // DOC-11 verifies distinct per-instance server entries and detects overwrite collisions
    const ws = path.join(sandbox.root, 'doctor-ws');
    fs.mkdirSync(ws, { mode: 0o700 });
    const configPath = path.join(ws, 'mcp.json');
    await runKb(['--home', home, 'bootstrap', '--dir', ws, '--host', 'json-mcpServers', '--config', configPath, '--json']);
    await runKb([
      '--home',
      home,
      'bootstrap',
      '--instance',
      'work',
      '--dir',
      ws,
      '--host',
      'json-mcpServers',
      '--config',
      configPath,
      '--json',
    ]);
    const config = parseJson(fs.readFileSync(configPath, 'utf8'));
    const defaultSpec = {
      name: 'kb',
      instance: 'default',
      command: process.execPath,
      args: config.mcpServers.kb.args,
      env: { KB_HOME: home, KB_INSTANCE: 'default' },
    };
    const workSpec = {
      name: 'kb-work',
      instance: 'work',
      command: process.execPath,
      args: config.mcpServers['kb-work'].args,
      env: { KB_HOME: home, KB_INSTANCE: 'work' },
    };
    const pass = await checkDoc11McpWiring({
      mcpTargets: [
        { format: 'json-mcpServers', spec: defaultSpec, instance: 'default', filePath: configPath },
        { format: 'json-mcpServers', spec: workSpec, instance: 'work', filePath: configPath },
      ],
    });
    assert.equal(pass.status, 'pass');
    const collision = await checkDoc11McpWiring({
      mcpTargets: [
        {
          format: 'json-mcpServers',
          spec: { ...defaultSpec, name: 'kb' },
          instance: 'default',
          filePath: configPath,
        },
        {
          format: 'json-mcpServers',
          spec: { ...workSpec, name: 'kb' },
          instance: 'work',
          serverName: 'kb',
          filePath: configPath,
        },
      ],
    });
    assert.equal(collision.status, 'fail');
    assert.match(collision.detail, /overwrites|mismatch|missing/i);
  });
});

function envWith(key, value) {
  return { ...process.env, [key]: value };
}
