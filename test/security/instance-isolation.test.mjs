import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { daemonPaths, parseIdleTimeout, VAULT_AUTO_LOCK_MS } from '../../src/core/constants.mjs';
import { validateSchema } from '../../src/core/schemas.mjs';
import {
  bindingsFilePath,
  daemonConfigFilePath,
  endpointsFilePath,
  ensureInstanceStorage,
  readBindings,
  readDaemonConfig,
  readDaemonMetadata,
  readEndpoints,
  readSources,
  removeBinding,
  resolveBindingForDirectory,
  resolveInstanceSelection,
  sourcesFilePath,
  upsertBinding,
  writeDaemonConfig,
  writeDaemonMetadata,
  writeEndpoints,
  writeSources,
} from '../../src/config/registries.mjs';
import {
  mirrorsRootPath,
  removeMirrorSafely,
  resolveMirrorPath,
} from '../../src/security/mirror-guard.mjs';
import { checkDoc07RegistrySchemas } from '../../src/doctor/checks.mjs';

function makeSandbox(prefix = 'kb-inst-iso-') {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  const home = path.join(root, 'home');
  fs.mkdirSync(home, { mode: 0o700 });
  return {
    root,
    home,
    cleanup() {
      fs.rmSync(root, { recursive: true, force: true });
    },
  };
}

function sampleSource(id, extra = {}) {
  return {
    id,
    backend: 'git',
    transport: 'git-local',
    uri: `/var/tmp/${id}.git`,
    trust: 'local',
    mode: 'rw',
    enabled: true,
    ...extra,
  };
}

function sampleEndpoint(id) {
  return {
    id,
    url: 'https://api.example.invalid/mcp',
    battery: 'core',
    profile: 'default',
    enabled: true,
  };
}

test('instance-scoped sources.jsonl, endpoints.jsonl, and mirror trees are isolated from default', () => {
  const sb = makeSandbox();
  try {
    writeSources([sampleSource('default-src')], { home: sb.home });
    writeEndpoints([sampleEndpoint('default-ep')], { home: sb.home });
    writeSources([sampleSource('work-src')], { home: sb.home, instance: 'work' });
    writeEndpoints([sampleEndpoint('work-ep')], { home: sb.home, instance: 'work' });

    const defSources = readSources({ home: sb.home });
    const workSources = readSources({ home: sb.home, instance: 'work' });
    assert.deepEqual(defSources.map((s) => s.id), ['default-src']);
    assert.deepEqual(workSources.map((s) => s.id), ['work-src']);
    assert.deepEqual(readEndpoints({ home: sb.home }).map((e) => e.id), ['default-ep']);
    assert.deepEqual(readEndpoints({ home: sb.home, instance: 'work' }).map((e) => e.id), ['work-ep']);

    assert.equal(
      sourcesFilePath({ home: sb.home, instance: 'work' }),
      path.join(path.resolve(sb.home), 'instances', 'work', 'sources.jsonl')
    );
    assert.equal(
      endpointsFilePath({ home: sb.home, instance: 'work' }),
      path.join(path.resolve(sb.home), 'instances', 'work', 'endpoints.jsonl')
    );
    if (process.platform !== 'win32') {
      assert.equal(fs.lstatSync(sourcesFilePath({ home: sb.home, instance: 'work' })).mode & 0o777, 0o600);
    }

    // Named instances cold-start with empty arrays when only default is populated
    assert.deepEqual(readSources({ home: sb.home, instance: 'fresh' }), []);
    assert.deepEqual(readEndpoints({ home: sb.home, instance: 'fresh' }), []);

    // Mirrors are also instance-scoped and containment still applies per instance
    const defMirrorRoot = mirrorsRootPath({ home: sb.home });
    const workMirrorRoot = mirrorsRootPath({ home: sb.home, instance: 'work' });
    assert.notEqual(defMirrorRoot, workMirrorRoot);
    assert.equal(workMirrorRoot, path.join(path.resolve(sb.home), 'instances', 'work', 'cache', 'mirrors'));
    const workMirror = resolveMirrorPath('https://git.example.invalid/org/repo.git', {
      home: sb.home,
      instance: 'work',
    });
    assert.equal(path.dirname(workMirror), workMirrorRoot);
    fs.mkdirSync(workMirror, { recursive: true });
    fs.writeFileSync(path.join(workMirror, 'HEAD'), 'ref: refs/heads/main\n', 'utf8');
    const removed = removeMirrorSafely(workMirror, { home: sb.home, instance: 'work' });
    assert.equal(removed.removed, true);
    assert.equal(fs.existsSync(workMirror), false);

    // Cross-instance removal is rejected
    const otherMirror = resolveMirrorPath('https://git.example.invalid/org/repo.git', {
      home: sb.home,
      instance: 'fresh',
    });
    fs.mkdirSync(otherMirror, { recursive: true });
    assert.throws(
      () => removeMirrorSafely(otherMirror, { home: sb.home, instance: 'work' }),
      { code: 'KB_MIRROR_OUTSIDE_ROOT' }
    );
    fs.rmSync(otherMirror, { recursive: true, force: true });
  } finally {
    sb.cleanup();
  }
});

test('bindings.jsonl and daemon.config.json enforce lstat symlink, UID, and 0600 mode hardening', () => {
  if (process.platform === 'win32') return;
  const sb = makeSandbox();
  try {
    const projectDir = path.join(sb.root, 'project');
    fs.mkdirSync(projectDir);
    upsertBinding(
      { dir: projectDir, instance: 'work', idleTimeout: '30m', updatedAt: '2026-12-31T00:00:00Z' },
      { home: sb.home }
    );
    const bindingsPath = bindingsFilePath({ home: sb.home });
    assert.equal(fs.lstatSync(bindingsPath).mode & 0o777, 0o600);
    assert.equal(readBindings({ home: sb.home }).length, 1);

    // Foreign UID mismatch fails closed
    const uid = process.getuid();
    assert.throws(
      () => readBindings({ home: sb.home, uid: uid + 1 }),
      { code: 'KB_REGISTRY_UID_MISMATCH' }
    );

    // Loose permissions fail closed
    fs.chmodSync(bindingsPath, 0o644);
    assert.throws(() => readBindings({ home: sb.home }), { code: 'KB_REGISTRY_MODE_INVALID' });
    fs.chmodSync(bindingsPath, 0o600);

    // Symlink and broken symlink bindings rejected
    const target = path.join(sb.root, 'real-bindings.jsonl');
    fs.renameSync(bindingsPath, target);
    fs.symlinkSync(target, bindingsPath);
    assert.throws(() => readBindings({ home: sb.home }), { code: 'KB_REGISTRY_SYMLINK' });
    fs.unlinkSync(bindingsPath);
    fs.symlinkSync(path.join(sb.root, 'missing-bindings.jsonl'), bindingsPath);
    assert.throws(() => readBindings({ home: sb.home }), { code: 'KB_REGISTRY_SYMLINK' });
    fs.unlinkSync(bindingsPath);

    // Per-instance daemon.config.json hardening
    const record = {
      schemaVersion: 1,
      instance: 'work',
      idleTimeout: '15m',
      updatedAt: '2026-12-31T00:00:00Z',
    };
    writeDaemonConfig(record, { home: sb.home, instance: 'work' });
    const configPath = daemonConfigFilePath({ home: sb.home, instance: 'work' });
    assert.equal(fs.lstatSync(configPath).mode & 0o777, 0o600);
    assert.equal(readDaemonConfig({ home: sb.home, instance: 'work' }).idleTimeout, '15m');
    assert.throws(
      () => readDaemonConfig({ home: sb.home, instance: 'work', uid: uid + 1 }),
      { code: 'KB_REGISTRY_UID_MISMATCH' }
    );
    fs.chmodSync(configPath, 0o644);
    assert.throws(
      () => readDaemonConfig({ home: sb.home, instance: 'work' }),
      { code: 'KB_REGISTRY_MODE_INVALID' }
    );
    fs.chmodSync(configPath, 0o600);

    const configTarget = path.join(sb.root, 'real-config.jsonl');
    fs.renameSync(configPath, configTarget);
    fs.symlinkSync(configTarget, configPath);
    assert.throws(
      () => readDaemonConfig({ home: sb.home, instance: 'work' }),
      { code: 'KB_REGISTRY_SYMLINK' }
    );
    assert.throws(
      () =>
        writeDaemonConfig(
          { ...record, instance: 'work' },
          { home: sb.home, instance: 'work' }
        ),
      /symbolic link/i
    );

    // Unknown keys are rejected by strict schemas
    assert.equal(
      validateSchema('daemonConfig', { ...record, autoLockMs: 1 }).ok,
      false
    );
    assert.equal(
      validateSchema('instanceBinding', {
        dir: projectDir,
        instance: 'work',
        updatedAt: '2026-12-31T00:00:00Z',
        vaultAutoLockMs: 1,
      }).ok,
      false
    );
    // Binding idleTimeout grammar rejects invalid values and never influences vault auto-lock
    assert.equal(
      validateSchema('instanceBinding', {
        dir: projectDir,
        instance: 'work',
        idleTimeout: '0m',
        updatedAt: '2026-12-31T00:00:00Z',
      }).ok,
      false
    );
    assert.equal(parseIdleTimeout('never').disabled, true);
    assert.equal(VAULT_AUTO_LOCK_MS, 3_600_000);
  } finally {
    sb.cleanup();
  }
});

test('binding directory matching uses canonical longest segment-boundary prefix and skips missing dirs with DOC-07 WARN', async () => {
  const sb = makeSandbox();
  try {
    const proj = path.join(sb.root, 'proj');
    const projA = path.join(proj, 'a');
    const projASub = path.join(projA, 'x');
    const projAB = path.join(proj, 'ab');
    const projAChild = path.join(proj, 'a-child');
    for (const dir of [projA, projASub, projAB, projAChild]) {
      fs.mkdirSync(dir, { recursive: true });
    }

    // Duplicate rows for the same canonical dir collapse on upsert, preserving first position
    const bindingsPath = bindingsFilePath({ home: sb.home });
    const rawDupRows = [
      { dir: projA, instance: 'one', updatedAt: '2026-12-31T00:00:00Z' },
      { dir: `${projA}${path.sep}`, instance: 'dupe', updatedAt: '2026-12-31T00:00:00Z' },
      { dir: projAB, instance: 'other', updatedAt: '2026-12-31T00:00:00Z' },
    ];
    fs.writeFileSync(
      bindingsPath,
      `${rawDupRows.map((r) => JSON.stringify(r)).join('\n')}\n`,
      { encoding: 'utf8', mode: 0o600 }
    );
    if (process.platform !== 'win32') fs.chmodSync(bindingsPath, 0o600);

    upsertBinding(
      { dir: projA, instance: 'two', updatedAt: '2026-12-31T01:00:00Z' },
      { home: sb.home }
    );
    const rows = readBindings({ home: sb.home });
    assert.equal(rows.length, 2);
    const normWin = (p) => (process.platform === 'win32' ? p.toLowerCase() : p);
    assert.equal(rows[0].dir, normWin(fs.realpathSync(projA)));
    assert.equal(rows[0].instance, 'two');
    assert.equal(rows[1].dir, normWin(projAB));

    upsertBinding(
      { dir: projASub, instance: 'deep', updatedAt: '2026-12-31T02:00:00Z' },
      { home: sb.home }
    );

    assert.equal(resolveBindingForDirectory(projA, { home: sb.home }).instance, 'two');
    assert.equal(resolveBindingForDirectory(`${projA}${path.sep}`, { home: sb.home }).instance, 'two');
    assert.equal(resolveBindingForDirectory(projASub, { home: sb.home }).instance, 'deep');
    // Segment boundary: /proj/ab and /proj/a-child must never match /proj/a
    assert.equal(resolveBindingForDirectory(projAB, { home: sb.home }).instance, 'other');
    const childMatch = resolveBindingForDirectory(projAChild, { home: sb.home });
    assert.equal(childMatch.matched, false);
    assert.equal(resolveInstanceSelection({ home: sb.home, env: {}, cwd: projAChild }).instance, 'default');

    // Nonexistent binding dir is skipped with DOC-07 WARN and never crashes
    const missingDir = path.join(sb.root, 'deleted-project');
    const manualRows = [
      ...rows,
      { dir: missingDir, instance: 'ghost', updatedAt: '2026-12-31T00:00:00Z' },
    ];
    fs.writeFileSync(
      bindingsPath,
      `${manualRows.map((r) => JSON.stringify(r)).join('\n')}\n`,
      { encoding: 'utf8', mode: 0o600 }
    );
    if (process.platform !== 'win32') fs.chmodSync(bindingsPath, 0o600);
    const resolved = resolveBindingForDirectory(projA, { home: sb.home });
    assert.equal(resolved.matched, true);
    assert.equal(resolved.warnings.some((w) => w.code === 'DOC-07' && /does not exist/i.test(w.message)), true);

    const doc07 = await checkDoc07RegistrySchemas({ home: sb.home, env: {} });
    assert.equal(doc07.status, 'warn');
    assert.match(doc07.detail, /DOC-07|does not exist/i);

    // unbind removes only the matching canonical directory
    const unbind = removeBinding(projA, { home: sb.home });
    assert.equal(unbind.removed, true);
    assert.equal(readBindings({ home: sb.home }).some((r) => r.instance === 'two'), false);
  } finally {
    sb.cleanup();
  }
});

test('explicit invalid --instance / KB_INSTANCE fails with E_INVALID_INSTANCE before any filesystem writes', () => {
  const sb = makeSandbox();
  try {
    const missing = path.join(sb.root, 'not-created-home');
    assert.throws(
      () => resolveInstanceSelection({ home: missing, env: {}, instance: 'Bad/Name' }),
      (err) => err.code === 'E_INVALID_INSTANCE'
    );
    assert.throws(
      () => resolveInstanceSelection({ home: missing, env: { KB_INSTANCE: 'constructor' } }),
      (err) => err.code === 'E_INVALID_INSTANCE'
    );
    assert.throws(
      () => daemonPaths({ home: missing, tmpRoot: sb.root, env: { KB_INSTANCE: 'aux' } }),
      (err) => err.code === 'E_INVALID_INSTANCE'
    );
    assert.equal(fs.existsSync(missing), false);
  } finally {
    sb.cleanup();
  }
});

test('ensureInstanceStorage hardens an existing 0777 named instance directory to 0700', (t) => {
  if (process.platform === 'win32') {
    t.skip('POSIX permission test');
    return;
  }
  const sb = makeSandbox();
  try {
    const workDir = path.join(sb.home, 'instances', 'work');
    fs.mkdirSync(workDir, { recursive: true, mode: 0o700 });
    fs.chmodSync(workDir, 0o777);
    assert.equal(fs.lstatSync(workDir).mode & 0o777, 0o777);

    ensureInstanceStorage({ home: sb.home, env: {}, instance: 'work' });
    assert.equal(fs.lstatSync(workDir).mode & 0o777, 0o700);
    assert.equal(fs.lstatSync(path.dirname(workDir)).mode & 0o777, 0o700);
  } finally {
    sb.cleanup();
  }
});

test('daemon.json enforces lstat symlink/mode/UID hardening and instance equality', (t) => {
  if (process.platform === 'win32') {
    t.skip('POSIX permission test');
    return;
  }
  const sb = makeSandbox();
  try {
    const record = {
      schemaVersion: 1,
      instance: 'work',
      pid: 4242,
      startedAt: '2026-12-31T00:00:00Z',
      updatedAt: '2026-12-31T00:00:00Z',
      idleTimeoutMs: 1_800_000,
      lastActivityAt: '2026-12-31T00:00:00Z',
      expiresAt: null,
    };
    writeDaemonMetadata(record, { home: sb.home, instance: 'work' });
    const metadataPath = path.join(sb.home, 'instances', 'work', 'daemon.json');
    assert.equal(fs.lstatSync(metadataPath).mode & 0o777, 0o600);
    assert.equal(readDaemonMetadata({ home: sb.home, instance: 'work' }).pid, 4242);

    const uid = process.getuid();
    assert.throws(
      () => readDaemonMetadata({ home: sb.home, instance: 'work', uid: uid + 1 }),
      { code: 'KB_REGISTRY_UID_MISMATCH' }
    );
    fs.chmodSync(metadataPath, 0o644);
    assert.throws(
      () => readDaemonMetadata({ home: sb.home, instance: 'work' }),
      { code: 'KB_REGISTRY_MODE_INVALID' }
    );
    fs.chmodSync(metadataPath, 0o600);

    // Pretty-printed daemon.json is accepted; trailing garbage and non-objects are rejected.
    fs.writeFileSync(metadataPath, `${JSON.stringify(record, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
    fs.chmodSync(metadataPath, 0o600);
    assert.equal(readDaemonMetadata({ home: sb.home, instance: 'work' }).pid, 4242);

    fs.writeFileSync(metadataPath, `${JSON.stringify(record)}\n${JSON.stringify(record)}\n`, { encoding: 'utf8', mode: 0o600 });
    fs.chmodSync(metadataPath, 0o600);
    assert.throws(
      () => readDaemonMetadata({ home: sb.home, instance: 'work' }),
      { code: 'KB_REGISTRY_SCHEMA_INVALID' }
    );

    fs.writeFileSync(metadataPath, '[]\n', { encoding: 'utf8', mode: 0o600 });
    fs.chmodSync(metadataPath, 0o600);
    assert.throws(
      () => readDaemonMetadata({ home: sb.home, instance: 'work' }),
      { code: 'KB_REGISTRY_SCHEMA_INVALID' }
    );

    // Foreign instance row is rejected even when schema-valid and 0600.
    fs.writeFileSync(
      metadataPath,
      `${JSON.stringify({ ...record, instance: 'other' })}\n`,
      { encoding: 'utf8', mode: 0o600 }
    );
    fs.chmodSync(metadataPath, 0o600);
    assert.throws(
      () => readDaemonMetadata({ home: sb.home, instance: 'work' }),
      (err) => err && err.code === 'KB_REGISTRY_SCHEMA_INVALID' && /does not match/.test(err.message)
    );

    // Symlink daemon.json is rejected.
    const target = path.join(sb.root, 'real-daemon.json');
    fs.renameSync(metadataPath, target);
    fs.symlinkSync(target, metadataPath);
    assert.throws(
      () => readDaemonMetadata({ home: sb.home, instance: 'work' }),
      { code: 'KB_REGISTRY_SYMLINK' }
    );
  } finally {
    sb.cleanup();
  }
});
