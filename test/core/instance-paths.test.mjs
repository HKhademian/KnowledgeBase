import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  DAEMON_IDLE_TIMEOUT_MS,
  LEGACY_SOCKET_FILENAME,
  VAULT_AUTO_LOCK_MS,
  canonicalizeKbHome,
  computeInstanceHash12,
  daemonPaths,
  detectLegacySocketPath,
  parseIdleTimeout,
  resolveIdleTimeoutPrecedence,
  resolveInstanceDir,
  resolveInstanceName,
  resolveKbHome,
  validateInstanceName,
} from '../../src/core/constants.mjs';
import { resolveInstanceSelection } from '../../src/config/registries.mjs';

function makeTempRoot(prefix = 'kb-inst-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

const DENYLIST_NAMES = [
  '__proto__',
  'constructor',
  'prototype',
  'con',
  'prn',
  'aux',
  'nul',
  ...Array.from({ length: 9 }, (_, i) => `com${i + 1}`),
  ...Array.from({ length: 9 }, (_, i) => `lpt${i + 1}`),
];

test('instance slug validation accepts valid slugs and rejects traversal, case, length, and denylist names', () => {
  for (const valid of [
    'default',
    'work',
    'a',
    'a_b-c',
    '0start',
    'research-2',
    'x'.repeat(32),
  ]) {
    assert.equal(validateInstanceName(valid), valid);
  }

  const invalid = [
    '',
    'Work',
    'UPPER',
    'a.b',
    '../escape',
    'a/b',
    'a\\b',
    '..',
    'a b',
    ' lead',
    'trail ',
    '-leading',
    '_leading',
    'x'.repeat(33),
  ];
  for (const bad of invalid) {
    assert.throws(
      () => validateInstanceName(bad),
      (err) => err && err.code === 'E_INVALID_INSTANCE' && err.name === 'InstanceValidationError',
      `expected invalid slug rejection for ${JSON.stringify(bad)}`
    );
  }
  for (const denied of DENYLIST_NAMES) {
    assert.throws(
      () => validateInstanceName(denied),
      (err) => err && err.code === 'E_INVALID_INSTANCE',
      `expected denylisted slug rejection for ${denied}`
    );
  }
});

test('instance resolution selects default root layout and isolated named instance directories', () => {
  const root = makeTempRoot();
  const kbHome = path.join(root, 'home');
  try {
    fs.mkdirSync(kbHome, { mode: 0o700 });
    const def = resolveInstanceDir({ home: kbHome, env: {} });
    assert.equal(def.instance, 'default');
    assert.equal(def.isDefault, true);
    assert.equal(def.instanceDir, path.resolve(kbHome));
    assert.equal(def.sourcesFile, path.join(path.resolve(kbHome), 'sources.jsonl'));
    assert.equal(def.bindingsFile, path.join(path.resolve(kbHome), 'bindings.jsonl'));

    const work = resolveInstanceDir({ home: kbHome, env: {}, instance: 'work' });
    assert.equal(work.instance, 'work');
    assert.equal(work.isDefault, false);
    assert.equal(work.instanceDir, path.join(path.resolve(kbHome), 'instances', 'work'));
    assert.equal(work.sourcesFile, path.join(work.instanceDir, 'sources.jsonl'));
    assert.equal(work.endpointsFile, path.join(work.instanceDir, 'endpoints.jsonl'));
    assert.equal(work.configFile, path.join(work.instanceDir, 'daemon.config.jsonl'));
    assert.equal(work.metadataFile, path.join(work.instanceDir, 'daemon.json'));
    assert.equal(work.tokenFile, path.join(work.instanceDir, 'daemon.token'));
    assert.equal(work.pidFile, path.join(work.instanceDir, 'daemon.pid'));
    assert.equal(work.mirrorsRoot, path.join(work.instanceDir, 'cache', 'mirrors'));

    // default is identity-only and never materializes under instances/
    assert.equal(work.instanceDir.includes(`${path.sep}default${path.sep}`), false);
    assert.equal(fs.existsSync(path.join(kbHome, 'instances')), false);

    // env KB_INSTANCE is honored; empty means unset
    assert.equal(resolveInstanceName({ env: { KB_INSTANCE: 'research' } }), 'research');
    assert.equal(resolveInstanceName({ env: { KB_INSTANCE: '' } }), 'default');
    assert.throws(
      () => resolveInstanceName({ env: { KB_INSTANCE: 'Bad Name' } }),
      (err) => err.code === 'E_INVALID_INSTANCE'
    );

    // explicit invalid selection throws before any filesystem writes and never falls back
    const missingHome = path.join(root, 'never-created');
    assert.throws(
      () => resolveInstanceSelection({ home: missingHome, env: {}, instance: '../bad' }),
      (err) => err.code === 'E_INVALID_INSTANCE'
    );
    assert.equal(fs.existsSync(missingHome), false);

    // untrusted repo-local instance file is never read
    const repoDir = path.join(root, 'repo');
    fs.mkdirSync(path.join(repoDir, '.kb'), { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, '.kb', 'instance.jsonl'),
      `${JSON.stringify({ instance: 'work' })}\n`,
      'utf8'
    );
    const selection = resolveInstanceSelection({ home: kbHome, env: {}, cwd: repoDir });
    assert.equal(selection.instance, 'default');
    assert.equal(selection.source, 'default');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('canonical kbHome and deterministic hash12 separate home directories and normalize win32', () => {
  const root = makeTempRoot();
  try {
    const realHome = path.join(root, 'real-home');
    const linkHome = path.join(root, 'link-home');
    fs.mkdirSync(realHome, { mode: 0o700 });
    fs.symlinkSync(realHome, linkHome);

    const canonical = canonicalizeKbHome({ home: linkHome });
    assert.equal(
      canonical,
      process.platform === 'win32'
        ? fs.realpathSync(realHome).toLowerCase()
        : fs.realpathSync(realHome)
    );

    const homeA = path.join(root, 'home-a');
    const homeB = path.join(root, 'home-b');
    fs.mkdirSync(homeA);
    fs.mkdirSync(homeB);

    const pathsA = daemonPaths({ home: homeA, tmpRoot: root, uid: 501 });
    const pathsB = daemonPaths({ home: homeB, tmpRoot: root, uid: 501 });
    assert.notEqual(pathsA.socketPath, pathsB.socketPath);

    const rawUser =
      process.env.USERNAME || process.env.USER || os.userInfo().username || 'user';
    const expectedAInput =
      process.platform === 'win32'
        ? `${fs.realpathSync(homeA).toLowerCase()}\0default\0${rawUser}`
        : `${fs.realpathSync(homeA)}\0default`;
    const expectedA = crypto
      .createHash('sha256')
      .update(expectedAInput, 'utf8')
      .digest('hex')
      .slice(0, 12);
    assert.equal(pathsA.hash12, expectedA);
    if (process.platform === 'win32') {
      assert.equal(pathsA.transport, 'named-pipe');
      assert.equal(pathsA.socketPath, pathsA.pipePath);
      assert.ok(pathsA.socketPath.endsWith(`-${expectedA}`));
    } else {
      assert.equal(pathsA.socketPath, `${pathsA.dir}/${expectedA}.sock`);
      assert.equal(path.extname(pathsA.socketPath), '.sock');
      assert.ok(Buffer.byteLength(pathsA.socketPath, 'utf8') <= 104);
    }

    const workA = daemonPaths({ home: homeA, tmpRoot: root, uid: 501, instance: 'work' });
    assert.notEqual(workA.hash12, pathsA.hash12);
    assert.equal(
      workA.tokenFile,
      path.join(path.resolve(homeA), 'instances', 'work', 'daemon.token')
    );

    const winA = daemonPaths({
      platform: 'win32',
      home: 'C:\\KB-Home\\',
      username: 'Dev User!',
      tmpRoot: root,
    });
    assert.equal(winA.transport, 'named-pipe');
    assert.match(winA.pipePath, /^\\\\\.\\pipe\\kb-daemon-Dev_User_-[0-9a-f]{12}$/);
    const expectedWinInput = 'c:\\kb-home\0default\0Dev User!';
    const expectedWin = crypto.createHash('sha256').update(expectedWinInput, 'utf8').digest('hex').slice(0, 12);
    assert.equal(winA.hash12, expectedWin);
    assert.equal(
      computeInstanceHash12('c:\\kb-home', 'default', { platform: 'win32', username: 'Dev User!' }),
      expectedWin
    );

    const legacy = detectLegacySocketPath({ platform: 'linux', tmpRoot: '/tmp', uid: 501 });
    assert.equal(legacy, `/tmp/kb-501/${LEGACY_SOCKET_FILENAME}`);

    // v1.0 win32 legacy pipe: non-lowercased resolveKbHome(opts) + raw username.
    const legacyWin = detectLegacySocketPath({
      platform: 'win32',
      home: 'C:\\KB-Home\\',
      username: 'Dev User!',
    });
    const expectedLegacyWinHash = crypto
      .createHash('sha256')
      .update('C:\\KB-Home\\:Dev User!', 'utf8')
      .digest('hex')
      .slice(0, 12);
    assert.equal(expectedLegacyWinHash, '6231f5f5253d');
    assert.equal(
      legacyWin,
      `\\\\.\\pipe\\kb-daemon-Dev_User_-${expectedLegacyWinHash}`
    );
    assert.equal(legacyWin, '\\\\.\\pipe\\kb-daemon-Dev_User_-6231f5f5253d');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('60m default idle TTL and strict parseIdleTimeout grammar', () => {
  assert.equal(DAEMON_IDLE_TIMEOUT_MS, 3_600_000);
  assert.equal(VAULT_AUTO_LOCK_MS, 3_600_000);

  const valid = [
    ['10s', 10_000],
    ['60m', 3_600_000],
    [' 60M ', 3_600_000],
    ['2h', 7_200_000],
    ['24h', 86_400_000],
    ['10000ms', 10_000],
  ];
  for (const [input, ms] of valid) {
    const parsed = parseIdleTimeout(input);
    assert.equal(parsed.idleTimeoutMs, ms, input);
    assert.equal(parsed.disabled, false);
    assert.equal(parsed.unset, false);
  }

  for (const disabled of ['0', 'never', ' NEVER ']) {
    const parsed = parseIdleTimeout(disabled);
    assert.equal(parsed.disabled, true);
    assert.equal(parsed.idleTimeoutMs, null);
  }

  const unset = parseIdleTimeout('');
  assert.equal(unset.unset, true);
  assert.equal(unset.idleTimeoutMs, null);
  assert.throws(() => parseIdleTimeout('', { allowUnset: false }), { code: 'E_INVALID_IDLE_TIMEOUT' });

  const invalid = [
    '0m',
    '0s',
    '0ms',
    '00',
    '-0',
    '1.5h',
    'NaN',
    'Infinity',
    '60',
    '3600',
    '',
    '   ',
    '-10s',
    '9s',
    '25h',
    '10d',
  ];
  for (const bad of invalid) {
    if (bad === '') continue;
    assert.throws(
      () => parseIdleTimeout(bad),
      (err) => err && err.code === 'E_INVALID_IDLE_TIMEOUT',
      `expected idle timeout rejection for ${JSON.stringify(bad)}`
    );
  }

  // Precedence: cli > env (empty = unset) > config > binding > default 60m
  assert.deepEqual(
    resolveIdleTimeoutPrecedence({ cli: '2h', env: '30m', config: '10m', binding: '15m' }),
    { source: 'cli', idleTimeoutMs: 7_200_000, disabled: false, normalized: '2h' }
  );
  assert.equal(
    resolveIdleTimeoutPrecedence({ env: '', config: '10m', binding: '15m' }).source,
    'config'
  );
  assert.equal(
    resolveIdleTimeoutPrecedence({ env: '', config: undefined, binding: '15m' }).source,
    'binding'
  );
  const fallback = resolveIdleTimeoutPrecedence({});
  assert.equal(fallback.source, 'default');
  assert.equal(fallback.idleTimeoutMs, 3_600_000);
  const disabled = resolveIdleTimeoutPrecedence({ binding: 'never' });
  assert.equal(disabled.disabled, true);
  assert.equal(disabled.idleTimeoutMs, null);
});

test('PA-059: Win32 relative resolveKbHome absolutises and separates hash12 by cwd', () => {
  const root = makeTempRoot('kb-win-rel-');
  const dirA = path.join(root, 'proc-a');
  const dirB = path.join(root, 'proc-b');
  fs.mkdirSync(dirA, { recursive: true });
  fs.mkdirSync(dirB, { recursive: true });
  const origCwd = process.cwd();
  try {
    process.chdir(dirA);
    const resolvedA = resolveKbHome({ platform: 'win32', home: 'relkb', env: {} });
    assert.equal(path.win32.isAbsolute(resolvedA), true);
    const pathsA = daemonPaths({ platform: 'win32', home: 'relkb', env: {}, username: 'dev' });

    process.chdir(dirB);
    const resolvedB = resolveKbHome({ platform: 'win32', home: 'relkb', env: {} });
    assert.equal(path.win32.isAbsolute(resolvedB), true);
    const pathsB = daemonPaths({ platform: 'win32', home: 'relkb', env: {}, username: 'dev' });

    assert.notEqual(resolvedA, resolvedB);
    assert.notEqual(pathsA.hash12, pathsB.hash12);
  } finally {
    process.chdir(origCwd);
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('PA-059: WSLENV translation of KB_HOME or HOME/p fails closed unless explicitly opted in', () => {
  const root = makeTempRoot('kb-wslenv-');
  try {
    const secretHome = path.join(root, 'secret-kb-home-dir');
    const symlinkHome = path.join(root, 'link-kb-home');
    fs.mkdirSync(secretHome, { recursive: true });
    fs.symlinkSync(secretHome, symlinkHome);

    for (const [wslenv, expectedVar] of [
      ['KB_HOME', 'KB_HOME'],
      ['KB_HOME/p', 'KB_HOME'],
      ['OTHER/u:KB_HOME/up', 'KB_HOME'],
      ['HOME/p', 'HOME'],
      ['FOO:HOME/wp', 'HOME'],
    ]) {
      assert.throws(
        () => resolveKbHome({ env: { KB_HOME: secretHome, WSLENV: wslenv } }),
        (err) =>
          err &&
          err.code === 'KB_WSLENV_TRANSLATION_REJECTED' &&
          err.message.includes(expectedVar) &&
          !err.message.includes(secretHome)
      );
    }

    // HOME without /p flag is not path-translated and stays allowed
    assert.equal(
      resolveKbHome({ env: { KB_HOME: secretHome, WSLENV: 'HOME/u:OTHER/l' } }),
      path.resolve(secretHome)
    );

    // Explicit opt-in requires an existing path and canonicalises via realpathSync.native
    const missingPath = path.join(root, 'does-not-exist-yet');
    assert.throws(
      () =>
        resolveKbHome({
          env: {
            KB_HOME: missingPath,
            WSLENV: 'KB_HOME/p',
            KB_WSL_PATH_TRANSLATION: '1',
          },
        }),
      (err) =>
        err &&
        err.code === 'KB_WSLENV_TRANSLATION_REJECTED' &&
        err.message.includes('KB_HOME') &&
        !err.message.includes(missingPath)
    );

    const optedIn = resolveKbHome({
      env: {
        KB_HOME: symlinkHome,
        WSLENV: 'KB_HOME/p',
        KB_WSL_PATH_TRANSLATION: '1',
      },
    });
    assert.equal(optedIn, fs.realpathSync.native(secretHome));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
