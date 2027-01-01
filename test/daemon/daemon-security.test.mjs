import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { daemonPaths } from '../../src/core/constants.mjs';
import { createDaemonClient } from '../../src/daemon/client.mjs';
import {
  DaemonSecurityError,
  WINDOWS_PIPE_ACL_EXEC_OPTIONS,
  WINDOWS_PIPE_PREFIX,
  assertZeroTcpOptions,
  boundSocketIdentityMatches,
  buildWindowsPipeAclCommand,
  buildWindowsPipeHardenCommand,
  captureBoundSocketIdentity,
  createIpcNetServer,
  ensureSafeSocketDir,
  hardenWindowsPipeAcl,
  isDaemonSecurityError,
  isDaemonUnavailableError,
  sendIpcRequest,
  validateUnixSocketPath,
  validateWindowsPipePath,
  verifySafeSocketDir,
  verifySafeSocketFile,
  verifyWindowsPipeAcl,
} from '../../src/daemon/ipc-transport.mjs';
import { createDaemonServer } from '../../src/daemon/server.mjs';
import {
  generateDaemonToken,
  ownsDaemonTokenFile,
  readDaemonTokenFile,
  verifyDaemonToken,
  writeDaemonTokenFile,
} from '../../src/daemon/token-auth.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..', '..');
const DAEMON_SRC_DIR = path.join(REPO_ROOT, 'src', 'daemon');

async function withDaemonSandbox(fn) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kbs-'));
  const kbHome = path.join(root, 'home');
  const tmpRoot = path.join(root, 'tmp');
  fs.mkdirSync(kbHome, { mode: 0o700 });
  fs.mkdirSync(tmpRoot, { mode: 0o700 });
  try {
    return await fn({ root, kbHome, tmpRoot });
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

function sendRawBytesToSocket(socketPath, payloadBuf) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    const sock = net.createConnection({ path: socketPath });
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error('Raw socket test timed out'));
    }, 1000);
    timer.unref?.();

    sock.once('connect', () => {
      sock.write(payloadBuf);
    });
    sock.on('data', (chunk) => {
      chunks.push(chunk);
    });
    sock.once('error', (err) => {
      clearTimeout(timer);
      if (chunks.length > 0) {
        resolve(Buffer.concat(chunks).toString('utf8'));
      } else {
        reject(err);
      }
    });
    sock.once('close', () => {
      clearTimeout(timer);
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
  });
}

test('SEC-P1-04: zero TCP listeners and zero loopback/wildcard IPv4 literals in src/daemon/*.mjs', async () => {
  const loopbackLiteral = ['127', '0', '0', '1'].join('.');
  const wildcardLiteral = ['0', '0', '0', '0'].join('.');

  const daemonFiles = fs
    .readdirSync(DAEMON_SRC_DIR)
    .filter((name) => name.endsWith('.mjs'))
    .sort();
  assert.deepEqual(daemonFiles, [
    'client.mjs',
    'ipc-transport.mjs',
    'registry.mjs',
    'server.mjs',
    'token-auth.mjs',
  ]);

  for (const name of daemonFiles) {
    const content = fs.readFileSync(path.join(DAEMON_SRC_DIR, name), 'utf8');
    assert.equal(
      content.includes(loopbackLiteral),
      false,
      `${name} must never contain loopback IPv4 literal`
    );
    assert.equal(
      content.includes(wildcardLiteral),
      false,
      `${name} must never contain wildcard IPv4 literal`
    );
  }

  // Reject any TCP/network options across transport, server, and client
  for (const badOpts of [
    { port: 8080 },
    { port: 0 },
    { host: loopbackLiteral },
    { host: wildcardLiteral },
    { hostname: 'example.invalid' },
    { family: 4 },
    { localPort: 9000 },
    { socketPath: 'http://example.invalid/ipc' },
    { socketPath: 'tcp://ipc' },
  ]) {
    assert.throws(
      () => assertZeroTcpOptions(badOpts),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_TCP_PROHIBITED'
    );
    assert.throws(
      () => createDaemonServer(badOpts),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_TCP_PROHIBITED'
    );
    assert.throws(
      () => createDaemonClient(badOpts),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_TCP_PROHIBITED'
    );
  }

  assert.throws(
    () => createIpcNetServer({ endpointPath: '/tmp/ok.sock', port: 4000, onRequest: () => {} }),
    (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_TCP_PROHIBITED'
  );
  assert.throws(
    () =>
      sendIpcRequest({
        endpointPath: '/tmp/ok.sock',
        host: loopbackLiteral,
        requestFrame: { method: 'ping' },
        timeoutMs: 50,
      }),
    (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_TCP_PROHIBITED'
  );

  // Runtime server binds exclusively to a string IPC socket/pipe path (zero TCP address object)
  await withDaemonSandbox(async ({ kbHome, tmpRoot }) => {
    const server = createDaemonServer({ kbHome, tmpRoot });
    const info = await server.start();
    try {
      assert.equal(typeof info.socketPath, 'string');
      assert.equal(info.transport, process.platform === 'win32' ? 'named-pipe' : 'unix-socket');
    } finally {
      await server.stop();
    }
  });
});

test('SEC-P1-04: POSIX /tmp squatting defenses (symlink dir, trailing slash symlink, bad modes, wrong UID, symlink socket, >104 bytes)', async (t) => {
  if (process.platform === 'win32') {
    t.skip('POSIX lstat socket permissions test runs on POSIX platforms');
    return;
  }

  const currentUid = process.getuid();

  // 1. Symlink socket directory (including target 0700 dir AND trailing-'/' symlink bypass!)
  await withDaemonSandbox(async ({ root, kbHome, tmpRoot }) => {
    const realTargetDir = path.join(root, 'attacker-owned-target');
    fs.mkdirSync(realTargetDir, { mode: 0o700 });
    fs.chmodSync(realTargetDir, 0o700);

    const paths = daemonPaths({ home: kbHome, tmpRoot, uid: currentUid });
    fs.symlinkSync(realTargetDir, paths.dir);

    // Direct verifySafeSocketDir & ensureSafeSocketDir WITH and WITHOUT trailing '/'
    for (const candidate of [paths.dir, `${paths.dir}/`, `${paths.dir}//`, `${paths.dir}/.`]) {
      assert.throws(
        () => verifySafeSocketDir(candidate, { uid: currentUid }),
        (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_SOCKET_DIR_SYMLINK',
        `Expected verifySafeSocketDir to reject symlink path variant: ${candidate}`
      );
      assert.throws(
        () => ensureSafeSocketDir(candidate, { uid: currentUid }),
        (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_SOCKET_DIR_SYMLINK',
        `Expected ensureSafeSocketDir to reject symlink path variant: ${candidate}`
      );
    }

    const server = createDaemonServer({ kbHome, tmpRoot });
    await assert.rejects(
      () => server.start(),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_SOCKET_DIR_SYMLINK'
    );

    const client = createDaemonClient({ kbHome, tmpRoot });
    await assert.rejects(
      () => client.ping(),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_SOCKET_DIR_SYMLINK'
    );
  });

  // 2. Dangling symlink socket directory must fail closed as DaemonSecurityError (never ENOENT)
  await withDaemonSandbox(async ({ root, kbHome, tmpRoot }) => {
    const paths = daemonPaths({ home: kbHome, tmpRoot, uid: currentUid });
    fs.symlinkSync(path.join(root, 'nonexistent-dangling-target'), paths.dir);

    const client = createDaemonClient({ kbHome, tmpRoot });
    await assert.rejects(
      () => client.ping(),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_SOCKET_DIR_SYMLINK'
    );
  });

  // 3. Wrong directory permissions (0755 and 0777) rejected before bind and connect
  for (const unsafeMode of [0o755, 0o777, 0o750]) {
    await withDaemonSandbox(async ({ kbHome, tmpRoot }) => {
      const paths = daemonPaths({ home: kbHome, tmpRoot, uid: currentUid });
      fs.mkdirSync(paths.dir, { mode: 0o700 });
      fs.chmodSync(paths.dir, unsafeMode);

      const server = createDaemonServer({ kbHome, tmpRoot });
      await assert.rejects(
        () => server.start(),
        (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_SOCKET_DIR_MODE_INVALID'
      );

      const client = createDaemonClient({ kbHome, tmpRoot });
      await assert.rejects(
        () => client.ping(),
        (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_SOCKET_DIR_MODE_INVALID'
      );
    });
  }

  // 4. Wrong directory UID (tested deterministically via injectable uid)
  await withDaemonSandbox(async ({ kbHome, tmpRoot }) => {
    const injectedUid = currentUid + 1000;
    const paths = daemonPaths({ home: kbHome, tmpRoot, uid: injectedUid });
    fs.mkdirSync(paths.dir, { mode: 0o700 });
    fs.chmodSync(paths.dir, 0o700);

    assert.throws(
      () => verifySafeSocketDir(paths.dir, { uid: injectedUid }),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_SOCKET_DIR_UID_MISMATCH'
    );

    const server = createDaemonServer({ kbHome, tmpRoot, uid: injectedUid });
    await assert.rejects(
      () => server.start(),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_SOCKET_DIR_UID_MISMATCH'
    );

    const client = createDaemonClient({ kbHome, tmpRoot, uid: injectedUid });
    await assert.rejects(
      () => client.ping(),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_SOCKET_DIR_UID_MISMATCH'
    );
  });

  // 5. Symlink socket file (d.sock -> external socket) and wrong socket mode (0666) rejected
  await withDaemonSandbox(async ({ root, kbHome, tmpRoot }) => {
    const paths = daemonPaths({ home: kbHome, tmpRoot, uid: currentUid });
    fs.mkdirSync(paths.dir, { mode: 0o700 });
    fs.chmodSync(paths.dir, 0o700);

    const externalSockPath = path.join(root, 'ext.sock');
    const decoyServer = net.createServer();
    await new Promise((resolve) => decoyServer.listen(externalSockPath, resolve));
    try {
      fs.symlinkSync(externalSockPath, paths.socketPath);

      assert.throws(
        () => verifySafeSocketFile(paths.socketPath, { uid: currentUid }),
        (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_SOCKET_SYMLINK'
      );

      // Server start must refuse to unlink or bind over symlink d.sock
      const server = createDaemonServer({ kbHome, tmpRoot });
      await assert.rejects(
        () => server.start(),
        (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_SOCKET_SYMLINK'
      );
      assert.equal(
        fs.lstatSync(paths.socketPath).isSymbolicLink(),
        true,
        'Server must never unlink a symbolic link at d.sock'
      );

      // Client must refuse to connect to symlink d.sock
      const client = createDaemonClient({ kbHome, tmpRoot });
      await assert.rejects(
        () => client.ping(),
        (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_SOCKET_SYMLINK'
      );
    } finally {
      await new Promise((resolve) => decoyServer.close(resolve));
    }
  });

  // 6. Socket file tampered to mode 0666 after bind is rejected by client before connect
  await withDaemonSandbox(async ({ kbHome, tmpRoot }) => {
    const server = createDaemonServer({ kbHome, tmpRoot });
    const started = await server.start();
    try {
      fs.chmodSync(started.socketPath, 0o666);
      const client = createDaemonClient({ kbHome, tmpRoot });
      await assert.rejects(
        () => client.ping(),
        (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_SOCKET_MODE_INVALID'
      );
    } finally {
      await server.stop();
    }
  });

  // 7. Socket path > 104 UTF-8 bytes rejected with KB_DAEMON_SOCKET_PATH_TOO_LONG
  await withDaemonSandbox(async ({ kbHome, tmpRoot }) => {
    const deepTmpRoot = path.join(tmpRoot, 'x'.repeat(95));
    const overlongSock = path.join(deepTmpRoot, 'kb-501', 'd.sock');
    assert.ok(Buffer.byteLength(overlongSock, 'utf8') > 104);

    assert.throws(
      () => validateUnixSocketPath(overlongSock),
      (err) =>
        isDaemonSecurityError(err) &&
        err.code === 'KB_DAEMON_SOCKET_PATH_TOO_LONG' &&
        /104/.test(err.message)
    );
    assert.throws(
      () => createDaemonServer({ kbHome, tmpRoot: deepTmpRoot }),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_SOCKET_PATH_TOO_LONG'
    );
    assert.throws(
      () => createDaemonClient({ kbHome, tmpRoot: deepTmpRoot }),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_SOCKET_PATH_TOO_LONG'
    );
  });
});

test('SEC-P1-04: Windows Named Pipe prefix enforcement, current-user-only SID ACL check, and safe exec options', async () => {
  const winPaths = daemonPaths({
    platform: 'win32',
    home: 'C:\\Temp\\kb-runtime\\.kb',
    username: 'builder_user',
  });
  assert.ok(winPaths.pipePath.startsWith(WINDOWS_PIPE_PREFIX));
  assert.equal(validateWindowsPipePath(winPaths.pipePath), winPaths.pipePath);

  for (const invalidPipe of [
    '',
    '/tmp/kb-501/d.sock',
    '\\\\.\\pipe\\other-service-123',
    '\\\\.\\pipe\\kb-daemon-',
    '\\\\.\\pipe\\kb-daemon-..\\escape',
    '\\\\.\\pipe\\kb-daemon-user\\nested',
    '\\\\.\\pipe\\kb-daemon-user\0nul',
    '\\\\.\\pipe\\kb-daemon-user with spaces',
  ]) {
    assert.throws(
      () => validateWindowsPipePath(invalidPipe),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_PIPE_INVALID_PREFIX'
    );
  }

  const mySid = 'S-1-5-21-111111111-222222222-333333333-1001';
  const otherUserSid = 'S-1-5-21-111111111-222222222-333333333-1002';
  const systemSid = 'S-1-5-18';
  const administratorsSid = 'S-1-5-32-544';

  const aclWith = (...sids) =>
    verifyWindowsPipeAcl(winPaths.pipePath, {
      currentSid: mySid,
      aclChecker: () => ({
        currentSid: mySid,
        ownerSid: mySid,
        entries: sids.map((sid) => ({ sid, type: 'allow' })),
      }),
    });

  // Valid current-user-only ACL passes
  const validAcl = aclWith(mySid);
  assert.equal(validAcl.ok, true);
  assert.equal(validAcl.ownerSid, mySid);

  // Default permits the local SYSTEM and BUILTIN\Administrators principals alongside the user
  // (they are what a default-token DACL on a pipe normally grants) ...
  for (const extraSids of [[systemSid], [administratorsSid], [systemSid, administratorsSid]]) {
    const permitted = aclWith(mySid, ...extraSids);
    assert.equal(permitted.ok, true, `Expected user + ${extraSids.join('+')} to pass by default`);
    assert.equal(permitted.ownerSid, mySid);
  }
  // ... in any order, and also via the allowedSids shorthand
  assert.equal(aclWith(systemSid, mySid, administratorsSid).ok, true);
  assert.equal(
    verifyWindowsPipeAcl(winPaths.pipePath, {
      currentSid: mySid,
      aclChecker: () => ({
        currentSid: mySid,
        ownerSid: mySid,
        allowedSids: [mySid, systemSid, administratorsSid],
      }),
    }).ok,
    true
  );

  // Strict user-only mode is an explicit opt-out: `false` rejects SYSTEM / Administrators individually
  for (const strictOpts of [
    { allowSystemSid: false, rejected: systemSid },
    { allowAdministratorsSid: false, rejected: administratorsSid },
    { allowSystemSid: false, allowAdministratorsSid: false, rejected: systemSid },
    { allowSystemSid: false, allowAdministratorsSid: false, rejected: administratorsSid },
  ]) {
    const { rejected, ...opts } = strictOpts;
    assert.throws(
      () =>
        verifyWindowsPipeAcl(winPaths.pipePath, {
          ...opts,
          currentSid: mySid,
          aclChecker: () => ({
            currentSid: mySid,
            ownerSid: mySid,
            entries: [mySid, rejected].map((sid) => ({ sid, type: 'allow' })),
          }),
        }),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_PIPE_ACL_INVALID',
      `Expected strict mode ${JSON.stringify(opts)} to reject SID ${rejected}`
    );
    // ... while still accepting the bare user-only ACL
    assert.equal(
      verifyWindowsPipeAcl(winPaths.pipePath, {
        ...opts,
        currentSid: mySid,
        aclChecker: () => ({ currentSid: mySid, ownerSid: mySid, entries: [{ sid: mySid, type: 'allow' }] }),
      }).ok,
      true
    );
  }
  // A non-boolean value is a misconfiguration and fails closed rather than being silently ignored
  for (const badOpt of [{ allowSystemSid: 'false' }, { allowAdministratorsSid: 0 }, { allowSystemSid: null }]) {
    assert.equal(aclWith(mySid).ok, true, 'sanity: baseline must pass');
    assert.throws(
      () =>
        verifyWindowsPipeAcl(winPaths.pipePath, {
          ...badOpt,
          currentSid: mySid,
          aclChecker: () => ({ currentSid: mySid, ownerSid: mySid, entries: [{ sid: mySid, type: 'allow' }] }),
        }),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_PIPE_ACL_INVALID',
      `Expected non-boolean option ${JSON.stringify(badOpt)} to be rejected`
    );
  }

  // Broad SIDs (Everyone, Authenticated Users, BUILTIN\Users) or a foreign user SID must fail closed
  // even when SYSTEM and Administrators are also present.
  for (const badSid of [
    'S-1-1-0', // Everyone
    'S-1-5-11', // Authenticated Users
    'S-1-5-32-545', // BUILTIN\Users
    'S-1-5-32-546', // BUILTIN\Guests
    'S-1-2-0', // Local
    'S-1-5-7', // Anonymous
    otherUserSid,
  ]) {
    assert.throws(
      () => aclWith(mySid, badSid),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_PIPE_ACL_INVALID',
      `Expected Named Pipe ACL allowing SID ${badSid} to be rejected`
    );
    assert.throws(
      () => aclWith(mySid, systemSid, administratorsSid, badSid),
      (err) =>
        isDaemonSecurityError(err) &&
        err.code === 'KB_DAEMON_PIPE_ACL_INVALID' &&
        err.message.includes(badSid),
      `Expected Named Pipe ACL allowing SID ${badSid} (with SYSTEM+Administrators) to be rejected`
    );
    assert.throws(
      () =>
        verifyWindowsPipeAcl(winPaths.pipePath, {
          currentSid: mySid,
          aclChecker: () => ({
            currentSid: mySid,
            ownerSid: mySid,
            allowedSids: [mySid, badSid],
          }),
        }),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_PIPE_ACL_INVALID',
      `Expected Named Pipe ACL allowing SID ${badSid} to be rejected`
    );
  }

  // A deny ACE never widens access: user-allow + Everyone-deny still passes
  assert.equal(
    verifyWindowsPipeAcl(winPaths.pipePath, {
      currentSid: mySid,
      aclChecker: () => ({
        currentSid: mySid,
        ownerSid: mySid,
        entries: [
          { sid: mySid, type: 'allow' },
          { sid: 'S-1-1-0', type: 'deny' },
        ],
      }),
    }).ok,
    true
  );

  // Mismatched pipe owner SID rejected (including BUILTIN\Administrators for non-elevated callers)
  assert.throws(
    () =>
      verifyWindowsPipeAcl(winPaths.pipePath, {
        currentSid: mySid,
        aclChecker: () => ({
          currentSid: mySid,
          ownerSid: otherUserSid,
          allowedSids: [mySid],
        }),
      }),
    (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_PIPE_ACL_INVALID'
  );

  // BUILTIN\Administrators (S-1-5-32-544) owner is REJECTED unless caller is strictly verified elevated admin
  for (const unverified of [
    { isElevatedAdmin: false },
    {},
    { isElevatedAdmin: 'true' },
    { isElevatedAdmin: 1 },
  ]) {
    assert.throws(
      () =>
        verifyWindowsPipeAcl(winPaths.pipePath, {
          currentSid: mySid,
          aclChecker: () => ({
            currentSid: mySid,
            ownerSid: administratorsSid,
            ...unverified,
            entries: [
              { sid: mySid, type: 'allow' },
              { sid: administratorsSid, type: 'allow' },
              { sid: systemSid, type: 'allow' },
            ],
          }),
        }),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_PIPE_ACL_INVALID',
      `Expected S-1-5-32-544 owner to be rejected with ${JSON.stringify(unverified)}`
    );
  }

  // Explicit false in rawResult cannot be overridden by opts.isElevatedAdmin
  assert.throws(
    () =>
      verifyWindowsPipeAcl(winPaths.pipePath, {
        currentSid: mySid,
        isElevatedAdmin: true,
        aclChecker: () => ({
          currentSid: mySid,
          ownerSid: administratorsSid,
          isElevatedAdmin: false,
          entries: [
            { sid: mySid, type: 'allow' },
            { sid: administratorsSid, type: 'allow' },
          ],
        }),
      }),
    (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_PIPE_ACL_INVALID'
  );

  // Explicit allowAdministratorsSid: false rejects S-1-5-32-544 owner even when elevated admin
  assert.throws(
    () =>
      verifyWindowsPipeAcl(winPaths.pipePath, {
        currentSid: mySid,
        allowAdministratorsSid: false,
        aclChecker: () => ({
          currentSid: mySid,
          ownerSid: administratorsSid,
          isElevatedAdmin: true,
          entries: [{ sid: mySid, type: 'allow' }],
        }),
      }),
    (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_PIPE_ACL_INVALID'
  );

  // Elevated admin caller: S-1-5-32-544 owner is ACCEPTED (both with and without explicit user ACE)
  for (const entries of [
    [
      { sid: administratorsSid, type: 'allow' },
      { sid: systemSid, type: 'allow' },
    ],
    [
      { sid: mySid, type: 'allow' },
      { sid: administratorsSid, type: 'allow' },
      { sid: systemSid, type: 'allow' },
    ],
  ]) {
    const elevatedRes = verifyWindowsPipeAcl(winPaths.pipePath, {
      currentSid: mySid,
      aclChecker: () => ({
        currentSid: mySid,
        ownerSid: administratorsSid,
        isElevatedAdmin: true,
        entries,
      }),
    });
    assert.equal(elevatedRes.ok, true);
    assert.equal(elevatedRes.ownerSid, administratorsSid);
  }

  // Elevated admin with S-1-5-32-544 owner MUST still reject broad SIDs and foreign users
  for (const badSid of ['S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', otherUserSid]) {
    assert.throws(
      () =>
        verifyWindowsPipeAcl(winPaths.pipePath, {
          currentSid: mySid,
          aclChecker: () => ({
            currentSid: mySid,
            ownerSid: administratorsSid,
            isElevatedAdmin: true,
            entries: [
              { sid: administratorsSid, type: 'allow' },
              { sid: systemSid, type: 'allow' },
              { sid: badSid, type: 'allow' },
            ],
          }),
        }),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_PIPE_ACL_INVALID',
      `Expected elevated S-1-5-32-544 pipe to still reject SID ${badSid}`
    );
  }

  // SYSTEM-only DACLs must fail closed for both non-elevated and elevated callers
  for (const [ownerSid, isElevatedAdmin] of [
    [mySid, false],
    [administratorsSid, true],
  ]) {
    assert.throws(
      () =>
        verifyWindowsPipeAcl(winPaths.pipePath, {
          currentSid: mySid,
          aclChecker: () => ({
            currentSid: mySid,
            ownerSid,
            isElevatedAdmin,
            entries: [{ sid: systemSid, type: 'allow' }],
          }),
        }),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_PIPE_ACL_INVALID',
      `Expected SYSTEM-only DACL to be rejected (owner=${ownerSid}, elevated=${isElevatedAdmin})`
    );
  }

  // Verify Windows PowerShell helper command spec enforces shell: false and windowsHide: true
  assert.equal(WINDOWS_PIPE_ACL_EXEC_OPTIONS.shell, false);
  assert.equal(WINDOWS_PIPE_ACL_EXEC_OPTIONS.windowsHide, true);
  const cmdSpec = buildWindowsPipeAclCommand(winPaths.pipePath, {
    env: { SystemRoot: 'C:\\Windows' },
  });
  assert.equal(cmdSpec.options.shell, false);
  assert.equal(cmdSpec.options.windowsHide, true);
  assert.deepEqual(cmdSpec.options.stdio, ['ignore', 'pipe', 'pipe']);
  assert.equal(cmdSpec.options.env.KB_PIPE_PATH, winPaths.pipePath);
  assert.ok(cmdSpec.args.includes('-NoProfile'));
  assert.ok(cmdSpec.args.includes('-NonInteractive'));

  // The helper must query the pipe as a kernel object (file/directory ACL APIs cannot read a
  // Named Pipe security descriptor) and must emit array-safe, depth-bounded, compressed JSON.
  const script = cmdSpec.args[cmdSpec.args.length - 1];
  assert.equal(script.includes('[System.IO.Directory]::GetAccessControl'), false);
  assert.equal(script.includes('Get-Acl'), false);
  assert.ok(script.includes('System.IO.Pipes.NamedPipeClientStream'));
  assert.ok(script.includes('PipeOptions]::Asynchronous'));
  assert.ok(script.includes('WindowsBuiltInRole]::Administrator'));
  assert.ok(script.includes('isElevatedAdmin = $isElevatedAdmin'));
  assert.ok(script.includes('.GetAccessControl()'));
  assert.ok(script.includes('GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])'));
  assert.ok(script.includes('[System.IO.Directory]::GetFiles('));
  assert.ok(script.includes('ConvertTo-Json -Depth 5 -Compress'));
  assert.ok(script.includes('entries = @($rules)'));
  assert.equal(script.includes('-Compress'), true);
  assert.equal((script.match(/ConvertTo-Json/g) || []).length, 3); // missing, success, and error paths
  assert.ok(script.includes('$client.Dispose()'));
  assert.ok(script.includes('finally'));
  // Structurally balanced script (block delimiters) so a quoting regression fails loudly
  assert.equal((script.match(/\{/g) || []).length, (script.match(/\}/g) || []).length);
  assert.equal((script.match(/\(/g) || []).length, (script.match(/\)/g) || []).length);
  assert.equal((script.match(/\[/g) || []).length, (script.match(/\]/g) || []).length);
  assert.equal(/\{;|;\s*\}/.test(script), false);
  // The pipe path travels via the environment only, never interpolated into the script
  assert.equal(script.includes(winPaths.pipePath), false);

  // Verify buildWindowsPipeHardenCommand strips broad SIDs via an explicit protected kernel DACL
  // with zero string interpolation and shell: false / windowsHide: true.
  const hardenCmd = buildWindowsPipeHardenCommand(winPaths.pipePath, {
    env: { SystemRoot: 'C:\\Windows' },
  });
  assert.equal(hardenCmd.options.shell, false);
  assert.equal(hardenCmd.options.windowsHide, true);
  assert.deepEqual(hardenCmd.options.stdio, ['ignore', 'pipe', 'pipe']);
  assert.equal(hardenCmd.options.env.KB_PIPE_PATH, winPaths.pipePath);
  assert.equal(hardenCmd.options.env.KB_PIPE_ALLOW_SYSTEM, '1');
  assert.equal(hardenCmd.options.env.KB_PIPE_ALLOW_ADMINS, '1');
  assert.ok(hardenCmd.args.includes('-NoProfile'));
  assert.ok(hardenCmd.args.includes('-NonInteractive'));
  const hardenScript = hardenCmd.args[hardenCmd.args.length - 1];
  assert.equal(hardenScript.includes(winPaths.pipePath), false);
  assert.equal(hardenScript.includes('S-1-1-0'), false);
  assert.equal(hardenScript.includes('S-1-5-11'), false);
  assert.equal(hardenScript.includes('S-1-5-32-545'), false);
  assert.ok(hardenScript.includes('CreateFileW'));
  assert.ok(hardenScript.includes('SetSecurityInfo'));
  assert.ok(hardenScript.includes('CloseHandle'));
  assert.ok(hardenScript.includes('DiscretionaryAcl'));
  assert.ok(hardenScript.includes('2147483652')); // DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION (0x80000004)
  assert.ok(hardenScript.includes('0x00060000')); // READ_CONTROL | WRITE_DAC
  assert.ok(hardenScript.includes('0x40000000')); // FILE_FLAG_OVERLAPPED
  assert.ok(hardenScript.includes('$e -ne 231')); // bounded retry on ERROR_PIPE_BUSY
  assert.ok(hardenScript.includes('ConvertTo-Json'));
  assert.equal((hardenScript.match(/\{/g) || []).length, (hardenScript.match(/\}/g) || []).length);
  assert.equal((hardenScript.match(/\(/g) || []).length, (hardenScript.match(/\)/g) || []).length);
  assert.equal((hardenScript.match(/\[/g) || []).length, (hardenScript.match(/\]/g) || []).length);
  const hardenPsOnly = hardenScript.replace(/-TypeDefinition '[^']*'/, "-TypeDefinition ''");
  assert.equal(/\{;|;\s*\}/.test(hardenPsOnly), false);
  // Inline C# extern declarations must preserve their trailing semicolons (including before `}`).
  assert.ok(hardenScript.includes('IntPtr tmpl);'));
  assert.ok(hardenScript.includes('CloseHandle(IntPtr h);'));
  assert.ok(hardenScript.includes('byte[] dacl, IntPtr sacl); }'));

  const hardenStrictCmd = buildWindowsPipeHardenCommand(winPaths.pipePath, {
    env: { SystemRoot: 'C:\\Windows' },
    allowSystemSid: false,
    allowAdministratorsSid: false,
  });
  assert.equal(hardenStrictCmd.options.env.KB_PIPE_ALLOW_SYSTEM, '0');
  assert.equal(hardenStrictCmd.options.env.KB_PIPE_ALLOW_ADMINS, '0');

  if (process.platform !== 'win32') {
    assert.throws(
      () => hardenWindowsPipeAcl(winPaths.pipePath, { platform: 'win32' }),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_PIPE_ACL_UNVERIFIABLE'
    );
  }
  for (const badResult of [false, null, undefined, { ok: false, reason: 'Access denied' }]) {
    assert.throws(
      () =>
        hardenWindowsPipeAcl(winPaths.pipePath, {
          platform: 'win32',
          aclHardener: () => badResult,
        }),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_PIPE_ACL_INVALID'
    );
  }
  assert.throws(
    () =>
      hardenWindowsPipeAcl(winPaths.pipePath, {
        platform: 'win32',
        allowSystemSid: 'yes',
        aclHardener: () => ({ ok: true }),
      }),
    (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_PIPE_ACL_INVALID'
  );
  const hardenedOk = hardenWindowsPipeAcl(winPaths.pipePath, {
    platform: 'win32',
    aclHardener: () => ({
      ok: true,
      currentSid: mySid,
      isElevatedAdmin: false,
      allowedSids: [mySid, 'S-1-5-18'],
    }),
  });
  assert.equal(hardenedOk.ok, true);
  assert.deepEqual(hardenedOk.allowedSids, [mySid, 'S-1-5-18']);
});

test('SEC-P1-04: 32-byte timingSafeEqual token auth, token file permissions/symlink checks, and method allowlist', async () => {
  const validToken = generateDaemonToken();
  assert.equal(validToken.length, 64);
  assert.match(validToken, /^[0-9a-f]{64}$/);

  assert.equal(verifyDaemonToken(validToken, validToken), true);
  assert.equal(verifyDaemonToken('', validToken), false);
  assert.equal(verifyDaemonToken(null, validToken), false);
  assert.equal(verifyDaemonToken(undefined, validToken), false);
  assert.equal(verifyDaemonToken(12345, validToken), false);
  assert.equal(verifyDaemonToken(validToken.slice(0, 63), validToken), false);
  assert.equal(verifyDaemonToken(`${validToken}00`, validToken), false);
  assert.equal(verifyDaemonToken('short', 'short'), false);

  // Multi-byte UTF-8 string of 64 UTF-16 code units (>64 UTF-8 bytes) must not crash timingSafeEqual
  const multiByte64 = '\u00e9'.repeat(64);
  assert.equal(multiByte64.length, 64);
  assert.equal(verifyDaemonToken(multiByte64, validToken), false);

  const wrongToken = generateDaemonToken();
  assert.equal(verifyDaemonToken(wrongToken, validToken), false);

  // Token file lstat checks (symlink, mode != 0600, wrong UID)
  if (process.platform !== 'win32') {
    await withDaemonSandbox(async ({ root, kbHome }) => {
      const tokenPath = path.join(kbHome, 'daemon.token');
      writeDaemonTokenFile(tokenPath, validToken);
      assert.equal(readDaemonTokenFile(tokenPath), validToken);

      // Tamper mode to 0644 -> rejected
      fs.chmodSync(tokenPath, 0o644);
      assert.throws(
        () => readDaemonTokenFile(tokenPath),
        (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_TOKEN_MODE_INVALID'
      );
      fs.chmodSync(tokenPath, 0o600);

      // Wrong UID -> rejected
      assert.throws(
        () => readDaemonTokenFile(tokenPath, { uid: process.getuid() + 1 }),
        (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_TOKEN_UID_MISMATCH'
      );

      // Symlink token file -> rejected on both read and write
      const symlinkTokenPath = path.join(root, 'symlink.token');
      fs.symlinkSync(tokenPath, symlinkTokenPath);
      assert.throws(
        () => readDaemonTokenFile(symlinkTokenPath),
        (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_TOKEN_SYMLINK'
      );
      assert.throws(
        () => writeDaemonTokenFile(symlinkTokenPath, validToken),
        (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_TOKEN_SYMLINK'
      );
    });
  }

  // Live IPC server token rejection & method allowlist enforcement
  await withDaemonSandbox(async ({ kbHome, tmpRoot }) => {
    const server = createDaemonServer({ kbHome, tmpRoot });
    const started = await server.start();
    try {
      const realToken = readDaemonTokenFile(started.tokenFile);

      // Missing, empty, short, and wrong 64-hex tokens all rejected with KB_DAEMON_AUTH_REJECTED
      for (const badToken of [undefined, '', 'abcd', '0'.repeat(64)]) {
        const resp = await sendIpcRequest({
          endpointPath: started.socketPath,
          requestFrame: {
            id: 'auth-test',
            v: 1,
            ...(badToken !== undefined ? { token: badToken } : {}),
            method: 'ping',
            params: {},
          },
          timeoutMs: 500,
        });
        assert.equal(resp.ok, false);
        assert.equal(resp.error.code, 'KB_DAEMON_AUTH_REJECTED');
      }

      // Non-allowlisted IPC method rejected even with valid token
      const badMethodResp = await sendIpcRequest({
        endpointPath: started.socketPath,
        requestFrame: {
          id: 'method-test',
          v: 1,
          token: realToken,
          method: 'secret.exportAll',
          params: {},
        },
        timeoutMs: 500,
      });
      assert.equal(badMethodResp.ok, false);
      assert.equal(badMethodResp.error.code, 'KB_DAEMON_METHOD_NOT_ALLOWED');
    } finally {
      await server.stop();
    }
  });
});

test('SEC-P1-04: framing guard rejects unexpected Host/Origin headers & fields and oversized frames', async () => {
  await withDaemonSandbox(async ({ kbHome, tmpRoot }) => {
    const server = createDaemonServer({ kbHome, tmpRoot, maxFrameBytes: 2048 });
    const started = await server.start();
    try {
      const realToken = readDaemonTokenFile(started.tokenFile);

      // 1. Envelope-level Host / Origin / headers payloads rejected on EVERY request
      const forbiddenPayloads = [
        { id: '1', token: realToken, method: 'ping', Host: 'attacker.example' },
        { id: '2', token: realToken, method: 'ping', host: 'attacker.example' },
        { id: '3', token: realToken, method: 'ping', Origin: 'https://attacker.example' },
        { id: '4', token: realToken, method: 'ping', origin: 'null' },
        {
          id: '5',
          token: realToken,
          method: 'ping',
          headers: { Host: 'attacker.example' },
        },
        {
          id: '6',
          token: realToken,
          method: 'ping',
          headers: { Origin: 'https://attacker.example' },
        },
      ];

      for (const frame of forbiddenPayloads) {
        const resp = await sendIpcRequest({
          endpointPath: started.socketPath,
          requestFrame: frame,
          timeoutMs: 500,
        });
        assert.equal(resp.ok, false);
        assert.equal(resp.error.code, 'KB_DAEMON_FORBIDDEN_HEADER');
      }

      // 2. Raw cross-protocol HTTP / browser fetch smuggling rejected with KB_DAEMON_FORBIDDEN_HEADER
      const rawHttp = Buffer.from(
        'POST / HTTP/1.1\r\nHost: local.invalid\r\nOrigin: https://evil.example\r\nContent-Length: 2\r\n\r\n{}',
        'utf8'
      );
      const rawHttpReply = await sendRawBytesToSocket(started.socketPath, rawHttp);
      const parsedHttpErr = JSON.parse(rawHttpReply.trim().split('\n')[0]);
      assert.equal(parsedHttpErr.ok, false);
      assert.equal(parsedHttpErr.error.code, 'KB_DAEMON_FORBIDDEN_HEADER');

      // 3. Client also blocks passing Host / Origin / headers options
      const client = createDaemonClient({ kbHome, tmpRoot });
      await assert.rejects(
        () => client.ping({ Origin: 'https://evil.example' }),
        (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_FORBIDDEN_HEADER'
      );
      await assert.rejects(
        () => client.ping({ headers: { Host: 'evil.example' } }),
        (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_FORBIDDEN_HEADER'
      );

      // 4. Oversized NDJSON frame (> maxFrameBytes = 2048) rejected with KB_DAEMON_FRAME_TOO_LARGE
      const oversizedLine = Buffer.from(
        `${JSON.stringify({
          id: 'big',
          token: realToken,
          method: 'ping',
          params: { pad: 'X'.repeat(4096) },
        })}\n`,
        'utf8'
      );
      const oversizedReply = await sendRawBytesToSocket(started.socketPath, oversizedLine);
      const parsedSizeErr = JSON.parse(oversizedReply.trim().split('\n')[0]);
      assert.equal(parsedSizeErr.ok, false);
      assert.equal(parsedSizeErr.error.code, 'KB_DAEMON_FRAME_TOO_LARGE');

      // 5. Unframed stream without newline exceeding maxFrameBytes is cut off immediately
      const unframedFlood = Buffer.alloc(4096, 0x61);
      const floodReply = await sendRawBytesToSocket(started.socketPath, unframedFlood);
      const parsedFloodErr = JSON.parse(floodReply.trim().split('\n')[0]);
      assert.equal(parsedFloodErr.ok, false);
      assert.equal(parsedFloodErr.error.code, 'KB_DAEMON_FRAME_TOO_LARGE');

      // Verify daemon remains healthy for legitimate authenticated requests after rejecting attacks
      const healthyPong = await client.ping();
      assert.equal(healthyPong.pong, true);
    } finally {
      await server.stop();
    }
  });
});

test('SEC-P1-04: security and auth rejections fail closed and NEVER silently fall back', async () => {
  await withDaemonSandbox(async ({ root, kbHome, tmpRoot }) => {
    const server = createDaemonServer({ kbHome, tmpRoot });
    const started = await server.start();
    try {
      let fallbackInvocations = 0;
      const forbiddenFallback = async () => {
        fallbackInvocations += 1;
        return [{ id: 'should-never-run/doc' }];
      };

      // 1. Wrong daemonToken -> MUST throw DaemonSecurityError, NEVER call fallbackFn
      const wrongTokenClient = createDaemonClient({
        kbHome,
        tmpRoot,
        token: 'f'.repeat(64),
      });
      await assert.rejects(
        () => wrongTokenClient.queryIndex('any-pack', {}, forbiddenFallback),
        (err) =>
          err instanceof DaemonSecurityError && err.code === 'KB_DAEMON_AUTH_REJECTED'
      );
      await assert.rejects(
        () => wrongTokenClient.checkRef(root, forbiddenFallback),
        (err) =>
          err instanceof DaemonSecurityError && err.code === 'KB_DAEMON_AUTH_REJECTED'
      );
      assert.equal(fallbackInvocations, 0);

      if (process.platform !== 'win32') {
        // 2. Weak daemon.token file permissions (0644) -> fail closed, zero fallback
        fs.chmodSync(started.tokenFile, 0o644);
        const defaultClient = createDaemonClient({ kbHome, tmpRoot });
        await assert.rejects(
          () => defaultClient.queryIndex('any-pack', {}, forbiddenFallback),
          (err) =>
            err instanceof DaemonSecurityError && err.code === 'KB_DAEMON_TOKEN_MODE_INVALID'
        );
        assert.equal(fallbackInvocations, 0);
        fs.chmodSync(started.tokenFile, 0o600);

        // 3. Missing daemon.token file while live daemon listener is active -> fail closed, zero fallback
        const savedToken = fs.readFileSync(started.tokenFile);
        fs.unlinkSync(started.tokenFile);
        await assert.rejects(
          () => defaultClient.queryIndex('any-pack', {}, forbiddenFallback),
          (err) =>
            err instanceof DaemonSecurityError && err.code === 'KB_DAEMON_TOKEN_MISSING'
        );
        assert.equal(fallbackInvocations, 0);
        fs.writeFileSync(started.tokenFile, savedToken, { mode: 0o600 });
        fs.chmodSync(started.tokenFile, 0o600);

        // 4. Tampered socket directory mode (0777) -> fail closed, zero fallback
        fs.chmodSync(started.dir, 0o777);
        await assert.rejects(
          () => defaultClient.queryIndex('any-pack', {}, forbiddenFallback),
          (err) =>
            err instanceof DaemonSecurityError && err.code === 'KB_DAEMON_SOCKET_DIR_MODE_INVALID'
        );
        assert.equal(fallbackInvocations, 0);
        fs.chmodSync(started.dir, 0o700);
      }

      // 5. Windows Named Pipe ACL rejection -> fail closed, zero fallback
      const winClient = createDaemonClient({
        platform: 'win32',
        kbHome: 'C:\\Temp\\kb-win-sec\\.kb',
        username: 'sec_user',
        currentSid: 'S-1-5-21-100-200-300-1001',
        aclChecker: () => ({
          currentSid: 'S-1-5-21-100-200-300-1001',
          ownerSid: 'S-1-5-21-100-200-300-1001',
          allowedSids: ['S-1-5-21-100-200-300-1001', 'S-1-1-0'],
        }),
      });
      await assert.rejects(
        () => winClient.queryIndex('any-pack', {}, forbiddenFallback),
        (err) =>
          err instanceof DaemonSecurityError && err.code === 'KB_DAEMON_PIPE_ACL_INVALID'
      );
      assert.equal(fallbackInvocations, 0);
    } finally {
      await server.stop();
    }
  });
});

test('SEC-P1-04: simulated win32 pipe endpoint on a non-win32 host fails closed as KB_DAEMON_PIPE_ACL_UNVERIFIABLE without aclChecker', async (t) => {
  if (process.platform === 'win32') {
    t.skip('Requires a non-win32 host to simulate an unverifiable pipe endpoint');
    return;
  }

  const winHome = 'C:\\Temp\\kb-unverifiable\\.kb';
  const mySid = 'S-1-5-21-111111111-222222222-333333333-1001';
  const pipePath = `${WINDOWS_PIPE_PREFIX}unverifiable_user-0123456789ab`;

  // Client: the ACL gate keys on paths.platform (the endpoint), never on the host platform ...
  const client = createDaemonClient({
    platform: 'win32',
    kbHome: winHome,
    username: 'unverifiable_user',
  });
  assert.equal(client.paths.platform, 'win32');
  assert.equal(client.paths.transport, 'named-pipe');
  let fallbackInvocations = 0;
  await assert.rejects(
    () =>
        client.queryIndex('any-pack', {}, async () => {
          fallbackInvocations += 1;
          return [];
        }),
    (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_PIPE_ACL_UNVERIFIABLE'
  );
  assert.equal(fallbackInvocations, 0, 'UNVERIFIABLE must never silently fall back');

  // Server: fails closed BEFORE touching any runtime file or binding anything
  await withDaemonSandbox(async ({ root }) => {
    const pidFile = path.join(root, 'daemon.pid');
    const tokenFile = path.join(root, 'daemon.token');
    const server = createDaemonServer({
      platform: 'win32',
      kbHome: winHome,
      username: 'unverifiable_user',
      pidFile,
      tokenFile,
    });
    assert.equal(server.paths.platform, 'win32');
    await assert.rejects(
      () => server.start(),
      (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_PIPE_ACL_UNVERIFIABLE'
    );
    assert.equal(server.running, false);
    assert.equal(fs.existsSync(pidFile), false, 'PID file must not be written');
    assert.equal(fs.existsSync(tokenFile), false, 'token file must not be written');
    // The instance stays reusable once a checker is available
    assert.equal(typeof server.start, 'function');
  });

  // Direct transport call: the central guard refuses to spawn the PowerShell helper on a POSIX host
  assert.throws(
    () => verifyWindowsPipeAcl(pipePath, { platform: 'win32' }),
    (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_PIPE_ACL_UNVERIFIABLE'
  );
  assert.throws(
    () => verifyWindowsPipeAcl(pipePath, {}),
    (err) => isDaemonSecurityError(err) && err.code === 'KB_DAEMON_PIPE_ACL_UNVERIFIABLE'
  );
  // ... while an injected aclChecker remains fully functional on a POSIX host
  assert.equal(
    verifyWindowsPipeAcl(pipePath, {
      platform: 'win32',
      currentSid: mySid,
      aclChecker: () => ({
        currentSid: mySid,
        ownerSid: mySid,
        entries: [{ sid: mySid, type: 'allow' }],
      }),
    }).ok,
    true
  );

  // A POSIX endpoint never consults the pipe ACL checker, even when one is installed
  await withDaemonSandbox(async ({ kbHome, tmpRoot }) => {
    let checkerCalls = 0;
    const posixClient = createDaemonClient({
      kbHome,
      tmpRoot,
      aclChecker: () => {
        checkerCalls += 1;
        return { ok: true };
      },
    });
    assert.equal(posixClient.paths.transport, 'unix-socket');
    await assert.rejects(
      () => posixClient.ping(),
      (err) => isDaemonUnavailableError(err) && err.code === 'ENOENT'
    );
    assert.equal(checkerCalls, 0);
  });
});

test('SEC-P1-04: stale PID file + live listener never deletes the live daemon\'s daemon.token', async (t) => {
  if (process.platform === 'win32') {
    t.skip('POSIX socket listener probe test runs on POSIX platforms');
    return;
  }

  await withDaemonSandbox(async ({ kbHome, tmpRoot }) => {
    const paths = daemonPaths({ home: kbHome, tmpRoot });
    const liveToken = 'c'.repeat(64);
    const liveServer = createDaemonServer({ kbHome, tmpRoot, token: liveToken });
    const started = await liveServer.start();
    try {
      assert.equal(readDaemonTokenFile(paths.tokenFile), liveToken);

      // A PID that is guaranteed dead: a short-lived child that has already exited.
      const deadPid = Number.parseInt(
        execFileSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
          encoding: 'utf8',
          shell: false,
          windowsHide: true,
        }).trim(),
        10
      );
      assert.ok(Number.isInteger(deadPid) && deadPid > 0 && deadPid !== process.pid);

      // 1. Stale (dead) PID recorded while the live daemon still owns the socket and token
      fs.writeFileSync(paths.pidFile, `${deadPid}\n`, { encoding: 'utf8', mode: 0o600 });
      fs.chmodSync(paths.pidFile, 0o600);

      const intruder = createDaemonServer({ kbHome, tmpRoot });
      await assert.rejects(
        () => intruder.start(),
        (err) => err.code === 'E_ALREADY_RUNNING'
      );
      assert.equal(intruder.running, false);
      assert.equal(
        fs.readFileSync(paths.tokenFile, 'utf8').trim(),
        liveToken,
        'the live daemon\'s daemon.token must survive the stale-PID branch'
      );
      assert.equal(fs.lstatSync(paths.tokenFile).mode & 0o777, 0o600);
      assert.equal(intruder.stalePidCleaned, null, 'nothing may be reported as cleaned');

      // The live daemon keeps serving authenticated requests with that same token
      const client = createDaemonClient({ kbHome, tmpRoot });
      const pong = await client.ping();
      assert.equal(pong.pong, true);
      assert.equal(pong.pid, process.pid);

      // 2. Garbage (non-numeric) PID file next to a live listener: same fail-closed outcome
      fs.writeFileSync(paths.pidFile, 'not-a-pid\n', { encoding: 'utf8', mode: 0o600 });
      fs.chmodSync(paths.pidFile, 0o600);
      const intruder2 = createDaemonServer({ kbHome, tmpRoot });
      await assert.rejects(
        () => intruder2.start(),
        (err) => err.code === 'E_ALREADY_RUNNING'
      );
      assert.equal(fs.readFileSync(paths.tokenFile, 'utf8').trim(), liveToken);

      // 3. Missing PID file next to a live listener: token is never touched either
      fs.unlinkSync(paths.pidFile);
      const intruder3 = createDaemonServer({ kbHome, tmpRoot });
      await assert.rejects(
        () => intruder3.start(),
        (err) => err.code === 'E_ALREADY_RUNNING'
      );
      assert.equal(fs.readFileSync(paths.tokenFile, 'utf8').trim(), liveToken);

      // The live daemon itself shuts down cleanly and still owns its token for cleanup
      const healthy = await createDaemonClient({ kbHome, tmpRoot }).health();
      assert.equal(healthy.ok, true);
    } finally {
      await liveServer.stop();
    }
    assert.equal(fs.existsSync(paths.tokenFile), false, 'live daemon removes its own token on exit');
    assert.equal(fs.existsSync(started.socketPath), false, 'live daemon releases its socket on exit');
  });
});

test('SEC-P1-04: cleanup only removes runtime files this instance can prove it owns', async (t) => {
  if (process.platform === 'win32') {
    t.skip('POSIX socket identity and token file ownership test runs on POSIX platforms');
    return;
  }

  const currentUid = process.getuid();

  // 1. Failed-start rollback removes exactly what this instance wrote and bound
  await withDaemonSandbox(async ({ kbHome, tmpRoot }) => {
    const paths = daemonPaths({ home: kbHome, tmpRoot });
    const failing = createDaemonServer({
      kbHome,
      tmpRoot,
      token: 'd'.repeat(64),
      now: () => {
        throw new Error('injected post-bind failure');
      },
    });
    await assert.rejects(() => failing.start(), /injected post-bind failure/);
    assert.equal(failing.running, false);
    assert.equal(fs.existsSync(paths.tokenFile), false, 'own token must be rolled back');
    assert.equal(fs.existsSync(paths.pidFile), false, 'own PID file must be rolled back');
    assert.equal(fs.existsSync(paths.socketPath), false, 'bound socket must be released');
  });

  // 2. ... but a token that a successor swapped in after our write survives our rollback
  await withDaemonSandbox(async ({ kbHome, tmpRoot }) => {
    const paths = daemonPaths({ home: kbHome, tmpRoot });
    const successorToken = 'f'.repeat(64);
    const failing = createDaemonServer({
      kbHome,
      tmpRoot,
      token: 'e'.repeat(64),
      now: () => {
        fs.writeFileSync(paths.tokenFile, `${successorToken}\n`, { encoding: 'utf8', mode: 0o600 });
        fs.chmodSync(paths.tokenFile, 0o600);
        throw new Error('injected post-bind failure');
      },
    });
    await assert.rejects(() => failing.start(), /injected post-bind failure/);
    assert.equal(
      fs.readFileSync(paths.tokenFile, 'utf8').trim(),
      successorToken,
      'a successor\'s daemon.token must never be deleted by our rollback'
    );
    assert.equal(fs.existsSync(paths.pidFile), false, 'our own PID file is still rolled back');
  });

  // 3. Graceful shutdown likewise preserves a token that no longer belongs to this instance
  await withDaemonSandbox(async ({ kbHome, tmpRoot }) => {
    const paths = daemonPaths({ home: kbHome, tmpRoot });
    const server = createDaemonServer({ kbHome, tmpRoot, token: '1'.repeat(64) });
    await server.start();
    const successorToken = '2'.repeat(64);
    fs.writeFileSync(paths.tokenFile, `${successorToken}\n`, { encoding: 'utf8', mode: 0o600 });
    fs.chmodSync(paths.tokenFile, 0o600);
    await server.stop();
    assert.equal(fs.readFileSync(paths.tokenFile, 'utf8').trim(), successorToken);
    assert.equal(fs.existsSync(paths.pidFile), false);
    assert.equal(fs.existsSync(paths.socketPath), false);
  });

  // 4. Socket identity: only the inode this instance bound matches
  await withDaemonSandbox(async ({ root }) => {
    const sockPath = path.join(root, 'ident.sock');
    const listen = (srv) => new Promise((resolve) => srv.listen(sockPath, resolve));
    const close = (srv) => new Promise((resolve) => srv.close(resolve));

    const srv = net.createServer();
    await listen(srv);
    try {
      const identity = captureBoundSocketIdentity(sockPath);
      assert.equal(typeof identity.dev, 'number');
      assert.equal(typeof identity.ino, 'number');
      assert.equal(identity.path, sockPath);
      assert.equal(boundSocketIdentityMatches(sockPath, identity), true);
      assert.equal(boundSocketIdentityMatches(sockPath, null), false);
      assert.equal(boundSocketIdentityMatches(sockPath, undefined), false);
      assert.equal(boundSocketIdentityMatches(sockPath, {}), false);
      assert.equal(boundSocketIdentityMatches(sockPath, { dev: identity.dev, ino: identity.ino + 1 }), false);
      assert.equal(
        boundSocketIdentityMatches(sockPath, {
          path: path.join(root, 'other.sock'),
          dev: identity.dev,
          ino: identity.ino,
        }),
        false
      );
      assert.equal(boundSocketIdentityMatches(path.join(root, 'missing.sock'), identity), false);

      // A different socket bound at the same path is NOT the one we bound
      fs.unlinkSync(sockPath);
      const decoy = net.createServer();
      await listen(decoy);
      try {
        assert.equal(boundSocketIdentityMatches(sockPath, identity), false);
        const decoyIdentity = captureBoundSocketIdentity(sockPath);
        assert.notEqual(decoyIdentity.ino, identity.ino);
        assert.equal(boundSocketIdentityMatches(sockPath, decoyIdentity), true);
      } finally {
        await close(decoy);
      }
    } finally {
      await close(srv);
    }

    // Non-socket files and symlinks never match
    const regular = path.join(root, 'regular.sock');
    fs.writeFileSync(regular, 'not a socket');
    assert.equal(captureBoundSocketIdentity(regular), null);
    assert.equal(boundSocketIdentityMatches(regular, { dev: 1, ino: 1 }), false);
    const linkPath = path.join(root, 'link.sock');
    fs.symlinkSync(regular, linkPath);
    assert.equal(captureBoundSocketIdentity(linkPath), null);
    assert.equal(boundSocketIdentityMatches(linkPath, { dev: 1, ino: 1 }), false);
    assert.equal(captureBoundSocketIdentity(path.join(root, 'absent.sock')), null);
  });

  // 5. Token ownership: timing-safe content comparison plus file-type/UID guards
  await withDaemonSandbox(async ({ root }) => {
    const tokenPath = path.join(root, 'daemon.token');
    const token = generateDaemonToken();
    writeDaemonTokenFile(tokenPath, token);

    assert.equal(ownsDaemonTokenFile(tokenPath, token), true);
    assert.equal(ownsDaemonTokenFile(tokenPath, generateDaemonToken()), false);
    assert.equal(ownsDaemonTokenFile(tokenPath, ''), false);
    assert.equal(ownsDaemonTokenFile(tokenPath, null), false);
    assert.equal(ownsDaemonTokenFile(tokenPath, undefined), false);
    assert.equal(ownsDaemonTokenFile(tokenPath, token.toUpperCase()), false);
    assert.equal(ownsDaemonTokenFile(tokenPath, `${token}\n`), false);
    assert.equal(ownsDaemonTokenFile(tokenPath, token, { uid: currentUid }), true);
    assert.equal(ownsDaemonTokenFile(tokenPath, token, { uid: currentUid + 1 }), false);
    assert.equal(ownsDaemonTokenFile(path.join(root, 'absent.token'), token), false);

    // Mode tampering does not change who wrote the contents
    fs.chmodSync(tokenPath, 0o644);
    assert.equal(ownsDaemonTokenFile(tokenPath, token), true);
    fs.chmodSync(tokenPath, 0o600);

    // Symlinks are never owned
    const linkPath = path.join(root, 'link.token');
    fs.symlinkSync(tokenPath, linkPath);
    assert.equal(ownsDaemonTokenFile(linkPath, token), false);

    // Oversized content is never compared or owned
    fs.writeFileSync(tokenPath, `${token}\n${'x'.repeat(4096)}`, { encoding: 'utf8', mode: 0o600 });
    fs.chmodSync(tokenPath, 0o600);
    assert.equal(ownsDaemonTokenFile(tokenPath, token), false);

    // A truncated token file is never owned
    fs.writeFileSync(tokenPath, `${token.slice(0, 63)}\n`, { encoding: 'utf8', mode: 0o600 });
    fs.chmodSync(tokenPath, 0o600);
    assert.equal(ownsDaemonTokenFile(tokenPath, token), false);
    assert.equal(ownsDaemonTokenFile(tokenPath, token.slice(0, 63)), false);
  });
});
