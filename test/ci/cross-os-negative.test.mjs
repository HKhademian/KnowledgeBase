import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { detectVaultBackend } from '../../src/bootstrap/keychain.mjs';
import {
  MAX_UNIX_SOCKET_PATH_BYTES,
  buildWindowsPipeAclCommand,
  validateWindowsPipePath,
  verifyWindowsPipeAcl,
} from '../../src/daemon/ipc-transport.mjs';
import {
  activateReleasePointer,
  canonicalManifestPayload,
  verifyReleaseDirContainment,
  verifyReleaseManifest,
} from '../../src/updater/index.mjs';
import { checkZeroLeak } from '../../scripts/check-zero-leak.mjs';
import { checkPlatformGates } from '../../scripts/ci/check-platform-gates.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const NOW_ISO = '2026-06-01T12:00:00Z';
const FUTURE_EXPIRES_ISO = '2030-01-01T00:00:00Z';
const PAST_EXPIRES_ISO = '2025-01-01T00:00:00Z';

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-cross-os-neg-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('PA-075 cross-OS negative regression suite', () => {
  it('rejects malformed, traversal, and non-pipe Windows Named Pipe paths', () => {
    assert.equal(validateWindowsPipePath('\\\\.\\pipe\\kb-daemon-1'), '\\\\.\\pipe\\kb-daemon-1');
    for (const bad of [
      '',
      '/tmp/kb.sock',
      '\\\\server\\pipe\\kb',
      '\\\\.\\pipe\\',
      '\\\\.\\pipe\\..\\evil',
      '\\\\.\\pipe\\kb\0null',
      '\\\\.\\pipe\\kb\ninject',
      `\\\\.\\pipe\\${'a'.repeat(201)}`,
    ]) {
      assert.throws(() => validateWindowsPipePath(bad), {
        code: 'KB_DAEMON_PIPE_INVALID_PREFIX',
      });
    }
    assert.equal(MAX_UNIX_SOCKET_PATH_BYTES, 104);
  });

  it('builds safe PowerShell Named Pipe ACL commands without interpolating the pipe path', () => {
    const pipePath = '\\\\.\\pipe\\kb-daemon-safe-pipe';
    const cmd = buildWindowsPipeAclCommand(pipePath, {
      env: { SystemRoot: 'C:\\Windows' },
    });
    assert.equal(cmd.options.shell, false);
    assert.equal(cmd.options.windowsHide, true);
    assert.equal(cmd.options.env.KB_PIPE_PATH, pipePath);
    assert.ok(cmd.args.includes('-NoProfile'));
    assert.ok(cmd.args.includes('-NonInteractive'));
    assert.equal(cmd.args.join(' ').includes(pipePath), false);
  });

  it('fails closed on non-win32 hosts (KB_DAEMON_PIPE_ACL_UNVERIFIABLE) and rejects broad SIDs / owner mismatch', () => {
    const pipePath = '\\\\.\\pipe\\kb-daemon-acl-neg';

    assert.throws(() => verifyWindowsPipeAcl(pipePath, { platform: 'linux' }), {
      code: 'KB_DAEMON_PIPE_ACL_UNVERIFIABLE',
    });

    const userSid = 'S-1-5-21-1000-2000-3000-1001';
    for (const broadSid of ['S-1-1-0', 'S-1-5-11', 'S-1-5-32-545']) {
      assert.throws(
        () =>
          verifyWindowsPipeAcl(pipePath, {
            currentSid: userSid,
            aclChecker: () => ({
              currentSid: userSid,
              ownerSid: userSid,
              entries: [
                { sid: userSid, type: 'allow' },
                { sid: broadSid, type: 'allow' },
              ],
            }),
          }),
        { code: 'KB_DAEMON_PIPE_ACL_INVALID' }
      );
    }

    assert.throws(
      () =>
        verifyWindowsPipeAcl(pipePath, {
          currentSid: userSid,
          aclChecker: () => ({
            currentSid: userSid,
            ownerSid: 'S-1-5-21-9999-8888-7777-500',
            entries: [{ sid: userSid, type: 'allow' }],
          }),
        }),
      { code: 'KB_DAEMON_PIPE_ACL_INVALID' }
    );

    const ok = verifyWindowsPipeAcl(pipePath, {
      currentSid: userSid,
      aclChecker: () => ({
        currentSid: userSid,
        ownerSid: userSid,
        entries: [{ sid: userSid, type: 'allow' }],
      }),
    });
    assert.equal(ok.ok, true);
  });

  it('resolves detectVaultBackend across macOS, Linux, Windows 11, and WSL2 interop/fallback matrix', () => {
    assert.equal(detectVaultBackend({ platform: 'darwin', env: {} }).backend, 'darwin-keychain');
    assert.equal(detectVaultBackend({ platform: 'win32', env: {} }).backend, 'win32-credman');
    assert.equal(
      detectVaultBackend({
        platform: 'linux',
        env: { DBUS_SESSION_BUS_ADDRESS: 'unix:path=/run/user/1000/bus' },
        procVersion: 'Linux version 6.8.0-generic',
        hasSecretService: true,
      }).backend,
      'linux-secret-service'
    );
    assert.equal(
      detectVaultBackend({
        platform: 'linux',
        env: {},
        procVersion: 'Linux version 6.8.0-generic',
        hasSecretService: false,
      }).backend,
      'linux-scrypt-vault'
    );
    assert.equal(
      detectVaultBackend({
        platform: 'linux',
        env: { WSL_DISTRO_NAME: 'Ubuntu', WSL_INTEROP: '/run/WSL/1_interop' },
        procVersion: 'Linux version 5.15.153.1-microsoft-standard-WSL2',
        hasWslInterop: true,
      }).backend,
      'wsl2-interop'
    );
    assert.equal(
      detectVaultBackend({
        platform: 'linux',
        env: { WSL_DISTRO_NAME: 'Ubuntu' },
        procVersion: 'Linux version 5.15.153.1-microsoft-standard-WSL2',
        hasWslInterop: false,
      }).backend,
      'wsl2-oidc-device-code'
    );
  });

  it('rejects Ed25519 manifest tampering, expiry, downgrade, and symlink entries', () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' });
    const sign = (manifest) =>
      crypto.sign(null, canonicalManifestPayload(manifest), privateKey).toString('base64');

    const baseManifest = {
      schemaVersion: 1,
      version: '2.0.0',
      sha256: 'b'.repeat(64),
      expiresAt: FUTURE_EXPIRES_ISO,
    };
    const validSig = sign(baseManifest);

    // Tampered manifest
    assert.throws(
      () =>
        verifyReleaseManifest(
          { ...baseManifest, sha256: 'c'.repeat(64) },
          validSig,
          { trustedPubkeys: [pubPem], now: NOW_ISO }
        ),
      { code: 'KB_UPDATER_BAD_SIGNATURE' }
    );

    // Expired manifest
    const expiredManifest = { ...baseManifest, expiresAt: PAST_EXPIRES_ISO };
    assert.throws(
      () =>
        verifyReleaseManifest(expiredManifest, sign(expiredManifest), {
          trustedPubkeys: [pubPem],
          now: NOW_ISO,
        }),
      { code: 'KB_UPDATER_MANIFEST_EXPIRED' }
    );

    // Downgrade
    assert.throws(
      () =>
        verifyReleaseManifest(baseManifest, validSig, {
          trustedPubkeys: [pubPem],
          now: NOW_ISO,
          currentVersion: '2.1.0',
        }),
      { code: 'KB_UPDATER_DOWNGRADE_REJECTED' }
    );

    // Symlink descriptor in manifest files[]
    const symlinkManifest = {
      ...baseManifest,
      files: [{ path: 'bin/evil', type: 'symlink', symlink: '/etc/passwd' }],
    };
    assert.throws(
      () =>
        verifyReleaseManifest(symlinkManifest, sign(symlinkManifest), {
          trustedPubkeys: [pubPem],
          now: NOW_ISO,
        }),
      { code: 'KB_UPDATER_SYMLINK_FORBIDDEN' }
    );
  });

  it('detects synthetic leaks via checkZeroLeak and passes on clean directory', () => {
    withTempDir((tmp) => {
      const cleanDir = path.join(tmp, 'clean');
      fs.mkdirSync(cleanDir, { recursive: true });
      fs.writeFileSync(path.join(cleanDir, 'ok.mjs'), 'export const ok = true;\n', 'utf8');
      const cleanReport = checkZeroLeak(cleanDir, { useFilesystem: true });
      assert.equal(cleanReport.ok, true);
      assert.equal(cleanReport.findings.length, 0);

      const dirtyDir = path.join(tmp, 'dirty');
      fs.mkdirSync(dirtyDir, { recursive: true });
      const fakeLeak = ['-----BE', 'GIN PRI', 'VATE KEY-----'].join('');
      fs.writeFileSync(path.join(dirtyDir, 'leak.txt'), `${fakeLeak}\n`, 'utf8');
      const dirtyReport = checkZeroLeak(dirtyDir, { useFilesystem: true });
      assert.equal(dirtyReport.ok, false);
      assert.ok(dirtyReport.findings.length >= 1);
    });
  });

  it('rejects symlink and out-of-tree release pointer directories', () => {
    withTempDir((kbHome) => {
      const releasesDir = path.join(kbHome, 'releases');
      const outsideDir = path.join(kbHome, 'outside');
      fs.mkdirSync(releasesDir, { recursive: true });
      fs.mkdirSync(outsideDir, { recursive: true });
      fs.writeFileSync(path.join(outsideDir, 'kb.mjs'), '// outside\n', 'utf8');

      // Out-of-tree directory rejected
      assert.throws(() => verifyReleaseDirContainment(outsideDir, '1.0.0', { home: kbHome }), {
        code: 'KB_POINTER_OUTSIDE_RELEASES',
      });

      // Symlinked release directory rejected
      const symlinkVerDir = path.join(releasesDir, '1.0.0');
      fs.symlinkSync(outsideDir, symlinkVerDir);
      assert.throws(
        () =>
          activateReleasePointer(
            {
              schemaVersion: 1,
              version: '1.0.0',
              releaseDir: symlinkVerDir,
              sha256: 'd'.repeat(64),
              activatedAt: NOW_ISO,
            },
            { home: kbHome }
          ),
        { code: 'KB_POINTER_SYMLINK' }
      );
    });
  });

  it('passes checkPlatformGates on repository root and fails closed with KB_PLATFORM_GATE_FAILED on incomplete repo', () => {
    const repoResult = checkPlatformGates({ repoRoot: REPO_ROOT });
    assert.equal(repoResult.ok, true);

    withTempDir((emptyRepo) => {
      assert.throws(() => checkPlatformGates({ repoRoot: emptyRepo }), {
        code: 'KB_PLATFORM_GATE_FAILED',
      });
    });
  });
});
