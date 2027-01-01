#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { detectVaultBackend } from '../../src/bootstrap/keychain.mjs';
import {
  MAX_UNIX_SOCKET_PATH_BYTES,
  buildWindowsPipeAclCommand,
  validateWindowsPipePath,
  verifyWindowsPipeAcl,
} from '../../src/daemon/ipc-transport.mjs';
import {
  PINNED_RELEASE_PUBKEYS,
  verifyReleaseManifest,
} from '../../src/updater/ed25519-updater.mjs';

export const SUPPORTED_MATRIX_LEGS = Object.freeze(['macos', 'linux', 'windows', 'wsl2']);

export function detectMatrixLeg(opts = {}) {
  if (typeof opts.leg === 'string' && opts.leg !== 'auto') {
    if (!SUPPORTED_MATRIX_LEGS.includes(opts.leg)) {
      throw new Error(
        `Unsupported matrix leg '${opts.leg}'; expected one of ${SUPPORTED_MATRIX_LEGS.join(', ')}`
      );
    }
    return opts.leg;
  }

  const platform = opts.platform ?? process.platform;
  const env = opts.env ?? process.env;
  if (platform === 'darwin') return 'macos';
  if (platform === 'win32') return 'windows';

  const vault = detectVaultBackend({
    platform,
    env,
    procVersion: opts.procVersion,
    readProcVersion: opts.readProcVersion,
    hasWslInterop: opts.hasWslInterop,
    hasSecretService: opts.hasSecretService,
  });
  if (vault.os === 'wsl2') return 'wsl2';
  return 'linux';
}

export function probeVaultBackendMatrix() {
  return Object.freeze({
    macos: detectVaultBackend({ platform: 'darwin', env: {} }),
    linuxSecretService: detectVaultBackend({
      platform: 'linux',
      env: { DBUS_SESSION_BUS_ADDRESS: 'unix:path=/run/user/1000/bus' },
      procVersion: 'Linux version 6.8.0-generic',
      hasSecretService: true,
    }),
    linuxScrypt: detectVaultBackend({
      platform: 'linux',
      env: {},
      procVersion: 'Linux version 6.8.0-generic',
      hasSecretService: false,
    }),
    windows: detectVaultBackend({ platform: 'win32', env: {} }),
    wsl2Interop: detectVaultBackend({
      platform: 'linux',
      env: { WSL_DISTRO_NAME: 'Ubuntu', WSL_INTEROP: '/run/WSL/1_interop' },
      procVersion: 'Linux version 5.15.153.1-microsoft-standard-WSL2',
      hasWslInterop: true,
    }),
    wsl2OidcFallback: detectVaultBackend({
      platform: 'linux',
      env: { WSL_DISTRO_NAME: 'Ubuntu' },
      procVersion: 'Linux version 5.15.153.1-microsoft-standard-WSL2',
      hasWslInterop: false,
    }),
  });
}

function probeAdvapi32Availability(platform, env) {
  const systemRoot = env?.SystemRoot || 'C:\\Windows';
  const advapi32Path = path.win32.join(systemRoot, 'System32', 'Advapi32.dll');
  const hostIsWin32 = platform === 'win32' && process.platform === 'win32';
  let dllPresent = false;
  if (hostIsWin32) {
    try {
      dllPresent = fs.existsSync(advapi32Path);
    } catch {
      dllPresent = false;
    }
  }
  return Object.freeze({
    library: 'Advapi32.dll',
    expectedPath: advapi32Path,
    availableOnHost: dllPresent,
    aclStrategy: 'powershell-named-pipe-acl',
  });
}

function probePinnedEd25519Verifier() {
  let validKeyCount = 0;
  for (const pem of PINNED_RELEASE_PUBKEYS) {
    const keyObj = crypto.createPublicKey(pem);
    if (keyObj.type === 'public' && keyObj.asymmetricKeyType === 'ed25519') {
      validKeyCount += 1;
    }
  }
  return Object.freeze({
    pinnedKeyCount: PINNED_RELEASE_PUBKEYS.length,
    validEd25519KeyCount: validKeyCount,
    verifierAvailable: typeof verifyReleaseManifest === 'function',
    ok: validKeyCount > 0 && validKeyCount === PINNED_RELEASE_PUBKEYS.length,
  });
}

export function probePlatform(opts = {}) {
  const platform = opts.platform ?? process.platform;
  const env = opts.env ?? process.env;
  const leg = detectMatrixLeg({ ...opts, platform, env });

  const samplePipePath = '\\\\.\\pipe\\kb-daemon-ci-probe';
  validateWindowsPipePath(samplePipePath);
  const pipeAclCmd = buildWindowsPipeAclCommand(samplePipePath, { env });

  let nonWin32FailClosed = false;
  try {
    verifyWindowsPipeAcl(samplePipePath, { platform: 'linux' });
  } catch (err) {
    nonWin32FailClosed = err?.code === 'KB_DAEMON_PIPE_ACL_UNVERIFIABLE';
  }

  const vaultMatrix = probeVaultBackendMatrix();
  const hostVault = detectVaultBackend({
    platform,
    env,
    procVersion: opts.procVersion,
    readProcVersion: opts.readProcVersion,
    hasWslInterop: opts.hasWslInterop,
    hasSecretService: opts.hasSecretService,
  });

  const advapi32 = probeAdvapi32Availability(platform, env);
  const ed25519 = probePinnedEd25519Verifier();

  const pipeAclCommandSafe =
    pipeAclCmd.options.shell === false &&
    pipeAclCmd.options.windowsHide === true &&
    pipeAclCmd.args.includes('-NoProfile') &&
    pipeAclCmd.args.includes('-NonInteractive') &&
    pipeAclCmd.options.env?.KB_PIPE_PATH === samplePipePath;

  const vaultMatrixValid =
    vaultMatrix.macos.backend === 'darwin-keychain' &&
    vaultMatrix.linuxSecretService.backend === 'linux-secret-service' &&
    vaultMatrix.linuxScrypt.backend === 'linux-scrypt-vault' &&
    vaultMatrix.windows.backend === 'win32-credman' &&
    vaultMatrix.wsl2Interop.backend === 'wsl2-interop' &&
    vaultMatrix.wsl2OidcFallback.backend === 'wsl2-oidc-device-code';

  const socketLimitValid = MAX_UNIX_SOCKET_PATH_BYTES === 104;

  const ok =
    pipeAclCommandSafe &&
    nonWin32FailClosed &&
    vaultMatrixValid &&
    socketLimitValid &&
    ed25519.ok;

  return {
    ok,
    leg,
    platform,
    nodeVersion: process.version,
    vault: hostVault,
    vaultMatrix,
    ipc: {
      maxUnixSocketPathBytes: MAX_UNIX_SOCKET_PATH_BYTES,
      socketLimitValid,
      windowsPipeAcl: {
        executable: pipeAclCmd.executable,
        commandSafe: pipeAclCommandSafe,
        nonWin32FailClosed,
        advapi32,
      },
    },
    updater: ed25519,
  };
}

function parseArgs(argv) {
  const args = { leg: 'auto', json: false, help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--leg' && i + 1 < argv.length) {
      args.leg = argv[++i];
    } else if (token === '--json') {
      args.json = true;
    } else if (token === '--help' || token === '-h') {
      args.help = true;
    } else {
      throw new Error(`Unknown argument: ${token}`);
    }
  }
  return args;
}

const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  try {
    const args = parseArgs(process.argv.slice(2));
    if (args.help) {
      process.stdout.write(
        'Usage: node scripts/ci/probe-platform.mjs [--leg macos|linux|windows|wsl2|auto] [--json]\n'
      );
      process.exit(0);
    }
    const report = probePlatform({ leg: args.leg });
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    process.exit(report.ok ? 0 : 1);
  } catch (err) {
    process.stderr.write(`probe-platform failed: ${err.message}\n`);
    process.exit(1);
  }
}
