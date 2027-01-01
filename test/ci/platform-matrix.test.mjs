import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { buildWindowsPipeAclCommand } from '../../src/daemon/ipc-transport.mjs';
import {
  SUPPORTED_MATRIX_LEGS,
  detectMatrixLeg,
  probePlatform,
  probeVaultBackendMatrix,
} from '../../scripts/ci/probe-platform.mjs';
import { buildMatrixSteps, runMatrix } from '../../scripts/ci/run-matrix.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

describe('PA-072 4-OS CI matrix and platform probe', () => {
  it('declares all 4 OS legs (macos, linux, windows, wsl2) in CI workflow and matrix runner', () => {
    assert.deepEqual([...SUPPORTED_MATRIX_LEGS], ['macos', 'linux', 'windows', 'wsl2']);

    const ciWorkflow = fs.readFileSync(
      path.join(REPO_ROOT, '.github', 'workflows', 'ci.yml'),
      'utf8'
    );
    assert.match(ciWorkflow, /macos-latest/);
    assert.match(ciWorkflow, /ubuntu-latest/);
    assert.match(ciWorkflow, /windows-latest/);
    assert.match(ciWorkflow, /wsl2|wsl\.exe/);
    assert.match(ciWorkflow, /node --test/);
    assert.match(ciWorkflow, /check:zero-leak/);
  });

  it('detects darwin, linux, win32, and wsl2 matrix legs accurately', () => {
    assert.equal(detectMatrixLeg({ platform: 'darwin', env: {} }), 'macos');
    assert.equal(detectMatrixLeg({ platform: 'win32', env: {} }), 'windows');
    assert.equal(
      detectMatrixLeg({
        platform: 'linux',
        env: {},
        procVersion: 'Linux version 6.8.0-generic',
      }),
      'linux'
    );
    assert.equal(
      detectMatrixLeg({
        platform: 'linux',
        env: { WSL_DISTRO_NAME: 'Ubuntu', WSL_INTEROP: '/run/WSL/1_interop' },
        procVersion: 'Linux version 5.15.153.1-microsoft-standard-WSL2',
      }),
      'wsl2'
    );
  });

  it('probes PowerShell Named Pipe ACL, Advapi32 metadata, wsl2-interop backend matrix, Ed25519 verifier, and socket path limit', () => {
    const report = probePlatform();
    assert.equal(report.ok, true);
    assert.equal(report.ipc.maxUnixSocketPathBytes, 104);
    assert.equal(report.ipc.socketLimitValid, true);
    assert.equal(report.ipc.windowsPipeAcl.commandSafe, true);
    assert.equal(report.ipc.windowsPipeAcl.nonWin32FailClosed, true);
    assert.equal(report.ipc.windowsPipeAcl.advapi32.library, 'Advapi32.dll');
    assert.equal(report.updater.ok, true);
    assert.equal(report.updater.verifierAvailable, true);
    assert.ok(report.updater.pinnedKeyCount >= 1);

    const matrix = probeVaultBackendMatrix();
    assert.equal(matrix.macos.backend, 'darwin-keychain');
    assert.equal(matrix.windows.backend, 'win32-credman');
    assert.equal(matrix.linuxSecretService.backend, 'linux-secret-service');
    assert.equal(matrix.linuxScrypt.backend, 'linux-scrypt-vault');
    assert.equal(matrix.wsl2Interop.backend, 'wsl2-interop');
    assert.equal(matrix.wsl2OidcFallback.backend, 'wsl2-oidc-device-code');

    const cmd = buildWindowsPipeAclCommand('\\\\.\\pipe\\kb-daemon-matrix-check', {
      env: { SystemRoot: 'C:\\Windows' },
    });
    assert.equal(cmd.options.shell, false);
    assert.equal(cmd.options.windowsHide, true);
  });

  it('builds and executes matrix steps with shell:false and windowsHide:true including wsl2 via wsl.exe', () => {
    for (const leg of SUPPORTED_MATRIX_LEGS) {
      const plan = buildMatrixSteps({ leg });
      assert.equal(plan.leg, leg);
      assert.ok(plan.steps.length >= 4);
      for (const step of plan.steps) {
        assert.equal(step.options.shell, false);
        assert.equal(step.options.windowsHide, true);
      }
    }

    const wslPlan = buildMatrixSteps({ leg: 'wsl2', viaWsl: true });
    assert.equal(wslPlan.steps[0].command, 'wsl.exe');
    assert.equal(wslPlan.steps[0].options.shell, false);
    assert.equal(wslPlan.steps[0].options.windowsHide, true);

    const dry = runMatrix({ leg: 'linux', dryRun: true });
    assert.equal(dry.ok, true);
    assert.equal(dry.dryRun, true);
    assert.equal(dry.failedStep, null);
  });
});
