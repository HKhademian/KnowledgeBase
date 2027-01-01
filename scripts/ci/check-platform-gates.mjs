#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PINNED_RELEASE_PUBKEYS } from '../../src/updater/ed25519-updater.mjs';
import { probePlatform } from './probe-platform.mjs';

// Construct forbidden-pattern regexes from split fragments so this gate script
// never embeds banned literals in its own source.
const FORBIDDEN_WORKFLOW_RE = new RegExp(
  [
    ['shell', ':\\s*true'].join(''),
    ['pull_request', '_target'].join(''),
    ['permissions', ':\\s*write-all'].join(''),
  ].join('|')
);

const FORBIDDEN_TEST_SKIP_RE = new RegExp(
  [
    ['\\.', 'skip\\('].join(''),
    ['\\.', 'only\\('].join(''),
    ['it\\.', 'todo\\('].join(''),
  ].join('|')
);

export class PlatformGateError extends Error {
  constructor(message, { code = 'KB_PLATFORM_GATE_FAILED', failures = [] } = {}) {
    super(message);
    this.name = 'PlatformGateError';
    this.code = code;
    this.failures = failures;
  }
}

export function checkPlatformGates(opts = {}) {
  const repoRoot = path.resolve(opts.repoRoot ?? process.cwd());
  const failures = [];

  const ciPath = path.join(repoRoot, '.github', 'workflows', 'ci.yml');
  const releasePath = path.join(repoRoot, '.github', 'workflows', 'release.yml');
  const negativeSuitePath = path.join(repoRoot, 'test', 'ci', 'cross-os-negative.test.mjs');

  if (!fs.existsSync(ciPath)) {
    failures.push('Missing .github/workflows/ci.yml');
  } else {
    const ciText = fs.readFileSync(ciPath, 'utf8');
    for (const required of ['macos-latest', 'ubuntu-latest', 'windows-latest', 'wsl2', 'node --test', 'check:zero-leak']) {
      if (!ciText.includes(required)) {
        failures.push(`ci.yml missing required token '${required}'`);
      }
    }
    if (FORBIDDEN_WORKFLOW_RE.test(ciText)) {
      failures.push('ci.yml contains a prohibited workflow directive');
    }
  }

  if (!fs.existsSync(releasePath)) {
    failures.push('Missing .github/workflows/release.yml');
  } else {
    const relText = fs.readFileSync(releasePath, 'utf8');
    for (const required of ['id-token: write', 'attestations: write', 'contents: read', 'PINNED_RELEASE_PUBKEYS', 'verifyReleaseManifest']) {
      if (!relText.includes(required)) {
        failures.push(`release.yml missing required token '${required}'`);
      }
    }
    if (!/tags:|\bv\*/.test(relText)) {
      failures.push('release.yml must trigger on v* tags');
    }
    if (FORBIDDEN_WORKFLOW_RE.test(relText)) {
      failures.push('release.yml contains a prohibited workflow directive');
    }
  }

  if (!fs.existsSync(negativeSuitePath)) {
    failures.push('Missing test/ci/cross-os-negative.test.mjs');
  } else {
    const negText = fs.readFileSync(negativeSuitePath, 'utf8');
    if (FORBIDDEN_TEST_SKIP_RE.test(negText)) {
      failures.push('cross-os-negative.test.mjs must not skip or restrict tests');
    }
  }

  const probe = probePlatform(opts.probeOpts ?? {});
  if (!probe.ok) {
    failures.push('Platform probe failed invariant checks');
  }
  if (probe.ipc.windowsPipeAcl.advapi32.library !== 'Advapi32.dll') {
    failures.push('Advapi32 probe metadata missing');
  }
  if (probe.vaultMatrix.wsl2Interop.backend !== 'wsl2-interop') {
    failures.push('wsl2-interop vault backend probe failed');
  }
  if (!Array.isArray(PINNED_RELEASE_PUBKEYS) || PINNED_RELEASE_PUBKEYS.length === 0) {
    failures.push('PINNED_RELEASE_PUBKEYS must contain at least one pinned Ed25519 key');
  }

  const result = {
    ok: failures.length === 0,
    code: failures.length === 0 ? 'OK' : 'KB_PLATFORM_GATE_FAILED',
    failures,
    probe,
  };

  if (!result.ok && opts.throwOnFailure !== false) {
    throw new PlatformGateError(
      `Platform gates failed (${failures.length}): ${failures.join('; ')}`,
      { code: 'KB_PLATFORM_GATE_FAILED', failures }
    );
  }

  return result;
}

const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const json = process.argv.includes('--json');
  try {
    const res = checkPlatformGates({ throwOnFailure: true });
    if (json) {
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    } else {
      process.stdout.write(
        `Platform gates passed (leg=${res.probe.leg}, pinnedKeys=${PINNED_RELEASE_PUBKEYS.length}, socketLimit=${res.probe.ipc.maxUnixSocketPathBytes})\n`
      );
    }
    process.exit(0);
  } catch (err) {
    process.stderr.write(`ci:gates failed [${err.code ?? 'KB_PLATFORM_GATE_FAILED'}]: ${err.message}\n`);
    process.exit(1);
  }
}
