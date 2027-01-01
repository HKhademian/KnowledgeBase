#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SUPPORTED_MATRIX_LEGS, detectMatrixLeg } from './probe-platform.mjs';

export const MATRIX_LEGS = SUPPORTED_MATRIX_LEGS;

export function buildMatrixSteps(opts = {}) {
  const leg = detectMatrixLeg(opts);
  const nodeBin = opts.nodeBin ?? process.execPath;
  const viaWsl = opts.viaWsl === true && leg === 'wsl2';

  const rawSteps = [
    {
      id: 'probe-platform',
      command: viaWsl ? 'wsl.exe' : nodeBin,
      args: viaWsl
        ? ['--', 'node', 'scripts/ci/probe-platform.mjs', '--leg', 'wsl2']
        : ['scripts/ci/probe-platform.mjs', '--leg', leg],
    },
    {
      id: 'node-test',
      command: viaWsl ? 'wsl.exe' : nodeBin,
      args: viaWsl
        ? ['--', 'node', '--test', ...(opts.testFiles ?? [])]
        : ['--test', ...(opts.testFiles ?? [])],
    },
    {
      id: 'check-zero-leak',
      command: viaWsl ? 'wsl.exe' : nodeBin,
      args: viaWsl
        ? ['--', 'node', 'scripts/check-zero-leak.mjs']
        : ['scripts/check-zero-leak.mjs'],
    },
    {
      id: 'check-collisions',
      command: viaWsl ? 'wsl.exe' : nodeBin,
      args: viaWsl
        ? ['--', 'node', 'scripts/check-collisions.mjs']
        : ['scripts/check-collisions.mjs'],
    },
    {
      id: 'check-prose-in-json',
      command: viaWsl ? 'wsl.exe' : nodeBin,
      args: viaWsl
        ? ['--', 'node', 'scripts/check-prose-in-json.mjs']
        : ['scripts/check-prose-in-json.mjs'],
    },
    {
      id: 'check-platform-gates',
      command: viaWsl ? 'wsl.exe' : nodeBin,
      args: viaWsl
        ? ['--', 'node', 'scripts/ci/check-platform-gates.mjs']
        : ['scripts/ci/check-platform-gates.mjs'],
    },
  ];

  return {
    leg,
    steps: rawSteps.map((step) => ({
      ...step,
      options: {
        cwd: opts.cwd ?? process.cwd(),
        env: opts.env ?? process.env,
        encoding: 'utf8',
        shell: false,
        windowsHide: true,
        stdio: opts.stdio ?? 'inherit',
      },
    })),
  };
}

export function runMatrix(opts = {}) {
  const { leg, steps } = buildMatrixSteps(opts);
  const dryRun = opts.dryRun === true;
  const runner = typeof opts.spawnSync === 'function' ? opts.spawnSync : spawnSync;
  const results = [];

  for (const step of steps) {
    if (dryRun) {
      results.push({
        id: step.id,
        command: step.command,
        args: step.args,
        shell: step.options.shell,
        windowsHide: step.options.windowsHide,
        status: 0,
        skipped: false,
        dryRun: true,
      });
      continue;
    }

    const res = runner(step.command, step.args, step.options);
    const status = typeof res.status === 'number' ? res.status : 1;
    results.push({
      id: step.id,
      command: step.command,
      args: step.args,
      shell: step.options.shell,
      windowsHide: step.options.windowsHide,
      status,
      error: res.error ? res.error.message : null,
      dryRun: false,
    });
    if (status !== 0) {
      return {
        ok: false,
        leg,
        dryRun,
        failedStep: step.id,
        steps: results,
      };
    }
  }

  return {
    ok: true,
    leg,
    dryRun,
    failedStep: null,
    steps: results,
  };
}

function parseArgs(argv) {
  const args = { leg: 'auto', dryRun: false, viaWsl: false, json: false, help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--leg' && i + 1 < argv.length) {
      args.leg = argv[++i];
    } else if (token === '--dry-run') {
      args.dryRun = true;
    } else if (token === '--via-wsl') {
      args.viaWsl = true;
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
        'Usage: node scripts/ci/run-matrix.mjs [--leg macos|linux|windows|wsl2|auto] [--via-wsl] [--dry-run] [--json]\n'
      );
      process.exit(0);
    }
    const result = runMatrix({
      leg: args.leg,
      dryRun: args.dryRun,
      viaWsl: args.viaWsl,
      stdio: args.json ? 'pipe' : 'inherit',
    });
    if (args.json || args.dryRun) {
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    }
    process.exit(result.ok ? 0 : 1);
  } catch (err) {
    process.stderr.write(`ci:matrix failed: ${err.message}\n`);
    process.exit(1);
  }
}
