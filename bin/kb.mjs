#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { resolveKbHome } from '../src/core/constants.mjs';
import { readReleasePointer, verifyReleaseDirContainment } from '../src/updater/release-pointer.mjs';

const BUNDLED_MAIN = fileURLToPath(new URL('../src/cli/main.mjs', import.meta.url));
const MAIN_RELATIVE_SEGMENTS = Object.freeze(['src', 'cli', 'main.mjs']);

function extractHomeOverride(argv) {
  let home = null;
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--') break;
    if (token === '--home') {
      if (argv[i + 1] === undefined) return null;
      home = argv[i + 1];
      i += 1;
      continue;
    }
    if (token.startsWith('--home=')) {
      home = token.slice('--home='.length);
      continue;
    }
    if (token === '--tmp-root') {
      if (argv[i + 1] === undefined) return null;
      i += 1;
      continue;
    }
    if (token.startsWith('--tmp-root=')) {
      continue;
    }
    if (
      token === '--json' ||
      token === '--quiet' ||
      token === '--help' ||
      token === '-h' ||
      token === '--version' ||
      token === '-V'
    ) {
      continue;
    }
    // Stop at the first positional subcommand token or unknown option.
    break;
  }
  return home;
}

/**
 * Resolves the activated release's `src/cli/main.mjs` fail-closed. Every condition below must hold,
 * otherwise the launcher falls back to the bundled CLI:
 *  - `current-release.json` is a valid, non-symlink regular pointer file
 *  - `releaseDir` is contained in `<kbHome>/releases/<version>/` with zero symlinks in the tree
 *  - `src/cli/main.mjs` exists strictly inside the verified release directory as regular files
 */
function resolveActivatedMain(kbHome) {
  let pointer;
  try {
    pointer = readReleasePointer({ home: kbHome, allowMissing: true });
  } catch {
    return null;
  }
  if (!pointer || typeof pointer.releaseDir !== 'string') return null;

  const releaseDir = path.isAbsolute(pointer.releaseDir)
    ? pointer.releaseDir
    : path.resolve(kbHome, pointer.releaseDir);

  let verified;
  try {
    verified = verifyReleaseDirContainment(path.resolve(releaseDir), pointer.version, { home: kbHome });
  } catch {
    return null;
  }

  const releaseRoot = verified.resolvedReleaseDir;
  let cursor = releaseRoot;
  for (const segment of MAIN_RELATIVE_SEGMENTS) {
    cursor = path.join(cursor, segment);
    let stat;
    try {
      stat = fs.lstatSync(cursor);
    } catch {
      return null;
    }
    if (stat.isSymbolicLink()) return null;
    if (segment === 'main.mjs') {
      if (!stat.isFile()) return null;
    } else if (!stat.isDirectory()) {
      return null;
    }
  }

  try {
    const realRoot = fs.realpathSync(releaseRoot);
    const realMain = fs.realpathSync(cursor);
    if (realMain !== path.join(realRoot, ...MAIN_RELATIVE_SEGMENTS)) return null;
  } catch {
    return null;
  }
  return cursor;
}

function parseSimpleVersionArgs(argv) {
  let wantsVersion = false;
  let json = false;
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--') break;
    if (token === '--version' || token === '-V') {
      wantsVersion = true;
      continue;
    }
    if (token === '--json') {
      json = true;
      continue;
    }
    if (token === '--quiet') {
      continue;
    }
    if (token === '--home' || token === '--tmp-root') {
      if (argv[i + 1] === undefined) return null;
      i += 1;
      continue;
    }
    if (token.startsWith('--home=') || token.startsWith('--tmp-root=')) {
      continue;
    }
    return null;
  }
  return wantsVersion ? { json } : null;
}

async function runBundledVersion(versionReq, log) {
  const { formatVersionString, resolveBuildInfo } = await import('../src/core/version.mjs');
  log({ event: 'launcher.route', target: 'bundled' });
  if (versionReq.json) {
    const info = resolveBuildInfo();
    process.stdout.write(
      `${JSON.stringify(
        {
          version: info.version,
          commit: info.commit,
          shortCommit: info.shortCommit,
        },
        null,
        2
      )}\n`
    );
  } else {
    process.stdout.write(`${formatVersionString()}\n`);
  }
  return 0;
}

async function loadMain(activated, log) {
  const mainPath = activated ?? BUNDLED_MAIN;
  const mod = await import(pathToFileURL(mainPath).href);
  if (typeof mod.runCli !== 'function') {
    throw new Error(`CLI entry ${mainPath} does not export runCli()`);
  }
  log({ event: 'launcher.route', target: activated ? 'release' : 'bundled' });
  return mod.runCli;
}

function writeFatal(err) {
  const message = String(err?.message ?? err);
  process.stderr.write(`kb: fatal: ${message}\n`);
}

async function main() {
  const argv = process.argv.slice(2);
  const kbHome = resolveKbHome({ home: extractHomeOverride(argv), env: process.env });
  const log = (entry) => {
    if (process.env.KB_LAUNCHER_DEBUG === '1') process.stderr.write(`${JSON.stringify(entry)}\n`);
  };

  let exitCode;
  try {
    const activated = resolveActivatedMain(kbHome);
    const versionReq = !activated ? parseSimpleVersionArgs(argv) : null;
    if (versionReq) {
      exitCode = await runBundledVersion(versionReq, log);
    } else {
      const runCli = await loadMain(activated, log);
      exitCode = await runCli(argv);
    }
  } catch (err) {
    writeFatal(err);
    exitCode = 1;
  }
  process.exitCode = Number.isInteger(exitCode) ? exitCode : exitCode ? 1 : 0;
}

process.on('unhandledRejection', (reason) => {
  writeFatal(reason instanceof Error ? reason : new Error(String(reason)));
  process.exitCode = 1;
});

await main();
