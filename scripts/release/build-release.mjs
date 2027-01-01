#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalManifestPayload } from '../../src/updater/ed25519-updater.mjs';
import { buildReleaseBundle, collectDirectoryEntries } from '../../src/updater/release-bundle.mjs';

const HEX_SHA_RE = /^[0-9a-f]{7,40}$/i;

function resolveReleaseCommit(options = {}) {
  const explicit = typeof options.commit === 'string' ? options.commit.trim() : '';
  if (HEX_SHA_RE.test(explicit)) return explicit.toLowerCase();

  const envSha = typeof process.env.GITHUB_SHA === 'string' ? process.env.GITHUB_SHA.trim() : '';
  if (HEX_SHA_RE.test(envSha)) return envSha.toLowerCase();

  try {
    const cwd = options.sourceDir ? path.resolve(options.sourceDir) : process.cwd();
    const out = execFileSync('git', ['rev-parse', 'HEAD'], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    if (HEX_SHA_RE.test(out)) return out.toLowerCase();
  } catch {
    // Ignore missing git or non-git source directories.
  }

  return null;
}

function withBuildInfoEntry(options = {}) {
  const commit = resolveReleaseCommit(options);
  const builtAt = options.builtAt ?? options.publishedAt ?? new Date().toISOString();
  const buildInfo = {
    version: options.version,
    ...(commit ? { commit, shortCommit: commit.slice(0, 7) } : {}),
    builtAt,
  };
  const buildInfoContent = Buffer.from(`${JSON.stringify(buildInfo, null, 2)}\n`, 'utf8');

  let baseEntries;
  if (options.sourceDir !== undefined && options.files !== undefined) {
    baseEntries = undefined;
  } else if (options.sourceDir !== undefined) {
    baseEntries = collectDirectoryEntries(options.sourceDir).filter(
      (entry) => entry.path.toLowerCase() !== 'build-info.json'
    );
    baseEntries.push({ path: 'build-info.json', content: buildInfoContent });
  } else if (Array.isArray(options.files)) {
    baseEntries = options.files.filter(
      (entry) => !(entry && typeof entry.path === 'string' && entry.path.toLowerCase() === 'build-info.json')
    );
    baseEntries.push({ path: 'build-info.json', content: buildInfoContent });
  } else if (options.files && typeof options.files === 'object') {
    baseEntries = {};
    for (const [k, v] of Object.entries(options.files)) {
      if (k.toLowerCase() !== 'build-info.json') {
        baseEntries[k] = v;
      }
    }
    baseEntries['build-info.json'] = buildInfoContent;
  }

  return { buildInfo, files: baseEntries };
}

export function runBuildRelease(options = {}) {
  const outDir = path.resolve(options.outDir ?? path.join(process.cwd(), 'dist', 'release'));
  const staged = withBuildInfoEntry(options);
  const result = buildReleaseBundle({
    version: options.version,
    expiresAt: options.expiresAt,
    publishedAt: options.publishedAt,
    channel: options.channel,
    notes: options.notes,
    schemaVersion: options.schemaVersion,
    ...(staged.files !== undefined ? { files: staged.files } : { sourceDir: options.sourceDir, files: options.files }),
  });

  fs.mkdirSync(outDir, { recursive: true });

  const bundleFilename = `release-${result.manifest.version}.bundle.json`;
  const manifestFilename = `release-${result.manifest.version}.manifest.json`;
  const sha256Filename = `release-${result.manifest.version}.sha256`;

  const bundlePath = path.join(outDir, bundleFilename);
  const manifestPath = path.join(outDir, manifestFilename);
  const sha256Path = path.join(outDir, sha256Filename);

  fs.writeFileSync(bundlePath, result.bundle);
  fs.writeFileSync(
    manifestPath,
    Buffer.concat([canonicalManifestPayload(result.manifest), Buffer.from('\n', 'utf8')])
  );
  fs.writeFileSync(sha256Path, `${result.sha256}  ${bundleFilename}\n`, 'utf8');

  return {
    ok: true,
    version: result.manifest.version,
    sha256: result.sha256,
    bundleBytes: result.bundleBytes,
    fileCount: result.files.length,
    bundlePath,
    manifestPath,
    sha256Path,
    buildInfo: staged.buildInfo,
    manifest: result.manifest,
  };
}

function parseArgs(argv) {
  const args = {
    sourceDir: undefined,
    outDir: undefined,
    version: undefined,
    expiresAt: undefined,
    publishedAt: undefined,
    channel: 'stable',
    notes: undefined,
    json: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--source' && i + 1 < argv.length) {
      args.sourceDir = argv[++i];
    } else if (token === '--out' && i + 1 < argv.length) {
      args.outDir = argv[++i];
    } else if (token === '--version' && i + 1 < argv.length) {
      args.version = argv[++i];
    } else if (token === '--expires-at' && i + 1 < argv.length) {
      args.expiresAt = argv[++i];
    } else if (token === '--published-at' && i + 1 < argv.length) {
      args.publishedAt = argv[++i];
    } else if (token === '--channel' && i + 1 < argv.length) {
      args.channel = argv[++i];
    } else if (token === '--notes' && i + 1 < argv.length) {
      args.notes = argv[++i];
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
        'Usage: node scripts/release/build-release.mjs --source <dir> --out <dir> --version <semver> --expires-at <iso> [--published-at <iso>] [--channel <ch>] [--json]\n'
      );
      process.exit(0);
    }
    const output = runBuildRelease(args);
    if (args.json) {
      process.stdout.write(`${JSON.stringify(output, null, 2)}\n`);
    } else {
      process.stdout.write(
        `Built deterministic release bundle ${output.version} (${output.fileCount} files, ${output.bundleBytes} bytes, sha256=${output.sha256})\n`
      );
    }
  } catch (err) {
    process.stderr.write(`release:build failed [${err.code ?? 'ERR'}]: ${err.message}\n`);
    process.exit(1);
  }
}
