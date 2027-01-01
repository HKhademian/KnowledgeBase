#!/usr/bin/env node
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyLinks } from '../src/pack/links.mjs';

const REPO_ROOT = fileURLToPath(new URL('../', import.meta.url));
const DEFAULT_TARGET = path.join(REPO_ROOT, 'test', 'fixtures', 'prose-lint', 'clean');

function parseArgs(argv) {
  const args = {
    dirs: [],
    strict: false,
    publicOnly: false,
    dogfood: false,
    json: false,
    instance: 'default',
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--dir' && i + 1 < argv.length) {
      args.dirs.push(path.resolve(argv[i + 1]));
      i += 1;
    } else if (token.startsWith('--dir=')) {
      args.dirs.push(path.resolve(token.slice('--dir='.length)));
    } else if (token === '--strict') {
      args.strict = true;
    } else if (token === '--public-only') {
      args.publicOnly = true;
    } else if (token === '--dogfood') {
      args.dogfood = true;
    } else if (token === '--instance' && i + 1 < argv.length) {
      args.instance = argv[i + 1];
      i += 1;
    } else if (token.startsWith('--instance=')) {
      args.instance = token.slice('--instance='.length);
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

export function runLinkCheck(argv = process.argv.slice(2), env = process.env) {
  const args = parseArgs(argv);
  if (args.help) return { help: true };

  let targets = args.dirs;
  if (args.dogfood) {
    if (typeof env.KB_DOCS_PACK !== 'string' || env.KB_DOCS_PACK.trim().length === 0) {
      throw new Error('--dogfood requires KB_DOCS_PACK=<path>');
    }
    targets = [path.resolve(env.KB_DOCS_PACK)];
  } else if (targets.length === 0) {
    targets = [DEFAULT_TARGET];
  }

  const report = verifyLinks(targets, {
    strict: args.strict,
    publicOnly: args.publicOnly,
    currentInstance: args.instance,
  });

  return {
    ...report,
    targets,
    json: args.json,
  };
}

const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  try {
    const result = runLinkCheck();
    if (result.help) {
      console.log(
        'Usage: node scripts/check-links.mjs [--dir <pack>]... [--strict] [--public-only] [--instance <slug>] [--dogfood] [--json]'
      );
      process.exit(0);
    }
    if (result.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (result.ok) {
      const c = result.counts;
      console.log(
        `check-links: OK (resolved=${c.resolved} tombstoned=${c.tombstoned} unmounted=${c.unmounted} dangling=${c.dangling} unresolvable=${c.unresolvable})`
      );
    } else {
      const c = result.counts;
      console.error(
        `check-links: FAILED (resolved=${c.resolved} tombstoned=${c.tombstoned} unmounted=${c.unmounted} dangling=${c.dangling} unresolvable=${c.unresolvable})`
      );
      for (const item of result.results) {
        if (item.state === 'dangling') {
          console.error(
            `  [${item.code ?? 'dangling'}] ${item.from}:${item.line} -> ${item.to}: ${item.message ?? 'dangling reference'}`
          );
        }
      }
    }
    process.exit(result.ok ? 0 : 1);
  } catch (err) {
    console.error(`check-links: ERROR ${err.message}`);
    process.exit(1);
  }
}
