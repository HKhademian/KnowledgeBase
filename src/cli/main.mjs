import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DAEMON_MAX_OLD_SPACE_MB,
  E_ALREADY_RUNNING,
  daemonPaths,
  parseIdleTimeout,
  resolveKbHome,
  validateInstanceName,
} from '../core/constants.mjs';

let _childProcess;
let _jsonl;
let _version;
let _caTrust;
let _applyManifest;
let _manifest;
let _mcpWriters;
let _templates;
let _registries;
let _daemonClient;
let _daemonRegistry;
let _staticDriver;
let _doctorRunner;
let _doctorFix;
let _catalogPoller;
let _ed25519Updater;
let _releasePointer;
let _stdioServer;
let _mcpTools;
let _tokenWall;
let _mcpRuntime;
let _cursor;
let _catalog;
let _indexer;
let _links;
let _mirrorGuard;
let _romManifest;
let _romRun;

const loadChildProcess = () => (_childProcess ??= import('node:child_process'));
const loadJsonl = () => (_jsonl ??= import('../core/jsonl.mjs'));
const loadVersion = () => (_version ??= import('../core/version.mjs'));
const loadCaTrust = () => (_caTrust ??= import('../bootstrap/ca-trust.mjs'));
const loadApplyManifest = () => (_applyManifest ??= import('../bootstrap/apply-manifest.mjs'));
const loadManifest = () => (_manifest ??= import('../bootstrap/manifest.mjs'));
const loadMcpWriters = () => (_mcpWriters ??= import('../bootstrap/mcp-writers.mjs'));
const loadTemplates = () => (_templates ??= import('../bootstrap/templates.mjs'));
const loadRegistries = () => (_registries ??= import('../config/registries.mjs'));
const loadDaemonClient = () => (_daemonClient ??= import('../daemon/client.mjs'));
const loadDaemonRegistry = () => (_daemonRegistry ??= import('../daemon/registry.mjs'));
const loadStaticDriver = () => (_staticDriver ??= import('../drivers/static-driver.mjs'));
const loadDoctorRunner = () => (_doctorRunner ??= import('../doctor/runner.mjs'));
const loadDoctorFix = () => (_doctorFix ??= import('../doctor/fix.mjs'));
const loadCatalogPoller = () => (_catalogPoller ??= import('../updater/catalog-poller.mjs'));
const loadEd25519Updater = () => (_ed25519Updater ??= import('../updater/ed25519-updater.mjs'));
const loadReleasePointer = () => (_releasePointer ??= import('../updater/release-pointer.mjs'));
const loadStdioServer = () => (_stdioServer ??= import('../mcp/stdio-server.mjs'));
const loadMcpTools = () => (_mcpTools ??= import('../mcp/tools.mjs'));
const loadTokenWall = () => (_tokenWall ??= import('../mcp/token-wall.mjs'));
const loadMcpRuntime = () => (_mcpRuntime ??= import('../mcp/runtime.mjs'));
const loadCursor = () => (_cursor ??= import('../pack/cursor.mjs'));
const loadCatalog = () => (_catalog ??= import('../pack/catalog.mjs'));
const loadIndexer = () => (_indexer ??= import('../pack/indexer.mjs'));
const loadLinks = () => (_links ??= import('../pack/links.mjs'));
const loadMirrorGuard = () => (_mirrorGuard ??= import('../security/mirror-guard.mjs'));
const loadRomManifestModule = () => (_romManifest ??= import('../rom/manifest.mjs'));
const loadRomRun = () => (_romRun ??= import('../rom/run.mjs'));

async function ensureWall(ctx) {
  if (!ctx.wall) {
    const { FileTokenStore, TokenWall } = await loadTokenWall();
    ctx.wall = new TokenWall({
      store: new FileTokenStore({ dir: path.join(ctx.kbHome, 'cache', 'mutation-tokens') }),
    });
  }
  return ctx.wall;
}

async function ensureFactory(ctx) {
  if (!ctx.factory) {
    const [wall, { createDriverFactory }] = await Promise.all([
      ensureWall(ctx),
      loadMcpRuntime(),
    ]);
    ctx.factory = createDriverFactory({
      home: ctx.kbHome,
      env: ctx.env,
      tmpRoot: ctx.tmpRoot,
      wall,
      instance: ctx.instance,
    });
  }
  return ctx.factory;
}

async function ensureDispatcher(ctx) {
  if (!ctx.dispatcher) {
    const [wall, { createCoreToolDispatcher }] = await Promise.all([
      ensureWall(ctx),
      loadMcpTools(),
    ]);
    ctx.dispatcher = createCoreToolDispatcher({
      home: ctx.kbHome,
      env: ctx.env,
      tmpRoot: ctx.tmpRoot,
      wall,
      instance: ctx.instance,
      log: () => {},
    });
  }
  return ctx.dispatcher;
}

export const USAGE_EXIT = 2;
export const ERROR_EXIT = 1;

const KB_BIN = fileURLToPath(new URL('../../bin/kb.mjs', import.meta.url));
const DAEMON_WORKER = fileURLToPath(new URL('./daemon-worker.mjs', import.meta.url));
const MAX_BODY_BYTES = 1024 * 1024;
const TRUST_NAMES = ['official', 'team', 'project', 'personal', 'local'];
const BACKENDS = ['static', 'dynamic', 'git'];
const TRANSPORTS = ['static-http', 'static-fs', 'rest-api', 'git-local', 'git-remote'];

export class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UsageError';
    this.code = 'KB_USAGE';
  }
}

export const HELP = `kb — KnowledgeBase (KB) microkernel CLI

Usage: kb [global options] <command> [arguments]

Global options:
  --home <dir>       KB home directory (precedence: --home > KB_HOME > ~/.kb)
  --instance <name>  KB daemon instance slug (default: default)
  --tmp-root <dir>   Root directory for the kb-daemon runtime socket (isolation)
  --json             Emit machine-readable JSON on stdout
  --quiet            Suppress human-readable output
  --help, -h         Show this help
  --version          Show the kb version

Commands:
  catalog list [--pack <dir> | --source <id>] [--limit <n>]
  catalog brief [--pack <dir> | --source <id>] [--json]
  catalog facets --pack <id> [--json]
  catalog init <dir> [--id <id>] [--title <t>] [--trust <trust>]
  catalog add-edge <dir> --uri <uri> --trust <trust> [--pack-id <id>] [--label <text>]
  catalog remove-edge <dir> --uri <uri>
  catalog validate <dir> [--json]
  catalog diff <dirA> <dirB> [--json]
  catalog stats <dir> [--json]
  catalog tree <dir> [--json]
  catalog context --budget <tokens> [--source <id>] [--json]
      Catalog lifecycle, listing, one-line pack briefs, facet counts, and budgeted context fill.
  source list
  source init <id> --dir <dir> [--pack-id <id>] [--title <title>]
  source add <id> --backend <b> --transport <t> --uri <uri> --trust <trust> --mode <ro|rw>
             [--pack-id <id>] [--auth-ref <ref>] [--tag <tag>]... [--pin <ref>] [--label <text>]
             [--enabled | --disabled] [--timeout-ms <n>] [--dry-run | --dry-run-token <token>]
  source update <id> [--label <text>] [--tag <tag>]... [--timeout-ms <n>]
                [--pin <ref> | --clear-pin] [--enabled | --disabled] [--dry-run | --dry-run-token <token>]
  source doctor <id> [--json]
  source remove <id> [--dry-run | --dry-run-token <token>]
  source pin <id> <ref> | source pin <id> --clear
  source toggle <id> <on|off>
  cache prune [--dry-run] [--json]
  pack lint [--dir <pack> | --source <id>] [--strict] [--public-only] [--instance <name>] [--json]
  index rebuild [--dir <pack> | --source <id>] [--json]
  entry search <query> [--source <id>] [--category <c>] [--tag <t>]... [--phrase <p>]
             [--sort-by <key>] [--updated-after <ts>] [--updated-before <ts>]
             [--fields <f1,f2>] [--limit <n>] [--offset <n>] [--cursor <c>]
  entry read <entryId> --source <id> [--raw] [--outline] [--section <slug>]
             [--line-range <a:b>] [--max-bytes <n>] [--cursor <c>]
  entry save --source <id> --entry-id <id> --title <t> --category <c> (--file <path> | --body <text>)
             [--tag <t>]... [--phrase <p>]... [--status <s>] [--path <rel>]
             [--branch <b>] [--if-sha256 <hex> | --if-absent] [--dry-run | --dry-run-token <token>]
  entry remove <entryId> --source <id> [--reason <r>] [--replaced-by <id>] [--target-trust <t>]
             [--branch <b>] [--dry-run | --dry-run-token <token>]
  sync [--source <id>]
  stats --cost [--json]
  bootstrap [mcp] [--pointer <pack-or-url>] [--dir <dir>] [--docs-pack <dir>]
             [--host <format>] [--config <path>] [--ca <path>]
             [--instance <name>] [--server-name <id>]
  doctor [--dir <dir>] [--fix] [--instance <name> | --all]
  update status | update --check [--source <id>]
  update --apply --manifest <path> --signature <path> --bundle <path>
  instance bind <name> [--dir <path>] [--idle-timeout <dur>]
  instance unbind [--dir <path>]
  instance bindings [--json]
  daemon list [--json] | daemon prune [--json]
  daemon start [--instance <name>] [--idle-timeout <dur>] [--foreground]
  daemon status [--instance <name>] [--json]
  daemon stop [--instance <name> | --all] [--force]
  daemon unlock <authRef> [--stdin] | daemon lock [--ref <authRef>]
  rom list [--json] | rom validate <dir> [--json] | rom run <romId> [-- <args...>]
  mcp [--instance <name>] [--structured-json]
      Run the local stdio MCP server (JSON-RPC on stdout, diagnostics on stderr).

Remote mutations (static-http, rest-api, git-remote) are guarded by a 2-step wall: run the
command once with --dry-run to obtain a single-use dryRunToken, then re-run the identical
command with --dry-run-token <token>.
`;

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function requireValue(value, label) {
  if (typeof value === 'string' && value.trim().length > 0) return value;
  throw new UsageError(`${label} is required`);
}

function oneOf(value, allowed, label) {
  if (!allowed.includes(value)) {
    throw new UsageError(`${label} must be one of: ${allowed.join(', ')}`);
  }
  return value;
}

function parseInteger(value, label, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new UsageError(`${label} expects an integer between ${min} and ${max}`);
  }
  return n;
}

function parseOnOff(value) {
  const norm = String(value).toLowerCase();
  if (['on', 'true', 'enable', 'enabled'].includes(norm)) return true;
  if (['off', 'false', 'disable', 'disabled'].includes(norm)) return false;
  throw new UsageError(`Expected on|off (received '${value}')`);
}

/**
 * Minimal argv parser. `--flag`, `--flag=value`, `--flag value`, `--` terminator; unknown flags
 * are usage errors; positional names are bound in order.
 */
export function createArgParser(spec) {
  const boolean = new Set(spec.boolean ?? []);
  const string = new Set(spec.string ?? []);
  const multi = new Set(spec.multi ?? []);
  const positional = spec.positional ?? [];
  const minPositional = spec.minPositional ?? positional.length;

  return function parse(argv) {
    const out = { _: [] };
    for (let i = 0; i < argv.length; i += 1) {
      const token = argv[i];
      if (token === '--') {
        out._.push(...argv.slice(i + 1));
        break;
      }
      if (token.startsWith('--')) {
        const eq = token.indexOf('=');
        const name = eq === -1 ? token.slice(2) : token.slice(2, eq);
        const inline = eq === -1 ? undefined : token.slice(eq + 1);
        if (boolean.has(name)) {
          if (inline !== undefined) {
            if (inline !== 'true' && inline !== 'false') throw new UsageError(`--${name} expects true|false`);
            out[name] = inline === 'true';
          } else if (argv[i + 1] === 'true' || argv[i + 1] === 'false') {
            out[name] = argv[i + 1] === 'true';
            i += 1;
          } else {
            out[name] = true;
          }
        } else if (string.has(name) || multi.has(name)) {
          const value = inline ?? argv[i + 1];
          if (value === undefined || (inline === undefined && value.startsWith('--'))) {
            throw new UsageError(`--${name} expects a value`);
          }
          if (inline === undefined) i += 1;
          if (multi.has(name)) {
            out[name] = Array.isArray(out[name]) ? [...out[name], value] : [value];
          } else {
            out[name] = value;
          }
        } else {
          throw new UsageError(`Unknown option '--${name}'`);
        }
        continue;
      }
      if (token.startsWith('-') && token.length > 1) {
        throw new UsageError(`Unknown option '${token}'`);
      }
      out._.push(token);
    }
    for (let idx = 0; idx < positional.length; idx += 1) {
      if (out._[idx] === undefined) {
        if (idx < minPositional) throw new UsageError(`Missing <${positional[idx]}>`);
        break;
      }
      out[positional[idx]] = out._[idx];
    }
    if (out._.length > positional.length && spec.allowExtraPositional !== true) {
      throw new UsageError(`Unexpected argument '${out._[positional.length]}'`);
    }
    return out;
  };
}

function splitGlobal(argv) {
  const global = {};
  let i = 0;
  for (; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--') {
      i += 1;
      break;
    }
    if (token === '--home') {
      const value = argv[i + 1];
      if (value === undefined) throw new UsageError('--home expects a value');
      global.home = value;
      i += 1;
      continue;
    }
    if (token.startsWith('--home=')) {
      global.home = token.slice('--home='.length);
      continue;
    }
    if (token === '--tmp-root') {
      const value = argv[i + 1];
      if (value === undefined) throw new UsageError('--tmp-root expects a value');
      global.tmpRoot = value;
      i += 1;
      continue;
    }
    if (token.startsWith('--tmp-root=')) {
      global.tmpRoot = token.slice('--tmp-root='.length);
      continue;
    }
    if (token === '--instance') {
      const value = argv[i + 1];
      if (value === undefined) throw new UsageError('--instance expects a value');
      global.instance = value;
      i += 1;
      continue;
    }
    if (token.startsWith('--instance=')) {
      global.instance = token.slice('--instance='.length);
      continue;
    }
    if (token === '--json') {
      global.json = true;
      continue;
    }
    if (token === '--quiet') {
      global.quiet = true;
      continue;
    }
    if (token === '--help' || token === '-h') {
      global.help = true;
      continue;
    }
    if (token === '--version' || token === '-V') {
      global.version = true;
      continue;
    }
    // Stop at the first positional subcommand token or unknown option.
    break;
  }
  return { global, rest: argv.slice(i) };
}

function extractSubInstanceOption(argv) {
  let instance;
  const filtered = [];
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--') {
      filtered.push(...argv.slice(i));
      break;
    }
    if (token === '--instance') {
      const value = argv[i + 1];
      if (value === undefined) throw new UsageError('--instance expects a value');
      instance = value;
      i += 1;
      continue;
    }
    if (token.startsWith('--instance=')) {
      instance = token.slice('--instance='.length);
      continue;
    }
    filtered.push(token);
  }
  return { instance, argv: filtered };
}

function parseSubArgs(ctx, spec, argv) {
  const parser = createArgParser({
    ...spec,
    boolean: [...new Set([...(spec.boolean ?? []), 'json', 'quiet'])],
  });
  const args = parser(argv);
  if (args.json === true) ctx.json = true;
  if (args.quiet === true) ctx.quiet = true;
  return args;
}

function dryRunFlags(args) {
  const out = {};
  if (args['dry-run'] === true) out.dryRun = true;
  if (args['dry-run-token'] !== undefined) {
    if (out.dryRun) throw new UsageError('--dry-run and --dry-run-token are mutually exclusive');
    out.dryRunToken = args['dry-run-token'];
  }
  return out;
}

function formatValue(value) {
  if (typeof value === 'string') return value;
  return JSON.stringify(value);
}

function mutationLines(envelope) {
  const lines = [];
  if (envelope.dryRun) {
    lines.push(`Dry-run preview for ${envelope.operation} — nothing was executed.`);
    lines.push(`  dryRunToken: ${envelope.dryRunToken}`);
    lines.push(`  expiresAt:   ${new Date(envelope.expiresAt).toISOString()}`);
    if (isPlainObject(envelope.preview)) {
      for (const [key, value] of Object.entries(envelope.preview)) {
        if (key === 'effects') continue;
        lines.push(`  ${key}: ${formatValue(value)}`);
      }
      for (const effect of envelope.preview.effects ?? []) lines.push(`  - ${effect}`);
    }
    lines.push('  Confirm by re-running the identical command with:');
    lines.push(`    --dry-run-token ${envelope.dryRunToken}`);
    return lines;
  }
  lines.push(`${envelope.operation} ${envelope.confirmed ? 'confirmed and completed' : 'completed'}.`);
  for (const [key, value] of Object.entries(envelope.result ?? {})) {
    if (value === null || value === undefined) continue;
    lines.push(`  ${key}: ${formatValue(value)}`);
  }
  return lines;
}

function stripBody(entry) {
  const out = {};
  for (const key of Object.keys(entry)) {
    if (key !== 'bodyMd') out[key] = entry[key];
  }
  return out;
}

async function emitJsonWithEnvelope(ctx, payload, extraMeta = {}) {
  const { buildEnvelopeMeta, envelopeMetaOf } = await loadMcpTools();
  const meta = envelopeMetaOf(payload) ?? extraMeta;
  const envelope = buildEnvelopeMeta(JSON.stringify(payload), meta);
  ctx.printJson({ ...payload, _meta: envelope });
}

function budgetRequiredError() {
  const err = new Error('--budget is required for context fill');
  err.code = 'KB_BUDGET_REQUIRED';
  return err;
}

async function collectCatalogBriefRows(ctx, args) {
  const rows = [];
  const pushUnmounted = (packId, trust = 'local') => {
    rows.push({
      packId,
      title: `${packId} (unmounted)`,
      trust,
      entryCount: 0,
      mounted: false,
    });
  };
  if (args.pack !== undefined) {
    try {
      const [{ validateLocalDirectory }, { createStaticDriver }] = await Promise.all([
        loadMcpRuntime(),
        loadStaticDriver(),
      ]);
      const dir = validateLocalDirectory(args.pack, { label: '--pack directory' });
      const driver = createStaticDriver({
        id: 'pack',
        backend: 'static',
        transport: 'static-fs',
        uri: dir.realPath,
        trust: 'local',
        mode: 'ro',
        enabled: true,
      });
      const [head, manifest] = await Promise.all([driver.getHead(), driver.getManifest()]);
      rows.push({
        packId: manifest.packId,
        title: manifest.title,
        trust: head.trust,
        entryCount: manifest.entryCount,
        mounted: true,
      });
    } catch {
      pushUnmounted(path.basename(String(args.pack)));
    }
    return rows;
  }
  const [{ readSources }, factory] = await Promise.all([loadRegistries(), ensureFactory(ctx)]);
  const sources = readSources(ctx.homeOpts);
  const selected =
    typeof args.source === 'string' ? sources.filter((s) => s.id === args.source) : sources;
  for (const source of selected) {
    try {
      const driver = factory.get(source);
      const [head, manifest] = await Promise.all([driver.getHead(), driver.getManifest()]);
      rows.push({
        packId: manifest.packId,
        title: manifest.title,
        trust: head.trust,
        entryCount: manifest.entryCount,
        mounted: true,
      });
    } catch {
      pushUnmounted(source.packId ?? source.id, source.trust ?? 'local');
    }
  }
  return rows;
}

async function cmdCatalogBrief(ctx, argv) {
  const args = parseSubArgs(ctx, { string: ['pack', 'source'] }, argv);
  const rows = await collectCatalogBriefRows(ctx, args);
  const totalMatches = rows.length;
  let truncated = false;
  while (rows.length > 1 && Buffer.byteLength(JSON.stringify({ packs: rows }), 'utf8') > 4096) {
    rows.pop();
    truncated = true;
  }
  const payload = { packs: rows };
  if (ctx.json) {
    await emitJsonWithEnvelope(ctx, payload, {
      truncated,
      truncatedBy: truncated ? 'maxBytes' : null,
      totalMatches,
    });
  } else if (!ctx.quiet) {
    for (const row of rows) {
      ctx.print(`${row.packId}  ${row.title}  trust=${row.trust}  entries=${row.entryCount}`);
    }
  }
  return 0;
}

async function cmdCatalogFacets(ctx, argv) {
  const args = parseSubArgs(ctx, { string: ['pack'] }, argv);
  const packRef = requireValue(args.pack, '--pack');
  let driver = null;
  const { readSources } = await loadRegistries();
  const sources = readSources(ctx.homeOpts);
  const source = sources.find((s) => s.id === packRef || s.packId === packRef);
  if (source) {
    const factory = await ensureFactory(ctx);
    driver = factory.get(source);
  } else {
    const [{ validateLocalDirectory }, { createStaticDriver }] = await Promise.all([
      loadMcpRuntime(),
      loadStaticDriver(),
    ]);
    const dir = validateLocalDirectory(packRef, { label: '--pack directory' });
    driver = createStaticDriver({
      id: 'pack',
      backend: 'static',
      transport: 'static-fs',
      uri: dir.realPath,
      trust: 'local',
      mode: 'ro',
      enabled: true,
    });
  }
  const [manifest, result] = await Promise.all([
    driver.getManifest(),
    driver.query({ limit: null, offset: 0, sortBy: 'id', sortOrder: 'asc' }),
  ]);
  const countMap = (values) => {
    const out = {};
    for (const value of values) {
      if (typeof value !== 'string' || value.length === 0) continue;
      out[value] = (out[value] ?? 0) + 1;
    }
    return out;
  };
  const entries = result.entries.map((entry) => ({ ...entry, trust: entry.trust ?? entry.effectiveTrust }));
  const payload = {
    packId: manifest.packId,
    facets: {
      category: countMap(entries.map((e) => e.category)),
      tag: countMap(entries.flatMap((e) => (Array.isArray(e.tags) ? e.tags : []))),
      trust: countMap(entries.map((e) => e.trust)),
      status: countMap(entries.map((e) => e.status ?? 'active')),
    },
  };
  let truncated = false;
  while (Buffer.byteLength(JSON.stringify(payload), 'utf8') > 4096) {
    const kinds = ['tag', 'category', 'trust', 'status'];
    let removed = false;
    for (const kind of kinds) {
      const keys = Object.keys(payload.facets[kind]);
      if (keys.length > 1) {
        const last = keys.sort().pop();
        delete payload.facets[kind][last];
        removed = true;
        break;
      }
    }
    if (!removed) break;
    truncated = true;
  }
  if (ctx.json) {
    await emitJsonWithEnvelope(ctx, payload, { truncated, truncatedBy: truncated ? 'maxBytes' : null });
  } else if (!ctx.quiet) {
    ctx.print(`facets for ${payload.packId}`);
    for (const [kind, counts] of Object.entries(payload.facets)) {
      ctx.print(`  ${kind}: ${JSON.stringify(counts)}`);
    }
  }
  return 0;
}

async function cmdCatalogContext(ctx, argv) {
  const args = parseSubArgs(ctx, { string: ['budget', 'source'] }, argv);
  if (args.budget === undefined) throw budgetRequiredError();
  const budget = parseInteger(args.budget, '--budget', { min: 1, max: 200000 });
  const toolArgs = { budget };
  if (args.source !== undefined) toolArgs.sourceId = args.source;
  const dispatcher = await ensureDispatcher(ctx);
  const result = await dispatcher.dispatch('kb_context', toolArgs);
  if (ctx.json) {
    await emitJsonWithEnvelope(ctx, result);
  } else if (!ctx.quiet) {
    ctx.print(`context budget=${budget} packs=${result.packs.length} items=${result.items.length}`);
    for (const packRow of result.packs) {
      ctx.print(`${packRow.packId}  ${packRow.title}  trust=${packRow.trust}  entries=${packRow.entryCount}`);
    }
    for (const item of result.items) ctx.print(`${item.id}  ${item.title}`);
  }
  return 0;
}

async function cmdCatalogList(ctx, argv) {
  const args = parseSubArgs(
    ctx,
    {
      string: ['pack', 'source', 'limit'],
    },
    argv
  );
  const limit = args.limit !== undefined ? parseInteger(args.limit, '--limit', { min: 0, max: 100000 }) : undefined;
  const query = limit !== undefined ? { limit } : {};
  const packs = [];
  const errors = [];

  if (args.pack !== undefined) {
    const [{ validateLocalDirectory }, { createStaticDriver }] = await Promise.all([
      loadMcpRuntime(),
      loadStaticDriver(),
    ]);
    const dir = validateLocalDirectory(args.pack, { label: '--pack directory' });
    const driver = createStaticDriver({
      id: 'pack',
      backend: 'static',
      transport: 'static-fs',
      uri: dir.realPath,
      trust: 'local',
      mode: 'ro',
      enabled: true,
    });
    try {
      const [head, manifest, result] = await Promise.all([driver.getHead(), driver.getManifest(), driver.query(query)]);
      packs.push({
        sourceId: manifest.packId,
        packId: manifest.packId,
        title: manifest.title,
        trust: head.trust,
        effectiveTrust: head.trust,
        entryCount: manifest.entryCount,
        activeSha: head.activeSha,
        updatedAt: head.updatedAt,
        version: manifest.version,
        backend: 'static',
        transport: 'static-fs',
        uri: dir.realPath,
        entries: result.entries.map(stripBody),
      });
    } catch (err) {
      errors.push({ sourceId: 'pack', code: err?.code ?? 'KB_CATALOG_ERROR', message: String(err?.message ?? err) });
    }
  } else {
    const [{ readSources }, factory] = await Promise.all([loadRegistries(), ensureFactory(ctx)]);
    const sources = readSources(ctx.homeOpts);
    const selected =
      typeof args.source === 'string' ? sources.filter((s) => s.id === args.source) : sources.filter((s) => s.enabled !== false);
    if (typeof args.source === 'string' && selected.length === 0) {
      const err = new Error(`Source '${args.source}' is not registered in sources.jsonl`);
      err.code = 'KB_SOURCE_NOT_FOUND';
      throw err;
    }
    for (const source of selected) {
      try {
        const driver = factory.get(source);
        const [head, manifest, result] = await Promise.all([driver.getHead(), driver.getManifest(), driver.query(query)]);
        packs.push({
          sourceId: source.id,
          packId: manifest.packId,
          title: manifest.title,
          trust: head.trust,
          effectiveTrust: head.trust,
          entryCount: manifest.entryCount,
          activeSha: head.activeSha,
          updatedAt: head.updatedAt,
          version: manifest.version,
          backend: source.backend,
          transport: source.transport,
          mode: source.mode,
          uri: source.uri,
          pinnedRef: source.pinnedRef ?? null,
          entries: result.entries.map(stripBody),
        });
      } catch (err) {
        errors.push({ sourceId: source.id, code: err?.code ?? 'KB_CATALOG_ERROR', message: String(err?.message ?? err) });
      }
    }
  }
  const result = { kbHome: ctx.kbHome, packs, errors };
  if (ctx.json) {
    await emitJsonWithEnvelope(ctx, result, { truncated: false, truncatedBy: null, totalMatches: packs.length });
  } else if (!ctx.quiet) {
    ctx.print(`${packs.length} pack(s)`);
    for (const pack of packs) {
      ctx.print(`${pack.packId}  trust=${pack.trust}  entries=${pack.entryCount}  ${pack.backend}/${pack.transport}  ${pack.title}`);
    }
    for (const err of errors) ctx.print(`error ${err.sourceId}: ${err.code} ${err.message}`);
  }
  return packs.length === 0 && errors.length > 0 ? ERROR_EXIT : 0;
}

async function cmdSource(ctx, argv) {
  const sub = argv[0];
  const rest = argv.slice(1);
  if (sub === 'list') {
    const args = parseSubArgs(ctx, { string: ['profile'], boolean: ['enabled-only'] }, rest);
    const toolArgs = {};
    if (args.profile !== undefined) toolArgs.profile = args.profile;
    if (args['enabled-only'] === true) toolArgs.enabledOnly = true;
    const dispatcher = await ensureDispatcher(ctx);
    const list = await dispatcher.dispatch('kb_sources_list', toolArgs);
    if (ctx.json) {
      await emitJsonWithEnvelope(ctx, list);
    } else if (!ctx.quiet) {
      if (list.sources.length === 0) ctx.print('No sources registered. Create one with: kb source init <id> --dir <dir>');
      for (const s of list.sources) {
        ctx.print(`${s.id}  ${s.backend}/${s.transport}  trust=${s.trust}  mode=${s.mode}  ${s.enabled ? 'enabled' : 'disabled'}  ${s.uri}`);
      }
      if (list.endpoints.length > 0) {
        ctx.print('Endpoints:');
        for (const e of list.endpoints) ctx.print(`  ${e.id}  ${e.url}  battery=${e.battery}  profile=${e.profile}  ${e.enabled ? 'enabled' : 'disabled'}`);
      }
      for (const b of list.batteries) {
        ctx.print(`battery ${b.battery}  ${b.enabled ? 'enabled' : 'disabled'}  endpoints=${b.endpoints.length} sources=${b.sources.length}`);
      }
    }
    return 0;
  }
  if (sub === 'init') {
    const args = parseSubArgs(ctx, { string: ['dir', 'pack-id', 'title'], positional: ['id'], minPositional: 1 }, rest);
    requireValue(args.dir, '--dir');
    const toolArgs = { id: args.id, dir: path.resolve(args.dir) };
    if (args['pack-id'] !== undefined) toolArgs.packId = args['pack-id'];
    if (args.title !== undefined) toolArgs.title = args.title;
    const dispatcher = await ensureDispatcher(ctx);
    const res = await dispatcher.dispatch('kb_source_init', toolArgs);
    if (ctx.json) {
      ctx.printJson(res);
    } else if (!ctx.quiet) {
      ctx.print(`Initialized bare repository ${res.repoDir}`);
      ctx.print(`Skeleton pack: ${res.seeded ? 'seeded' : 'existing history kept'}`);
      ctx.print(`Registered source '${res.source.id}' (git-local, rw)`);
    }
    return 0;
  }
  if (sub === 'add') {
    const args = parseSubArgs(
      ctx,
      {
        string: ['backend', 'transport', 'uri', 'trust', 'mode', 'pack-id', 'auth-ref', 'pin', 'label', 'timeout-ms', 'dry-run-token'],
        multi: ['tag'],
        boolean: ['dry-run', 'enabled', 'disabled'],
        positional: ['id'],
        minPositional: 1,
      },
      rest
    );
    const toolArgs = {
      id: args.id,
      backend: oneOf(requireValue(args.backend, '--backend'), BACKENDS, '--backend'),
      transport: oneOf(requireValue(args.transport, '--transport'), TRANSPORTS, '--transport'),
      uri: requireValue(args.uri, '--uri'),
      trust: oneOf(requireValue(args.trust, '--trust'), TRUST_NAMES, '--trust'),
      mode: oneOf(requireValue(args.mode, '--mode'), ['ro', 'rw'], '--mode'),
    };
    if (args['pack-id'] !== undefined) toolArgs.packId = args['pack-id'];
    if (args['auth-ref'] !== undefined) toolArgs.authRef = args['auth-ref'];
    if (args.pin !== undefined) toolArgs.pinnedRef = args.pin;
    if (args.label !== undefined) toolArgs.label = args.label;
    if (Array.isArray(args.tag)) toolArgs.tags = args.tag;
    if (args['timeout-ms'] !== undefined) toolArgs.timeoutMs = parseInteger(args['timeout-ms'], '--timeout-ms', { min: 100, max: 300000 });
    if (args.enabled === true && args.disabled === true) throw new UsageError('--enabled and --disabled are mutually exclusive');
    if (args.enabled === true) toolArgs.enabled = true;
    if (args.disabled === true) toolArgs.enabled = false;
    Object.assign(toolArgs, dryRunFlags(args));
    const dispatcher = await ensureDispatcher(ctx);
    const envelope = await dispatcher.dispatch('kb_source_add', toolArgs);
    if (ctx.json) ctx.printJson(envelope);
    else if (!ctx.quiet) for (const line of mutationLines(envelope)) ctx.print(line);
    return 0;
  }
  if (sub === 'remove') {
    const args = parseSubArgs(ctx, { string: ['dry-run-token'], boolean: ['dry-run'], positional: ['id'], minPositional: 1 }, rest);
    const dispatcher = await ensureDispatcher(ctx);
    const envelope = await dispatcher.dispatch('kb_source_remove', { id: args.id, ...dryRunFlags(args) });
    if (ctx.json) ctx.printJson(envelope);
    else if (!ctx.quiet) for (const line of mutationLines(envelope)) ctx.print(line);
    return 0;
  }
  if (sub === 'pin') {
    const args = parseSubArgs(ctx, { boolean: ['clear'], positional: ['id', 'ref'], minPositional: 1, allowExtraPositional: true }, rest);
    if (args.clear === true && args.ref !== undefined) throw new UsageError('Provide either <ref> or --clear, not both');
    if (args.clear !== true) requireValue(args.ref, '<ref>');
    const dispatcher = await ensureDispatcher(ctx);
    const res = await dispatcher.dispatch('kb_source_pin', { id: args.id, pinnedRef: args.clear === true ? null : args.ref });
    if (ctx.json) ctx.printJson(res);
    else if (!ctx.quiet) ctx.print(`source ${res.source.id} pinnedRef=${res.source.pinnedRef ?? '(none)'}`);
    return 0;
  }
  if (sub === 'update') {
    const args = parseSubArgs(
      ctx,
      {
        string: ['label', 'timeout-ms', 'pin', 'dry-run-token'],
        multi: ['tag'],
        boolean: ['clear-pin', 'enabled', 'disabled', 'dry-run'],
        positional: ['id'],
        minPositional: 1,
      },
      rest
    );
    const toolArgs = { id: args.id };
    if (args.label !== undefined) toolArgs.label = args.label;
    if (Array.isArray(args.tag)) toolArgs.tags = args.tag;
    if (args['timeout-ms'] !== undefined) {
      toolArgs.timeoutMs = parseInteger(args['timeout-ms'], '--timeout-ms', { min: 100, max: 300000 });
    }
    if (args['clear-pin'] === true && args.pin !== undefined) {
      throw new UsageError('Provide either --pin or --clear-pin, not both');
    }
    if (args['clear-pin'] === true) toolArgs.pinnedRef = null;
    else if (args.pin !== undefined) toolArgs.pinnedRef = args.pin;
    if (args.enabled === true && args.disabled === true) {
      throw new UsageError('--enabled and --disabled are mutually exclusive');
    }
    if (args.enabled === true) toolArgs.enabled = true;
    if (args.disabled === true) toolArgs.enabled = false;
    Object.assign(toolArgs, dryRunFlags(args));
    const dispatcher = await ensureDispatcher(ctx);
    const envelope = await dispatcher.dispatch('kb_source_update', toolArgs);
    if (ctx.json) ctx.printJson(envelope);
    else if (!ctx.quiet) for (const line of mutationLines(envelope)) ctx.print(line);
    return 0;
  }
  if (sub === 'doctor') {
    const args = parseSubArgs(ctx, { positional: ['id'], minPositional: 1 }, rest);
    const dispatcher = await ensureDispatcher(ctx);
    const report = await dispatcher.dispatch('kb_source_doctor', { id: args.id });
    if (ctx.json) {
      ctx.printJson(report);
    } else if (!ctx.quiet) {
      ctx.print(`source doctor ${report.id} (${report.transport}): ${report.ok ? 'OK' : 'FAILED'}`);
      for (const check of report.checks ?? []) {
        ctx.print(`  [${check.ok ? 'OK' : 'FAIL'}] ${check.name}${check.code ? ` (${check.code})` : ''}`);
      }
    }
    return report.ok ? 0 : ERROR_EXIT;
  }
  if (sub === 'toggle') {
    const args = parseSubArgs(ctx, { positional: ['id', 'state'], minPositional: 2 }, rest);
    const dispatcher = await ensureDispatcher(ctx);
    const res = await dispatcher.dispatch('kb_source_toggle', { id: args.id, enabled: parseOnOff(args.state) });
    if (ctx.json) ctx.printJson(res);
    else if (!ctx.quiet) ctx.print(`source ${res.source.id} ${res.source.enabled ? 'enabled' : 'disabled'}`);
    return 0;
  }
  throw new UsageError(
    `Unknown source subcommand '${String(sub)}' (expected list|init|add|update|doctor|remove|pin|toggle)`
  );
}

async function cmdEntry(ctx, argv) {
  const sub = argv[0];
  const rest = argv.slice(1);
  if (sub === 'search') {
    const args = parseSubArgs(
      ctx,
      {
        string: [
          'source',
          'category',
          'limit',
          'offset',
          'min-trust',
          'status',
          'phrase',
          'sort-by',
          'updated-after',
          'updated-before',
          'fields',
          'cursor',
        ],
        multi: ['tag'],
        boolean: ['include-tombstoned'],
        positional: ['query'],
        minPositional: 0,
      },
      rest
    );
    const toolArgs = {};
    if (args.query !== undefined) toolArgs.text = args.query;
    if (args.source !== undefined) toolArgs.sourceId = args.source;
    if (args.category !== undefined) toolArgs.category = args.category;
    if (Array.isArray(args.tag)) toolArgs.tags = args.tag;
    if (args.phrase !== undefined) toolArgs.phrase = args.phrase;
    if (args['min-trust'] !== undefined) toolArgs.minTrust = oneOf(args['min-trust'], TRUST_NAMES, '--min-trust');
    if (args.status !== undefined) toolArgs.status = args.status;
    if (args['sort-by'] !== undefined) toolArgs.sortBy = args['sort-by'];
    if (args['updated-after'] !== undefined) toolArgs.updatedAfter = args['updated-after'];
    if (args['updated-before'] !== undefined) toolArgs.updatedBefore = args['updated-before'];
    if (args.fields !== undefined) {
      toolArgs.fields = String(args.fields)
        .split(',')
        .map((field) => field.trim())
        .filter(Boolean);
    }
    if (args.limit !== undefined) toolArgs.limit = parseInteger(args.limit, '--limit', { min: 1, max: 50 });
    if (args.offset !== undefined) toolArgs.offset = parseInteger(args.offset, '--offset', { min: 0, max: 100000 });
    if (args.cursor !== undefined) {
      const { decodeCursor } = await loadCursor();
      decodeCursor(args.cursor);
      toolArgs.cursor = args.cursor;
    }
    if (args['include-tombstoned'] === true) toolArgs.includeTombstoned = true;
    const dispatcher = await ensureDispatcher(ctx);
    const result = await dispatcher.dispatch('kb_search', toolArgs);
    if (ctx.json) {
      await emitJsonWithEnvelope(ctx, result);
    } else if (!ctx.quiet) {
      for (const entry of result.entries) {
        ctx.print(`${entry.id}  [${entry.trust}]  ${entry.title}  (${entry.category})`);
      }
      if (result.entries.length === 0) ctx.print('No entries matched.');
      for (const err of result.errors) ctx.print(`error ${err.sourceId}: ${err.code} ${err.message}`);
    }
    return 0;
  }
  if (sub === 'read') {
    const args = parseSubArgs(
      ctx,
      {
        string: ['source', 'section', 'line-range', 'max-bytes', 'cursor'],
        boolean: ['raw', 'outline'],
        positional: ['entryId'],
        minPositional: 1,
      },
      rest
    );
    const sourceId = requireValue(args.source, '--source');
    if (args.raw === true) {
      const dispatcher = await ensureDispatcher(ctx);
      const entry = await dispatcher.readEntryRaw(sourceId, args.entryId);
      if (ctx.json) {
        await emitJsonWithEnvelope(ctx, { id: entry.id, packId: entry.packId, sourceId: entry.sourceId, trust: entry.trust, meta: entry.meta });
      } else {
        const { buildEnvelopeMeta } = await loadMcpTools();
        ctx.stdout.write(`${entry.bodyMd}`);
        const envelope = buildEnvelopeMeta(entry.bodyMd ?? '', { truncated: false, truncatedBy: null });
        ctx.stderr.write(`${JSON.stringify({ _meta: envelope })}\n`);
      }
      return 0;
    }
    const toolArgs = { sourceId, entryId: args.entryId };
    if (args.outline === true) toolArgs.outline = true;
    if (args.section !== undefined) toolArgs.section = args.section;
    if (args['line-range'] !== undefined) toolArgs.lineRange = args['line-range'];
    if (args['max-bytes'] !== undefined) {
      toolArgs.maxBytes = parseInteger(args['max-bytes'], '--max-bytes', { min: 1, max: 16384 });
    }
    if (args.cursor !== undefined) {
      const { decodeCursor } = await loadCursor();
      decodeCursor(args.cursor);
      toolArgs.cursor = args.cursor;
    }
    const dispatcher = await ensureDispatcher(ctx);
    const framed = await dispatcher.dispatch('kb_read', toolArgs);
    if (ctx.json) {
      await emitJsonWithEnvelope(ctx, framed);
    } else if (args.outline === true || args.section !== undefined || args['line-range'] !== undefined) {
      if (framed.outline) {
        for (const heading of framed.outline) {
          ctx.print(`${'  '.repeat(heading.level - 1)}${heading.slug} (line ${heading.line})`);
        }
      } else {
        ctx.stdout.write(`${framed.content}\n`);
      }
    } else {
      ctx.stdout.write(`${framed.content}\n`);
    }
    return 0;
  }
  if (sub === 'save') {
    const args = parseSubArgs(
      ctx,
      {
        string: [
          'source',
          'entry-id',
          'title',
          'category',
          'file',
          'body',
          'status',
          'version',
          'path',
          'branch',
          'if-sha256',
          'dry-run-token',
        ],
        multi: ['tag', 'phrase', 'alias'],
        boolean: ['dry-run', 'if-absent'],
      },
      rest
    );
    const hasFile = args.file !== undefined;
    const hasBody = args.body !== undefined;
    if (hasFile === hasBody) throw new UsageError('Provide exactly one of --file <path> or --body <text>');
    if (args['if-sha256'] !== undefined && args['if-absent'] === true) {
      throw new UsageError('--if-sha256 and --if-absent are mutually exclusive');
    }
    const bodyMd = hasFile ? await readBodyFile(args.file) : String(args.body);
    const toolArgs = {
      sourceId: requireValue(args.source, '--source'),
      entryId: requireValue(args['entry-id'], '--entry-id'),
      title: requireValue(args.title, '--title'),
      category: requireValue(args.category, '--category'),
      bodyMd,
    };
    if (Array.isArray(args.tag)) toolArgs.tags = args.tag;
    if (Array.isArray(args.phrase)) toolArgs.phrases = args.phrase;
    if (Array.isArray(args.alias)) toolArgs.aliases = args.alias;
    if (args.status !== undefined) toolArgs.status = oneOf(args.status, ['active', 'draft', 'deprecated'], '--status');
    if (args.version !== undefined) toolArgs.version = args.version;
    if (args.path !== undefined) toolArgs.path = args.path;
    if (args.branch !== undefined) toolArgs.branch = args.branch;
    if (args['if-sha256'] !== undefined) toolArgs.ifSha256 = args['if-sha256'];
    if (args['if-absent'] === true) toolArgs.ifAbsent = true;
    Object.assign(toolArgs, dryRunFlags(args));
    const dispatcher = await ensureDispatcher(ctx);
    const envelope = await dispatcher.dispatch('kb_entry_save', toolArgs);
    if (ctx.json) {
      await emitJsonWithEnvelope(ctx, envelope, { truncated: false, truncatedBy: null });
    } else if (!ctx.quiet) {
      for (const line of mutationLines(envelope)) ctx.print(line);
    }
    return 0;
  }
  if (sub === 'remove') {
    const args = parseSubArgs(
      ctx,
      {
        string: ['source', 'reason', 'replaced-by', 'target-trust', 'branch', 'dry-run-token'],
        boolean: ['dry-run'],
        positional: ['entryId'],
        minPositional: 1,
      },
      rest
    );
    const toolArgs = {
      sourceId: requireValue(args.source, '--source'),
      entryId: args.entryId,
    };
    if (args.reason !== undefined) toolArgs.reason = args.reason;
    if (args['replaced-by'] !== undefined) toolArgs.replacedBy = args['replaced-by'];
    if (args['target-trust'] !== undefined) toolArgs.targetTrust = oneOf(args['target-trust'], TRUST_NAMES, '--target-trust');
    if (args.branch !== undefined) toolArgs.branch = args.branch;
    Object.assign(toolArgs, dryRunFlags(args));
    const dispatcher = await ensureDispatcher(ctx);
    const envelope = await dispatcher.dispatch('kb_entry_remove', toolArgs);
    if (ctx.json) {
      await emitJsonWithEnvelope(ctx, envelope, { truncated: false, truncatedBy: null });
    } else if (!ctx.quiet) {
      for (const line of mutationLines(envelope)) ctx.print(line);
    }
    return 0;
  }
  throw new UsageError(`Unknown entry subcommand '${String(sub)}' (expected search|read|save|remove)`);
}

async function readBodyFile(filePath) {
  const resolved = path.resolve(filePath);
  const stat = fs.lstatSync(resolved);
  if (stat.isSymbolicLink() || !stat.isFile()) {
    const err = new Error('Entry body file must be a regular file (symlinks are rejected)');
    err.code = 'KB_SYMLINK_REJECTED';
    throw err;
  }
  const raw = fs.readFileSync(resolved);
  if (raw.length > MAX_BODY_BYTES) {
    const err = new Error(`Entry body exceeds ${MAX_BODY_BYTES} bytes`);
    err.code = 'KB_ENTRY_TOO_LARGE';
    throw err;
  }
  const { assertUtf8LfNoBom } = await loadJsonl();
  return assertUtf8LfNoBom(raw);
}

async function cmdSync(ctx, argv) {
  const args = parseSubArgs(ctx, { string: ['source'] }, argv);
  const toolArgs = {};
  if (args.source !== undefined) toolArgs.sourceId = args.source;
  const dispatcher = await ensureDispatcher(ctx);
  const result = await dispatcher.dispatch('kb_sync', toolArgs);
  if (ctx.json) {
    ctx.printJson(result);
  } else if (!ctx.quiet) {
    for (const s of result.synced) ctx.print(`synced ${s.sourceId}  pack=${s.packId ?? '-'}  head=${s.activeSha ?? '-'}  ${s.transport}`);
    for (const err of result.errors) ctx.print(`error ${err.sourceId}: ${err.code} ${err.message}`);
  }
  return result.errors.length > 0 ? ERROR_EXIT : 0;
}

const CANONICAL_GITATTRIBUTES = [
  '# KnowledgeBase (KB): LF-only text and binary assets',
  '* text=auto eol=lf',
  '*.png binary',
  '*.jpg binary',
  '*.jpeg binary',
  '*.webp binary',
  '*.gif binary',
  '*.ico binary',
  '*.woff2 binary',
  '',
].join('\n');

function materializeGitattributes(targetDir) {
  try {
    const dirStat = fs.lstatSync(targetDir);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      const err = new Error('Bootstrap target must be a real directory, not a symlink');
      err.code = 'KB_SYMLINK_REJECTED';
      throw err;
    }
  } catch (err) {
    if (err.code === 'KB_SYMLINK_REJECTED') throw err;
    if (err && err.code === 'ENOENT') fs.mkdirSync(targetDir, { recursive: true, mode: 0o755 });
    else throw err;
  }
  const target = path.join(targetDir, '.gitattributes');
  try {
    const stat = fs.lstatSync(target);
    if (stat.isSymbolicLink()) {
      const err = new Error('.gitattributes must be a regular file, not a symlink');
      err.code = 'KB_SYMLINK_REJECTED';
      throw err;
    }
    return { path: target, status: 'kept' };
  } catch (err) {
    if (err.code === 'KB_SYMLINK_REJECTED') throw err;
    if (!(err && err.code === 'ENOENT')) throw err;
  }
  fs.writeFileSync(target, CANONICAL_GITATTRIBUTES, { encoding: 'utf8', flag: 'wx', mode: 0o644 });
  return { path: target, status: 'written' };
}

function ensureKbHomeDir(kbHome) {
  try {
    const stat = fs.lstatSync(kbHome);
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      const err = new Error('KB home must be a real directory, not a symlink');
      err.code = 'KB_SYMLINK_REJECTED';
      throw err;
    }
  } catch (err) {
    if (err.code === 'KB_SYMLINK_REJECTED') throw err;
    if (err && err.code === 'ENOENT') {
      fs.mkdirSync(kbHome, { recursive: true, mode: 0o700 });
      if (process.platform !== 'win32') {
        try {
          fs.chmodSync(kbHome, 0o700);
        } catch {
          // best-effort permission hardening
        }
      }
      return;
    }
    throw err;
  }
}

const MAX_POINTER_MANIFEST_BYTES = 1024 * 1024;

async function fetchPointerManifest(pointer) {
  if (/^https?:\/\//i.test(pointer)) {
    const manifestUrl = pointer.endsWith('/bootstrap.json')
      ? pointer
      : `${pointer.replace(/\/+$/, '')}/bootstrap.json`;
    const res = await fetch(manifestUrl, {
      method: 'GET',
      redirect: 'error',
      headers: { accept: 'application/json, text/plain' },
    });
    if (!res.ok) {
      const err = new Error(`Failed to fetch bootstrap.json from ${manifestUrl} (HTTP ${res.status})`);
      err.code = 'KB_BOOTSTRAP_FETCH_FAILED';
      throw err;
    }
    const contentLength = Number(res.headers.get('content-length'));
    if (Number.isFinite(contentLength) && contentLength > MAX_POINTER_MANIFEST_BYTES) {
      const err = new Error(
        `Pointer manifest exceeds ${MAX_POINTER_MANIFEST_BYTES} byte ceiling (${contentLength} bytes)`
      );
      err.code = 'KB_BOOTSTRAP_MANIFEST_TOO_LARGE';
      throw err;
    }
    const chunks = [];
    let total = 0;
    if (res.body && typeof res.body.getReader === 'function') {
      const reader = res.body.getReader();
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          total += value.byteLength;
          if (total > MAX_POINTER_MANIFEST_BYTES) {
            await reader.cancel();
            const err = new Error(
              `Pointer manifest exceeds ${MAX_POINTER_MANIFEST_BYTES} byte ceiling`
            );
            err.code = 'KB_BOOTSTRAP_MANIFEST_TOO_LARGE';
            throw err;
          }
          chunks.push(Buffer.from(value));
        }
      } finally {
        reader.releaseLock();
      }
    } else {
      const buf = Buffer.from(await res.arrayBuffer());
      if (buf.byteLength > MAX_POINTER_MANIFEST_BYTES) {
        const err = new Error(
          `Pointer manifest exceeds ${MAX_POINTER_MANIFEST_BYTES} byte ceiling`
        );
        err.code = 'KB_BOOTSTRAP_MANIFEST_TOO_LARGE';
        throw err;
      }
      chunks.push(buf);
    }
    return {
      raw: Buffer.concat(chunks),
      packDir: null,
      pointerType: 'http',
    };
  }
  const packDir = path.resolve(pointer);
  const { readBootstrapManifestFromDir } = await loadManifest();
  return {
    raw: readBootstrapManifestFromDir(packDir),
    packDir,
    pointerType: 'local',
  };
}

async function cmdBootstrap(ctx, argv) {
  const effectiveArgv = argv[0] === 'mcp' ? argv.slice(1) : argv;
  const args = parseSubArgs(
    ctx,
    { string: ['dir', 'host', 'config', 'ca', 'server-name', 'pointer', 'docs-pack'] },
    effectiveArgv
  );

  if (args.pointer !== undefined) {
    const [
      fetched,
      { DEFAULT_DOCS_PACK_FIXTURE, materializeFromPack },
      { applyBootstrapManifest },
      { runDoctor },
      { PINNED_RELEASE_PUBKEYS },
    ] = await Promise.all([
      fetchPointerManifest(args.pointer),
      loadTemplates(),
      loadApplyManifest(),
      loadDoctorRunner(),
      loadEd25519Updater(),
    ]);
    const workspaceDir = args.dir !== undefined ? path.resolve(args.dir) : process.cwd();
    const docsPackDir =
      args['docs-pack'] !== undefined
        ? path.resolve(args['docs-pack'])
        : fetched.packDir && fs.existsSync(path.join(fetched.packDir, 'index', 'entries.jsonl'))
          ? fetched.packDir
          : DEFAULT_DOCS_PACK_FIXTURE;
    const allowedPackDirs = [
      ...(fetched.packDir ? [fetched.packDir] : []),
      docsPackDir,
    ];
    const applied = await applyBootstrapManifest(fetched.raw, {
      home: ctx.kbHome,
      env: ctx.env,
      instance: ctx.instance,
      workspaceDir,
      docsPackDir,
      allowedPackDirs,
    });
    const gitattributes = materializeGitattributes(workspaceDir);
    const materialized = materializeFromPack(docsPackDir, workspaceDir);
    const doctorReport = await runDoctor({
      home: ctx.kbHome,
      env: ctx.env,
      tmpRoot: ctx.tmpRoot,
      cwd: process.cwd(),
      repoRoot: workspaceDir,
      instructionDir: workspaceDir,
      docsPackDir,
      pinnedPubKeys: PINNED_RELEASE_PUBKEYS,
      instance: ctx.instance,
      fix: true,
    });
    const fixesOk = doctorReport.fixes ? doctorReport.fixes.ok === true : true;
    const doctorOk = doctorReport.ok && fixesOk;
    const compactPayload = {
      ok: applied.ok && doctorOk,
      pointer: args.pointer,
      signed: applied.signed,
      claimedTrust: applied.claimedTrust,
      appliedOpsCount: applied.appliedOps.length,
      dir: materialized.targetDir,
      sharedSha256: materialized.sharedSha256,
      gitattributes: gitattributes.status,
      doctor: doctorReport.summary,
    };
    if (ctx.json) {
      await emitJsonWithEnvelope(ctx, compactPayload, { truncated: false, truncatedBy: null });
    } else if (!ctx.quiet) {
      ctx.print(`Bootstrapped from pointer ${args.pointer} (ops=${applied.appliedOps.length}, signed=${applied.signed})`);
      ctx.print(`Doctor: ${doctorOk ? 'OK' : 'FAILED'} (${doctorReport.summary.pass}/${doctorReport.summary.total})`);
    }
    return compactPayload.ok ? 0 : ERROR_EXIT;
  }

  const { DEFAULT_DOCS_PACK_FIXTURE, materializeFromPack } = await loadTemplates();
  const targetDir = args.dir !== undefined ? path.resolve(args.dir) : process.cwd();
  ensureKbHomeDir(ctx.kbHome);
  const gitattributes = materializeGitattributes(targetDir);
  const docsPackDir =
    args['docs-pack'] !== undefined ? path.resolve(args['docs-pack']) : DEFAULT_DOCS_PACK_FIXTURE;
  const materialized = materializeFromPack(docsPackDir, targetDir);
  const result = {
    ok: true,
    kbHome: ctx.kbHome,
    dir: materialized.targetDir,
    packDir: materialized.packDir,
    sharedSha256: materialized.sharedSha256,
    files: Object.fromEntries(
      Object.entries(materialized.files).map(([name, info]) => [name, { sha256: info.sha256, bytes: info.bytes }])
    ),
    gitattributes,
  };

  if (args.host !== undefined) {
    const { MCP_HOST_FORMATS, writeMcpConfig } = await loadMcpWriters();
    const format = oneOf(args.host, MCP_HOST_FORMATS, '--host');
    const spec = {
      ...(args['server-name'] !== undefined ? { name: args['server-name'] } : {}),
      instance: ctx.instance,
      command: process.execPath,
      args: [KB_BIN, 'mcp'],
      ...(ctx.homeExplicit ? { env: { KB_HOME: ctx.kbHome } } : {}),
    };
    const written = await writeMcpConfig(format, spec, args.config !== undefined ? { filePath: path.resolve(args.config) } : {});
    if (written.filePath !== undefined && written.filePath !== null) {
      result.mcp = { format, filePath: written.filePath, sha256: written.sha256 };
    } else if (written.command !== undefined) {
      result.mcp = { format, command: written.command, args: written.args, applied: written.applied };
    } else {
      result.mcp = { format, descriptor: written.descriptor, applied: written.applied };
    }
  }

  const caPath = args.ca ?? ctx.env.NODE_EXTRA_CA_CERTS ?? null;
  if (caPath !== null) {
    const { verifyCaBundleFile } = await loadCaTrust();
    const verified = verifyCaBundleFile(caPath, { env: ctx.env });
    result.ca = {
      path: verified.path,
      sha256: verified.sha256,
      certCount: verified.certCount,
      expiredCount: verified.expiredCount,
      notYetValidCount: verified.notYetValidCount,
    };
  }

  if (ctx.json) ctx.printJson(result);
  else if (!ctx.quiet) {
    ctx.print(`Materialized ${Object.keys(result.files).length} instruction files in ${result.dir}`);
    ctx.print(`.gitattributes: ${result.gitattributes.status}`);
    ctx.print(`AGENTS.md / CLAUDE.md / GEMINI.md share SHA-256 ${result.sharedSha256}`);
    if (result.mcp) ctx.print(`MCP host config (${result.mcp.format}): ${result.mcp.filePath ?? result.mcp.command ?? 'descriptor'}`);
    if (result.ca) ctx.print(`CA bundle verified: ${result.ca.path} (${result.ca.certCount} certificate(s))`);
  }
  return 0;
}

async function cmdDoctor(ctx, argv) {
  const args = parseSubArgs(ctx, { string: ['dir', 'ca', 'docs-pack'], boolean: ['all', 'fix'] }, argv);
  if (args.all === true && ctx.instanceExplicit === true) {
    throw new UsageError('--instance and --all are mutually exclusive');
  }
  const [{ runDoctor, formatDoctorReport }, { PINNED_RELEASE_PUBKEYS }] = await Promise.all([
    loadDoctorRunner(),
    loadEd25519Updater(),
  ]);
  const dir = args.dir !== undefined ? path.resolve(args.dir) : process.cwd();
  const opts = {
    home: ctx.kbHome,
    env: ctx.env,
    tmpRoot: ctx.tmpRoot,
    cwd: process.cwd(),
    repoRoot: dir,
    instructionDir: dir,
    ...(args['docs-pack'] !== undefined ? { docsPackDir: path.resolve(args['docs-pack']) } : {}),
    pinnedPubKeys: PINNED_RELEASE_PUBKEYS,
    caFile: args.ca,
    ...(args.all === true ? { all: true } : { instance: ctx.instance }),
  };
  let fixResult = null;
  if (args.fix === true) {
    const { runFixes } = await loadDoctorFix();
    fixResult = await runFixes(opts);
  }
  const report = await runDoctor(opts);
  if (fixResult !== null) {
    report.fixes = {
      ok: fixResult.ok,
      fixedCount: fixResult.fixed.length,
      reportedCount: fixResult.reported.length,
      fixed: fixResult.fixed,
      reported: fixResult.reported,
    };
  }
  if (ctx.json && fixResult !== null) {
    await emitJsonWithEnvelope(ctx, report, { truncated: false, truncatedBy: null });
  } else {
    ctx.stdout.write(formatDoctorReport(report, { json: ctx.json }));
  }
  const allOk = report.ok && (fixResult === null || fixResult.ok === true);
  return allOk ? 0 : ERROR_EXIT;
}

async function localHeadsSnapshot(ctx) {
  const [{ readSources }, factory] = await Promise.all([loadRegistries(), ensureFactory(ctx)]);
  const heads = [];
  for (const source of readSources(ctx.homeOpts)) {
    if (source.enabled === false) continue;
    try {
      const head = await factory.get(source).getHead();
      heads.push({
        sourceKey: source.id,
        packId: head.packId,
        activeSha: head.activeSha,
        trust: head.trust,
        etag: head.etag,
        updatedAt: head.updatedAt,
      });
    } catch {
      // Unreachable sources are simply absent from the local fallback snapshot
    }
  }
  return heads;
}

async function cmdUpdate(ctx, argv) {
  const args = parseSubArgs(
    ctx,
    {
      string: ['source', 'manifest', 'signature', 'bundle'],
      boolean: ['check', 'apply'],
      positional: ['sub'],
      minPositional: 0,
    },
    argv
  );
  if (args.sub !== undefined && !['status', 'check', 'apply'].includes(args.sub)) {
    throw new UsageError(`Unknown update subcommand '${args.sub}' (expected status|--check|--apply)`);
  }
  const check = args.check === true || args.sub === 'check';
  const apply = args.apply === true || args.sub === 'apply';
  const [{ readReleasePointer }, { packageVersion }] = await Promise.all([
    loadReleasePointer(),
    loadStdioServer(),
  ]);
  const pointer = readReleasePointer({ home: ctx.kbHome, env: ctx.env, allowMissing: true });
  const current = { version: packageVersion(), pointer };

  if (check) {
    const [{ readSources }, { createCatalogPoller }] = await Promise.all([
      loadRegistries(),
      loadCatalogPoller(),
    ]);
    const sources = readSources(ctx.homeOpts).filter((s) => s.backend === 'dynamic' && s.transport === 'rest-api');
    const selected = typeof args.source === 'string' ? sources.filter((s) => s.id === args.source) : sources;
    if (typeof args.source === 'string' && selected.length === 0) {
      const err = new Error(`No rest-api source '${args.source}' registered`);
      err.code = 'KB_SOURCE_NOT_FOUND';
      throw err;
    }
    const polls = [];
    for (const source of selected) {
      const poller = createCatalogPoller({
        url: source.uri,
        env: ctx.env,
        authRef: source.authRef ?? undefined,
        getLocalHeads: () => localHeadsSnapshot(ctx),
      });
      try {
        const res = await poller.poll();
        polls.push({
          sourceId: source.id,
          status: res.status,
          source: res.source,
          fallbackUsed: res.fallbackUsed === true,
          breakerOpen: res.breakerOpen === true,
          heads: res.heads,
        });
      } finally {
        poller.stop();
      }
    }
    const result = { current, polls };
    if (ctx.json) ctx.printJson(result);
    else if (!ctx.quiet) {
      ctx.print(`Running version ${current.version}; active release ${current.pointer?.version ?? '(none)'}`);
      for (const p of polls) {
        ctx.print(`${p.sourceId}: status=${p.status} source=${p.source} fallback=${p.fallbackUsed} heads=${Array.isArray(p.heads) ? p.heads.length : 0}`);
      }
      if (polls.length === 0) ctx.print('No rest-api sources registered; nothing to poll.');
    }
    return 0;
  }

  if (apply) {
    const { applySignedUpdate } = await loadEd25519Updater();
    const manifestPath = requireValue(args.manifest, '--manifest');
    const signaturePath = requireValue(args.signature, '--signature');
    const bundlePath = requireValue(args.bundle, '--bundle');
    const manifest = JSON.parse(fs.readFileSync(path.resolve(manifestPath), 'utf8'));
    const signature = fs.readFileSync(path.resolve(signaturePath), 'utf8').trim();
    const bundle = fs.readFileSync(path.resolve(bundlePath));
    const applied = applySignedUpdate(manifest, signature, bundle, {
      home: ctx.kbHome,
      env: ctx.env,
      currentVersion: current.version,
    });
    const result = {
      ok: true,
      version: applied.version,
      previousVersion: applied.previousVersion ?? null,
      releaseDir: applied.releaseDir,
      fileCount: applied.fileCount,
      pointer: applied.pointer,
    };
    if (ctx.json) ctx.printJson(result);
    else if (!ctx.quiet) {
      ctx.print(`Activated release ${applied.version} at ${applied.releaseDir} (${applied.fileCount} files); launcher will route to it.`);
    }
    return 0;
  }

  const { PINNED_RELEASE_PUBKEYS } = await loadEd25519Updater();
  const result = {
    current,
    releasesRoot: path.join(ctx.kbHome, 'releases'),
    pinnedPubKeyCount: PINNED_RELEASE_PUBKEYS.length,
  };
  if (ctx.json) ctx.printJson(result);
  else if (!ctx.quiet) {
    ctx.print(`Running version ${current.version}`);
    ctx.print(`Active release pointer: ${current.pointer ? `${current.pointer.version} -> ${current.pointer.releaseDir}` : '(none; bundled runtime)'}`);
  }
  return 0;
}

async function daemonClientFor(ctx, timeoutMs = 2000, instance = undefined) {
  const { createDaemonClient } = await loadDaemonClient();
  return createDaemonClient({
    kbHome: ctx.kbHome,
    tmpRoot: ctx.tmpRoot,
    timeoutMs,
    env: ctx.env,
    instance: instance ?? ctx.instance,
  });
}

async function daemonHealth(ctx, timeoutMs = 2000) {
  const client = await daemonClientFor(ctx, timeoutMs);
  try {
    const health = await client.health();
    return { running: true, pid: health.pid, transport: health.transport, uptimeMs: health.uptimeMs, idleTimeoutMs: health.idleTimeoutMs, socketPath: client.paths.socketPath };
  } catch (err) {
    if (err && (err.code === 'ENOENT' || err.name === 'DaemonUnavailableError' || err.code === 'KB_DAEMON_TIMEOUT')) {
      return { running: false, socketPath: client.paths.socketPath };
    }
    throw err;
  }
}

function readSecretFromTty(prompt, stdin = process.stdin, stdout = process.stdout) {
  if (!stdin.isTTY) {
    throw new UsageError('Interactive unlock requires a TTY; pass --stdin to read the secret from a pipe');
  }
  stdin.setRawMode(true);
  stdin.setEncoding('utf8');
  stdin.resume();
  return new Promise((resolve, reject) => {
    let value = '';
    stdout.write(prompt);
    const finish = (fn, arg) => {
      stdin.setRawMode(false);
      stdin.pause();
      stdin.off('data', onData);
      fn(arg);
    };
    const onData = (chunk) => {
      for (const ch of chunk) {
        if (ch === '\r' || ch === '\n') {
          stdout.write('\n');
          finish(resolve, value);
          return;
        }
        if (ch === '\u0003') {
          stdout.write('\n');
          finish(reject, new Error('unlock cancelled'));
          return;
        }
        if (ch === '\u007f' || ch === '\b') {
          value = value.slice(0, -1);
          continue;
        }
        if (ch >= ' ') value += ch;
      }
    };
    stdin.on('data', onData);
  });
}

function readAllStdin(stdin) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    stdin.setEncoding('utf8');
    stdin.on('data', (chunk) => {
      total += chunk.length;
      if (total > 64 * 1024) {
        reject(new Error('Secret input exceeds 64 KiB'));
        stdin.destroy();
        return;
      }
      chunks.push(chunk);
    });
    stdin.on('end', () => resolve(chunks.join('').replace(/\r?\n$/, '')));
    stdin.on('error', reject);
    stdin.resume();
  });
}

function daemonBaseOpts(ctx, instance = undefined) {
  return {
    home: ctx.kbHome,
    kbHome: ctx.kbHome,
    env: ctx.env,
    tmpRoot: ctx.tmpRoot,
    instance: instance ?? ctx.instance,
  };
}

function sleepMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function forceStopInstance(ctx, instance, beforeStatus) {
  const opts = daemonBaseOpts(ctx, instance);
  const paths = daemonPaths(opts);
  const uid = typeof process.getuid === 'function' ? process.getuid() : undefined;
  const checkPosix = process.platform !== 'win32';
  let pid = null;
  let pidOwned = false;
  let metadataRow = null;

  try {
    const pidPath = path.resolve(paths.pidFile);
    const st = fs.lstatSync(pidPath);
    if (st.isSymbolicLink() || !st.isFile()) {
      const err = new Error('Refusing to force-stop: daemon.pid is not a regular file');
      err.code = 'KB_DAEMON_PID_INVALID';
      throw err;
    }
    if (checkPosix && uid !== undefined && st.uid !== uid) {
      const err = new Error('Refusing to force-stop: daemon.pid UID mismatch');
      err.code = 'KB_DAEMON_PID_UID_MISMATCH';
      throw err;
    }
    const raw = fs.readFileSync(pidPath, 'utf8').trim();
    if (/^\d+$/.test(raw)) {
      pid = Number.parseInt(raw, 10);
      pidOwned = true;
    }
  } catch (err) {
    if (err && err.code !== 'ENOENT') throw err;
  }

  // Harden daemon.json before force-stop acts: lstat/symlink/mode/UID and instance equality
  // are enforced by readDaemonMetadata, so a spoofed or symlinked metadata file fails closed.
  const [{ readDaemonMetadata }, { getDaemonStatus, probeListenerStatus }] = await Promise.all([
    loadRegistries(),
    loadDaemonRegistry(),
  ]);
  metadataRow = readDaemonMetadata(opts);

  if (pid !== null && pid > 0 && pid !== process.pid) {
    try {
      process.kill(pid, 'SIGTERM');
    } catch (err) {
      if (err && err.code !== 'ESRCH') throw err;
    }
    await sleepMs(150);
    try {
      process.kill(pid, 0);
      process.kill(pid, 'SIGKILL');
      await sleepMs(100);
    } catch {
      // Process already terminated
    }
  }

  const removed = [];
  const unlinkIfOwned = (filePath, { socket = false, ownershipProof }) => {
    if (!ownershipProof) return;
    try {
      const resolved = path.resolve(filePath);
      const st = fs.lstatSync(resolved);
      if (st.isSymbolicLink()) return;
      if (socket ? !st.isSocket() : !st.isFile()) return;
      if (checkPosix && uid !== undefined && st.uid !== uid) return;
      fs.unlinkSync(resolved);
      removed.push(resolved);
    } catch {
      // Best-effort compare-and-delete cleanup
    }
  };

  // Re-validate PID ownership immediately before any compare-and-delete.
  let pidStillOwns = false;
  try {
    const pidPath = path.resolve(paths.pidFile);
    const st = fs.lstatSync(pidPath);
    if (!st.isSymbolicLink() && st.isFile()) {
      const content = fs.readFileSync(pidPath, 'utf8').trim();
      if (pid !== null && content === String(pid)) {
        pidStillOwns = true;
        unlinkIfOwned(pidPath, { ownershipProof: true });
      }
    }
  } catch {
    // Already gone
  }

  let metadataOwned = false;
  try {
    const currentMetadata = readDaemonMetadata(opts);
    metadataOwned =
      currentMetadata !== null &&
      metadataRow !== null &&
      currentMetadata.instance === instance &&
      currentMetadata.pid === (pid ?? beforeStatus?.pid ?? -1);
    if (metadataOwned) unlinkIfOwned(paths.metadataFile, { ownershipProof: true });
  } catch {
    metadataOwned = false;
  }

  const tokenOwned = pidStillOwns || metadataOwned;
  unlinkIfOwned(paths.tokenFile, { ownershipProof: tokenOwned });

  if (paths.transport === 'unix-socket') {
    let sockStat = null;
    try {
      sockStat = fs.lstatSync(path.resolve(paths.socketPath));
    } catch {
      sockStat = null;
    }
    if (sockStat !== null && !sockStat.isSymbolicLink() && sockStat.isSocket()) {
      const probe = await probeListenerStatus(paths.socketPath);
      if (!probe.alive) {
        unlinkIfOwned(paths.socketPath, {
          socket: true,
          ownershipProof: tokenOwned,
        });
      }
    }
  }

  const after = await getDaemonStatus(opts);
  return {
    instance,
    stopped: !after.running,
    running: after.running,
    pid: pid ?? beforeStatus?.pid ?? null,
    forced: true,
    removed,
  };
}

async function stopOneInstance(ctx, instance, { force = false } = {}) {
  const { getDaemonStatus } = await loadDaemonRegistry();
  const opts = daemonBaseOpts(ctx, instance);
  const before = await getDaemonStatus(opts);
  if (before.running) {
    try {
      const client = await daemonClientFor(ctx, 2000, instance);
      await client.shutdown();
    } catch {
      // Fall through to the bounded wait and optional --force path.
    }
    const deadline = Date.now() + (force ? 1200 : 3000);
    while (Date.now() < deadline) {
      const status = await getDaemonStatus(opts);
      if (!status.running) {
        return { instance, stopped: true, running: false, pid: before.pid, forced: false };
      }
      await sleepMs(50);
    }
  } else if (!force) {
    return { instance, stopped: false, running: false, pid: null, forced: false };
  }

  if (!force) {
    const after = await getDaemonStatus(opts);
    return {
      instance,
      stopped: !after.running,
      running: after.running,
      pid: before.pid,
      forced: false,
    };
  }
  if (before.state === 'stopped' && before.pid === null) {
    return { instance, stopped: false, running: false, pid: null, forced: false };
  }
  return forceStopInstance(ctx, instance, before);
}

async function cmdDaemon(ctx, argv) {
  const sub = argv[0];
  const rest = argv.slice(1);

  if (sub === 'list') {
    parseSubArgs(ctx, {}, rest);
    const { listDaemonInstances } = await loadDaemonRegistry();
    const data = await listDaemonInstances({
      home: ctx.kbHome,
      env: ctx.env,
      tmpRoot: ctx.tmpRoot,
    });
    if (ctx.json) {
      ctx.printJson(data);
    } else if (!ctx.quiet) {
      for (const inst of data.instances) {
        ctx.print(
          `${inst.instance}  state=${inst.state}  running=${inst.running}  pid=${inst.pid ?? '-'}  idleTimeoutMs=${inst.idleTimeoutMs ?? 'disabled'}  lastActivityAt=${inst.lastActivityAt ?? '-'}  expiresAt=${inst.expiresAt ?? '-'}`
        );
      }
      if (data.instances.length === 0) ctx.print('No daemon instances found.');
    }
    return 0;
  }

  if (sub === 'status') {
    parseSubArgs(ctx, {}, rest);
    const { getDaemonStatus } = await loadDaemonRegistry();
    const status = await getDaemonStatus(daemonBaseOpts(ctx));
    if (ctx.json) {
      ctx.printJson(status);
    } else if (!ctx.quiet) {
      ctx.print(
        status.running
          ? `kb-daemon ${status.instance} running (pid ${status.pid}, ${status.transport})`
          : `kb-daemon ${status.instance} ${status.state}`
      );
      ctx.print(`socket: ${status.socketPath}`);
    }
    return status.running ? 0 : ERROR_EXIT;
  }

  if (sub === 'prune') {
    parseSubArgs(ctx, {}, rest);
    const { pruneStaleDaemons } = await loadDaemonRegistry();
    const result = await pruneStaleDaemons({
      home: ctx.kbHome,
      env: ctx.env,
      tmpRoot: ctx.tmpRoot,
    });
    if (ctx.json) {
      ctx.printJson(result);
    } else if (!ctx.quiet) {
      ctx.print(`pruned ${result.pruned.length} stale daemon instance(s) (scanned ${result.scanned})`);
    }
    return 0;
  }

  if (sub === 'start') {
    const args = parseSubArgs(ctx, { string: ['idle-timeout'], boolean: ['foreground'] }, rest);
    let idleTimeout;
    if (args['idle-timeout'] !== undefined) {
      const parsed = parseIdleTimeout(args['idle-timeout'], {
        allowDisabled: true,
        allowUnset: false,
      });
      idleTimeout = parsed.normalized;
    }
    if (idleTimeout === undefined) {
      const envVal = ctx.env?.KB_DAEMON_IDLE_TIMEOUT;
      if (envVal !== undefined && envVal !== null && envVal !== '') {
        parseIdleTimeout(envVal, { allowDisabled: true, allowUnset: false });
      } else {
        const { readBindings, readDaemonConfig } = await loadRegistries();
        const cfg = readDaemonConfig({
          home: ctx.kbHome,
          env: ctx.env,
          instance: ctx.instance,
        });
        if (cfg && typeof cfg.idleTimeout === 'string') {
          parseIdleTimeout(cfg.idleTimeout, { allowDisabled: true, allowUnset: false });
        } else {
          readBindings({ home: ctx.kbHome, env: ctx.env });
        }
      }
    }
    const { getDaemonStatus } = await loadDaemonRegistry();
    const opts = daemonBaseOpts(ctx);
    const before = await getDaemonStatus(opts);
    if (before.running) {
      const err = new Error(`kb-daemon instance '${ctx.instance}' is already running`);
      err.code = E_ALREADY_RUNNING;
      throw err;
    }
    if (args.foreground === true) {
      const { runDaemonWorker } = await import('./daemon-worker.mjs');
      await runDaemonWorker({
        kbHome: ctx.kbHome,
        tmpRoot: ctx.tmpRoot,
        env: ctx.env,
        instance: ctx.instance,
        idleTimeout,
        cwd: process.cwd(),
      });
      return 0;
    }
    const { spawn } = await loadChildProcess();
    const childArgs = [
      `--max-old-space-size=${DAEMON_MAX_OLD_SPACE_MB}`,
      DAEMON_WORKER,
      '--home',
      ctx.kbHome,
      '--instance',
      ctx.instance,
      ...(idleTimeout !== undefined ? ['--idle-timeout', idleTimeout] : []),
      ...(ctx.tmpRoot ? ['--tmp-root', ctx.tmpRoot] : []),
      '--cwd',
      process.cwd(),
    ];
    const child = spawn(process.execPath, childArgs, {
      detached: true,
      stdio: 'ignore',
      windowsHide: true,
      env: { ...ctx.env, KB_HOME: ctx.kbHome },
    });
    child.unref();
    const startTimeoutMs = process.platform === 'win32' ? 15000 : 5000;
    const deadline = Date.now() + startTimeoutMs;
    let status = { running: false };
    while (Date.now() < deadline) {
      status = await getDaemonStatus(opts);
      if (status.running && status.lastActivityAt !== null) break;
      await sleepMs(100);
    }
    if (!status.running || status.lastActivityAt === null) {
      const err = new Error(`kb-daemon did not become available within ${startTimeoutMs / 1000} s`);
      err.code = 'KB_DAEMON_START_TIMEOUT';
      throw err;
    }
    if (ctx.json) ctx.printJson({ started: true, ...status });
    else if (!ctx.quiet) ctx.print(`kb-daemon started (pid ${status.pid}, instance ${ctx.instance})`);
    return 0;
  }

  if (sub === 'stop') {
    const args = parseSubArgs(ctx, { boolean: ['all', 'force'] }, rest);
    if (args.all === true) {
      if (ctx.instanceExplicit === true) {
        throw new UsageError('--instance and --all are mutually exclusive');
      }
      const { listDaemonInstances } = await loadDaemonRegistry();
      const data = await listDaemonInstances({
        home: ctx.kbHome,
        env: ctx.env,
        tmpRoot: ctx.tmpRoot,
      });
      const results = [];
      for (const inst of data.instances) {
        if (inst.state === 'stopped' && args.force !== true) {
          results.push({ instance: inst.instance, stopped: false, running: false, pid: null, forced: false });
          continue;
        }
        results.push(await stopOneInstance(ctx, inst.instance, { force: args.force === true }));
      }
      if (ctx.json) {
        ctx.printJson({ stopped: results.every((r) => r.stopped), results });
      } else if (!ctx.quiet) {
        ctx.print(`kb-daemon stop --all processed ${results.length} instance(s)`);
      }
      return 0;
    }
    const result = await stopOneInstance(ctx, ctx.instance, { force: args.force === true });
    if (ctx.json) {
      ctx.printJson(result);
    } else if (!ctx.quiet) {
      ctx.print(
        result.stopped
          ? `kb-daemon ${ctx.instance} stopped (pid ${result.pid})${result.forced ? ' [forced]' : ''}`
          : `kb-daemon ${ctx.instance} is not running`
      );
    }
    return 0;
  }

  if (sub === 'unlock') {
    const args = parseSubArgs(ctx, { boolean: ['stdin'], positional: ['authRef'], minPositional: 1 }, rest);
    const authRef = requireValue(args.authRef, '<authRef>');
    const secret = args.stdin === true ? await readAllStdin(ctx.stdin) : await readSecretFromTty(`Secret for ${authRef} (input hidden): `, ctx.stdin, ctx.stdout);
    if (secret.length === 0) throw new UsageError('Empty secret rejected');
    const client = await daemonClientFor(ctx);
    const res = await client.unlockSecret(authRef, secret, {});
    const out = { unlocked: res.unlocked === true, ref: res.ref, expiresAt: res.expiresAt ?? null };
    if (ctx.json) ctx.printJson(out);
    else if (!ctx.quiet) ctx.print(`Unlocked '${res.ref}' in kb-daemon RAM (never echoed, never written to disk)`);
    return 0;
  }
  if (sub === 'lock') {
    const args = parseSubArgs(ctx, { string: ['ref'] }, rest);
    const client = await daemonClientFor(ctx);
    const res = await client.lockSecret(args.ref);
    const out = { locked: res.locked === true || res.ok === true, cleared: res.clearedCount ?? res.cleared ?? null };
    if (ctx.json) ctx.printJson(out);
    else if (!ctx.quiet) ctx.print('kb-daemon secret vault locked');
    return 0;
  }
  throw new UsageError(
    `Unknown daemon subcommand '${String(sub)}' (expected list|status|start|stop|prune|unlock|lock)`
  );
}

async function cmdInstance(ctx, argv) {
  const sub = argv[0];
  const rest = argv.slice(1);
  const baseOpts = { home: ctx.kbHome, env: ctx.env, cwd: process.cwd() };

  if (sub === 'bind') {
    const args = parseSubArgs(
      ctx,
      {
        string: ['dir', 'idle-timeout'],
        positional: ['name'],
        minPositional: 1,
      },
      rest
    );
    const instance = validateInstanceName(args.name);
    let idleTimeout;
    if (args['idle-timeout'] !== undefined) {
      const parsed = parseIdleTimeout(args['idle-timeout'], {
        allowDisabled: true,
        allowUnset: false,
      });
      idleTimeout = parsed.normalized;
    }
    const { upsertBinding } = await loadRegistries();
    const dir = args.dir !== undefined ? path.resolve(args.dir) : process.cwd();
    const result = upsertBinding(
      {
        dir,
        instance,
        ...(idleTimeout !== undefined ? { idleTimeout } : {}),
        updatedAt: new Date().toISOString(),
      },
      baseOpts
    );
    if (ctx.json) {
      ctx.printJson(result);
    } else if (!ctx.quiet) {
      ctx.print(`bound ${result.binding.dir} -> ${result.binding.instance}`);
    }
    return 0;
  }

  if (sub === 'unbind') {
    const args = parseSubArgs(ctx, { string: ['dir'] }, rest);
    const { removeBinding } = await loadRegistries();
    const dir = args.dir !== undefined ? path.resolve(args.dir) : process.cwd();
    const result = removeBinding(dir, baseOpts);
    if (ctx.json) {
      ctx.printJson(result);
    } else if (!ctx.quiet) {
      ctx.print(result.removed ? `unbound ${dir}` : `no binding found for ${dir}`);
    }
    return 0;
  }

  if (sub === 'bindings') {
    parseSubArgs(ctx, {}, rest);
    const { readBindings } = await loadRegistries();
    const rows = readBindings(baseOpts);
    const result = { schemaVersion: 1, kbHome: ctx.kbHome, bindings: rows };
    if (ctx.json) {
      ctx.printJson(result);
    } else if (!ctx.quiet) {
      for (const row of rows) {
        ctx.print(
          `${row.dir} -> ${row.instance}${row.idleTimeout ? ` idleTimeout=${row.idleTimeout}` : ''}`
        );
      }
      if (rows.length === 0) ctx.print('No directory bindings configured.');
    }
    return 0;
  }

  throw new UsageError(`Unknown instance subcommand '${String(sub)}' (expected bind|unbind|bindings)`);
}

async function cmdCatalogInit(ctx, argv) {
  const args = parseSubArgs(
    ctx,
    { string: ['id', 'title', 'trust'], boolean: ['force'], positional: ['dir'], minPositional: 1 },
    argv
  );
  const { initCatalog } = await loadCatalog();
  const res = await initCatalog(path.resolve(args.dir), {
    catalogId: args.id,
    title: args.title,
    trust: args.trust !== undefined ? oneOf(args.trust, TRUST_NAMES, '--trust') : 'local',
    force: args.force === true,
  });
  if (ctx.json) ctx.printJson(res);
  else if (!ctx.quiet) ctx.print(`${res.created ? 'Initialized' : 'Loaded'} catalog ${res.catalog.catalogId} at ${res.path}`);
  return 0;
}

async function cmdCatalogAddEdge(ctx, argv) {
  const args = parseSubArgs(
    ctx,
    { string: ['uri', 'trust', 'pack-id', 'label', 'transport', 'pin'], positional: ['dir'], minPositional: 1 },
    argv
  );
  const edge = {
    uri: requireValue(args.uri, '--uri'),
    trust: oneOf(requireValue(args.trust, '--trust'), TRUST_NAMES, '--trust'),
  };
  if (args['pack-id'] !== undefined) edge.packId = args['pack-id'];
  if (args.label !== undefined) edge.label = args.label;
  if (args.transport !== undefined) edge.transport = oneOf(args.transport, TRANSPORTS, '--transport');
  if (args.pin !== undefined) edge.pinnedRef = args.pin;
  const { addCatalogEdge } = await loadCatalog();
  const res = await addCatalogEdge(path.resolve(args.dir), edge);
  if (ctx.json) ctx.printJson(res);
  else if (!ctx.quiet) ctx.print(`${res.added ? 'Added' : 'Updated'} edge ${edge.uri}`);
  return 0;
}

async function cmdCatalogRemoveEdge(ctx, argv) {
  const args = parseSubArgs(ctx, { string: ['uri'], positional: ['dir'], minPositional: 1 }, argv);
  const uri = requireValue(args.uri, '--uri');
  const { removeCatalogEdge } = await loadCatalog();
  const res = await removeCatalogEdge(path.resolve(args.dir), uri);
  if (ctx.json) ctx.printJson(res);
  else if (!ctx.quiet) ctx.print(res.removed ? `Removed edge ${uri}` : `Edge not found: ${uri}`);
  return 0;
}

async function cmdCatalogValidate(ctx, argv) {
  const args = parseSubArgs(ctx, { boolean: ['strict', 'public-only'], positional: ['dir'], minPositional: 1 }, argv);
  const catalogDir = path.resolve(args.dir);
  const { validateCatalog } = await loadCatalog();
  const res = validateCatalog(catalogDir);
  let links = null;
  if (fs.existsSync(path.join(catalogDir, 'pack.json'))) {
    const { verifyLinks } = await loadLinks();
    links = verifyLinks(catalogDir, {
      strict: args.strict === true,
      publicOnly: args['public-only'] === true,
      currentInstance: ctx.instance,
    });
  }
  let rom = null;
  const romFile = path.join(catalogDir, 'rom.json');
  if (fs.existsSync(romFile)) {
    try {
      const { loadRomManifest } = await loadRomManifestModule();
      const loaded = loadRomManifest(catalogDir);
      rom = { ok: true, romId: loaded.manifest.romId, packId: loaded.manifest.packId, byteLength: loaded.byteLength };
    } catch (err) {
      rom = { ok: false, code: err?.code ?? 'KB_ROM_MANIFEST_INVALID', message: String(err?.message ?? err) };
    }
  }
  const ok = res.ok && (links === null || links.ok) && (rom === null || rom.ok);
  const out = {
    ...res,
    ok,
    ...(links !== null ? { links: { ok: links.ok, counts: links.counts, results: links.results, diagnostics: links.diagnostics } } : {}),
    ...(rom !== null ? { rom } : {}),
  };
  if (ctx.json) ctx.printJson(out);
  else if (!ctx.quiet) {
    ctx.print(`catalog validate ${res.catalogId}: ${ok ? 'OK' : `FAILED (${res.findings.length} finding(s))`}`);
    for (const f of res.findings) ctx.print(`  [${f.code}] ${f.message}`);
    if (links) {
      const c = links.counts;
      ctx.print(`  links: resolved=${c.resolved} tombstoned=${c.tombstoned} unmounted=${c.unmounted} dangling=${c.dangling} unresolvable=${c.unresolvable}`);
    }
    if (rom) {
      ctx.print(rom.ok ? `  rom: ${rom.romId} (${rom.byteLength} B)` : `  rom: FAILED [${rom.code}] ${rom.message}`);
    }
  }
  return ok ? 0 : ERROR_EXIT;
}

async function cmdCatalogDiff(ctx, argv) {
  const args = parseSubArgs(ctx, { positional: ['dirA', 'dirB'], minPositional: 2 }, argv);
  const { readCatalog, diffCatalog } = await loadCatalog();
  const catA = readCatalog(path.resolve(args.dirA));
  const catB = readCatalog(path.resolve(args.dirB));
  const diff = diffCatalog(catA, catB);
  if (ctx.json) ctx.printJson(diff);
  else if (!ctx.quiet) {
    ctx.print(`addedRepos=${diff.addedRepos.length} removedRepos=${diff.removedRepos.length} changedRepos=${diff.changedRepos.length}`);
  }
  return 0;
}

async function cmdCatalogStats(ctx, argv) {
  const args = parseSubArgs(ctx, { positional: ['dir'], minPositional: 1 }, argv);
  const { readCatalog, catalogStats } = await loadCatalog();
  const stats = catalogStats(readCatalog(path.resolve(args.dir)));
  if (ctx.json) ctx.printJson(stats);
  else if (!ctx.quiet) {
    ctx.print(`catalog ${stats.catalogId}: repos=${stats.repoCount} sources=${stats.sourceCount} trust=${stats.trust}`);
  }
  return 0;
}

async function cmdCatalogTree(ctx, argv) {
  const args = parseSubArgs(ctx, { positional: ['dir'], minPositional: 1 }, argv);
  const { readCatalog, catalogTree } = await loadCatalog();
  const tree = catalogTree(readCatalog(path.resolve(args.dir)));
  if (ctx.json) ctx.printJson(tree);
  else if (!ctx.quiet) for (const line of tree.lines) ctx.print(line);
  return 0;
}

async function cmdCachePrune(ctx, argv) {
  const args = parseSubArgs(ctx, { boolean: ['dry-run'] }, argv);
  const [{ readSources }, { pruneOrphanMirrors }] = await Promise.all([
    loadRegistries(),
    loadMirrorGuard(),
  ]);
  const sources = readSources(ctx.homeOpts);
  const result = pruneOrphanMirrors(sources, { ...ctx.homeOpts, dryRun: args['dry-run'] === true });
  if (ctx.json) ctx.printJson(result);
  else if (!ctx.quiet) {
    ctx.print(`cache prune: pruned=${result.pruned.length} kept=${result.kept.length} skipped=${result.skipped.length}`);
  }
  return 0;
}

async function resolvePackDirOption(ctx, args) {
  if (args.dir !== undefined) {
    const { validateLocalDirectory } = await loadMcpRuntime();
    return validateLocalDirectory(args.dir, { label: '--dir' }).realPath;
  }
  if (args.source !== undefined) {
    const [{ readSources }, { validateLocalDirectory }] = await Promise.all([
      loadRegistries(),
      loadMcpRuntime(),
    ]);
    const src = readSources(ctx.homeOpts).find((s) => s.id === args.source);
    if (!src) {
      const err = new Error(`Source '${args.source}' is not registered in sources.jsonl`);
      err.code = 'KB_SOURCE_NOT_FOUND';
      throw err;
    }
    if (src.transport !== 'static-fs') {
      const err = new Error(`Source '${args.source}' must use static-fs transport for local pack operations`);
      err.code = 'KB_INVALID_TRANSPORT';
      throw err;
    }
    return validateLocalDirectory(src.uri, { label: 'source uri' }).realPath;
  }
  throw new UsageError('Provide either --dir <pack> or --source <id>');
}

async function cmdPackLint(ctx, argv) {
  const args = parseSubArgs(
    ctx,
    { string: ['dir', 'source', 'instance'], boolean: ['strict', 'public-only'] },
    argv
  );
  const effectiveInstance =
    args.instance !== undefined ? validateInstanceName(args.instance) : ctx.instance;
  const effectiveCtx =
    args.instance !== undefined
      ? { ...ctx, instance: effectiveInstance, homeOpts: { ...ctx.homeOpts, instance: effectiveInstance } }
      : ctx;
  const packDir = await resolvePackDirOption(effectiveCtx, args);
  const [mod, { verifyLinks }] = await Promise.all([
    import('../../scripts/check-prose-in-json.mjs'),
    loadLinks(),
  ]);
  const proseResult = mod.lintPack(packDir);
  const linkResult = verifyLinks(packDir, {
    strict: args.strict === true,
    publicOnly: args['public-only'] === true,
    currentInstance: effectiveInstance,
  });
  const ok = proseResult.ok && linkResult.ok;
  const result = {
    ...proseResult,
    ok,
    links: {
      ok: linkResult.ok,
      strict: linkResult.strict,
      publicOnly: linkResult.publicOnly,
      counts: linkResult.counts,
      results: linkResult.results,
      diagnostics: linkResult.diagnostics,
    },
  };
  if (ctx.json) {
    ctx.printJson(result);
  } else if (!ctx.quiet) {
    const lc = linkResult.counts;
    if (ok) {
      ctx.print(
        `pack lint: OK (${proseResult.filesScanned} files, 0 findings; links resolved=${lc.resolved} tombstoned=${lc.tombstoned} unmounted=${lc.unmounted} dangling=${lc.dangling})`
      );
    } else {
      ctx.print(
        `pack lint: FAILED (${proseResult.findings.length} finding(s); links dangling=${lc.dangling})`
      );
      for (const f of proseResult.findings) ctx.print(`  [${f.rule}] ${f.file} ${f.path}: ${f.message}`);
      for (const item of linkResult.results) {
        if (item.state === 'dangling') {
          ctx.print(`  [${item.code ?? 'dangling'}] ${item.from}:${item.line} -> ${item.to}: ${item.message ?? 'dangling'}`);
        }
      }
    }
    for (const d of linkResult.diagnostics) {
      ctx.print(`  [${d.code}] ${d.file ?? ''} ${d.entryId ?? ''}: ${d.message}`);
    }
  }
  return ok ? 0 : ERROR_EXIT;
}

async function cmdIndexRebuild(ctx, argv) {
  const args = parseSubArgs(ctx, { string: ['dir', 'source'] }, argv);
  const [packDir, { buildPackIndexes }] = await Promise.all([
    resolvePackDirOption(ctx, args),
    loadIndexer(),
  ]);
  const built = buildPackIndexes(packDir, { write: true });
  const result = {
    ok: true,
    packId: built.pack.packId,
    packDir,
    entryCount: built.entries.length,
    categoryCount: built.categories.length,
    tagCount: built.tags.length,
    phraseCount: built.phrases.length,
    linkCount: built.links.length,
  };
  if (ctx.json) ctx.printJson(result);
  else if (!ctx.quiet) {
    ctx.print(`index rebuild: ${result.packId} entries=${result.entryCount} categories=${result.categoryCount} tags=${result.tagCount} phrases=${result.phraseCount} links=${result.linkCount}`);
  }
  return 0;
}

export async function statsCost(ctx = {}) {
  const mod = await import('../../scripts/check-cost-budget.mjs');
  return mod.runCostBudget();
}

async function cmdStats(ctx, argv) {
  const args = parseSubArgs(ctx, { boolean: ['cost'] }, argv);
  if (args.cost !== true) throw new UsageError('Usage: kb stats --cost [--json]');
  const [report, { approxTokens }] = await Promise.all([statsCost(ctx), loadMcpTools()]);
  const metrics = report.metrics ?? report;
  if (ctx.json) {
    ctx.printJson({
      ok: report.ok,
      ...metrics,
      metrics,
      ceilings: report.ceilings,
      failures: report.failures,
    });
  } else if (!ctx.quiet) {
    ctx.print(`tools/list: ${metrics.toolsListBytes} B (~${approxTokens(metrics.toolsListBytes)} tokens)`);
    ctx.print(`entry density D1: ${Number(metrics.entryDensityBytes).toFixed(1)} B`);
    ctx.print(`warm payload bytes P50=${metrics.warmP50} P95=${metrics.warmP95}`);
    ctx.print(`cold CLI start ms P50=${Number(metrics.coldP50).toFixed(1)} P95=${Number(metrics.coldP95).toFixed(1)}`);
  }
  return 0;
}

async function cmdRomList(ctx, argv) {
  parseSubArgs(ctx, {}, argv);
  const [{ readRomRegistry }, { readSources }, { discoverRomManifest }] = await Promise.all([
    loadRomRun(),
    loadRegistries(),
    loadRomManifestModule(),
  ]);
  const registered = readRomRegistry({ home: ctx.kbHome, env: ctx.env });
  const discovered = [];
  for (const src of readSources(ctx.homeOpts)) {
    if (src.transport !== 'static-fs' || typeof src.uri !== 'string') continue;
    try {
      const loaded = discoverRomManifest(src.uri);
      if (loaded && loaded.manifest) {
        discovered.push({
          sourceId: src.id,
          romId: loaded.manifest.romId,
          packId: loaded.manifest.packId,
          version: loaded.manifest.version,
          maxTrust: loaded.manifest.maxTrust,
          secretPlane: loaded.manifest.secretPlane === true,
          publicExportPolicy: loaded.manifest.publicExportPolicy ?? 'allow',
        });
      }
    } catch {
      // Skip invalid or inaccessible sibling rom.json during list
    }
  }
  const payload = { kbHome: ctx.kbHome, registered, discovered };
  if (ctx.json) {
    ctx.printJson(payload);
  } else if (!ctx.quiet) {
    ctx.print(`registered roms: ${registered.length}; discovered rom packs: ${discovered.length}`);
    for (const item of registered) {
      ctx.print(`  ${item.romId}  ${item.enabled ? 'enabled' : 'disabled'}  ${item.binary}`);
    }
    for (const item of discovered) {
      ctx.print(`  pack ${item.romId}  packId=${item.packId}  maxTrust=${item.maxTrust}  source=${item.sourceId}`);
    }
  }
  return 0;
}

async function cmdRomValidate(ctx, argv) {
  const args = parseSubArgs(ctx, { positional: ['dir'], minPositional: 1 }, argv);
  const { loadRomManifest } = await loadRomManifestModule();
  const loaded = loadRomManifest(path.resolve(args.dir));
  const payload = {
    ok: true,
    path: loaded.path,
    romId: loaded.manifest.romId,
    packId: loaded.manifest.packId,
    byteLength: loaded.byteLength,
    manifest: loaded.manifest,
  };
  if (ctx.json) ctx.printJson(payload);
  else if (!ctx.quiet) {
    ctx.print(`rom validate ${payload.romId}: OK (${payload.byteLength} B)`);
  }
  return 0;
}

async function cmdRomRun(ctx, argv) {
  const sepIdx = argv.indexOf('--');
  const head = sepIdx === -1 ? argv : argv.slice(0, sepIdx);
  const tail = sepIdx === -1 ? [] : argv.slice(sepIdx + 1);
  const args = parseSubArgs(
    ctx,
    { positional: ['romId'], minPositional: 1, allowExtraPositional: true },
    head
  );
  const extraArgs = [...args._.slice(1), ...tail];
  const { runRom } = await loadRomRun();
  const res = await runRom(args.romId, extraArgs, {
    home: ctx.kbHome,
    env: ctx.env,
  });
  if (ctx.json) {
    ctx.printJson(res);
  } else {
    if (res.stdout) ctx.stdout.write(res.stdout);
    if (res.stderr) ctx.stderr.write(res.stderr);
  }
  return res.exitCode;
}

async function cmdRom(ctx, argv) {
  const sub = argv[0];
  if (sub === 'list') return await cmdRomList(ctx, argv.slice(1));
  if (sub === 'validate') return await cmdRomValidate(ctx, argv.slice(1));
  if (sub === 'run') return await cmdRomRun(ctx, argv.slice(1));
  throw new UsageError('Usage: kb rom list [--json] | kb rom validate <dir> [--json] | kb rom run <romId> [-- <args...>]');
}

async function cmdMcp(ctx, argv = []) {
  const args = parseSubArgs(ctx, { boolean: ['structured-json'] }, argv);
  const structuredJson =
    args['structured-json'] === true ||
    ctx.env?.KB_MCP_STRUCTURED_JSON === '1';
  const [{ packageVersion, runStdioServer }, dispatcher] = await Promise.all([
    loadStdioServer(),
    ensureDispatcher(ctx),
  ]);
  const server = runStdioServer({
    input: ctx.stdin,
    output: ctx.stdout,
    log: ctx.quiet ? () => {} : (entry) => ctx.stderr.write(`${JSON.stringify(entry)}\n`),
    dispatcher,
    version: packageVersion(),
    instance: ctx.instance,
    serverName: ctx.instance === 'default' ? 'kb' : `kb-${ctx.instance}`,
    structuredJson,
  });
  await server.done;
  return 0;
}

function normalizeCliError(err) {
  if (err instanceof UsageError) return err;
  const code = typeof err?.code === 'string' && err.code.length > 0 ? err.code : 'KB_INTERNAL_ERROR';
  const wrapped = new Error(String(err?.message ?? err));
  wrapped.code = code;
  return wrapped;
}

export async function runCli(argv, opts = {}) {
  const stdout = opts.stdout ?? process.stdout;
  const stderr = opts.stderr ?? process.stderr;
  const stdin = opts.stdin ?? process.stdin;
  const env = opts.env ?? process.env;
  let parsedGlobal;
  try {
    parsedGlobal = splitGlobal(argv);
  } catch (err) {
    stderr.write(`kb: error: ${err.message} [KB_USAGE]\n`);
    return USAGE_EXIT;
  }
  const { global, rest } = parsedGlobal;
  const explicitHome = opts.home ?? global.home;
  const kbHome = resolveKbHome({ home: explicitHome, env });
  const ctx = {
    stdout,
    stderr,
    stdin,
    env,
    kbHome,
    tmpRoot: global.tmpRoot,
    json: global.json === true,
    quiet: global.quiet === true,
    homeExplicit: explicitHome !== undefined,
    print(line) {
      if (!this.quiet) stdout.write(`${line}\n`);
    },
    printJson(data) {
      stdout.write(`${JSON.stringify(data, null, 2)}\n`);
    },
  };

  try {
    if (global.version === true) {
      const { formatVersionString, resolveBuildInfo } = await loadVersion();
      if (ctx.json) {
        const info = resolveBuildInfo();
        ctx.printJson({
          version: info.version,
          commit: info.commit,
          shortCommit: info.shortCommit,
        });
      } else {
        stdout.write(`${formatVersionString()}\n`);
      }
      return 0;
    }
    if (global.help === true || rest.length === 0) {
      stdout.write(HELP);
      return rest.length === 0 && global.help !== true ? USAGE_EXIT : 0;
    }
    const [command, ...rawCommandArgv] = rest;
    if (command === 'help' || command === '--help') {
      stdout.write(HELP);
      return 0;
    }
    if (command === 'version' || command === '--version') {
      const { formatVersionString, resolveBuildInfo } = await loadVersion();
      if (ctx.json) {
        const info = resolveBuildInfo();
        ctx.printJson({
          version: info.version,
          commit: info.commit,
          shortCommit: info.shortCommit,
        });
      } else {
        stdout.write(`${formatVersionString()}\n`);
      }
      return 0;
    }
    let commandArgv = rawCommandArgv;
    let subInstance;
    if (['daemon', 'mcp', 'doctor', 'bootstrap'].includes(command)) {
      const extracted = extractSubInstanceOption(commandArgv);
      subInstance = extracted.instance;
      commandArgv = extracted.argv;
    }
    const explicitInstanceChoice =
      subInstance !== undefined ? subInstance : global.instance;
    const { resolveInstanceSelection } = await loadRegistries();
    const selection = resolveInstanceSelection({
      home: kbHome,
      env,
      ...(explicitInstanceChoice !== undefined ? { instance: explicitInstanceChoice } : {}),
      cwd: opts.cwd ?? process.cwd(),
    });
    ctx.instance = selection.instance;
    ctx.instanceSource = selection.source;
    ctx.instanceExplicit = explicitInstanceChoice !== undefined;
    ctx.instanceWarnings = selection.warnings;
    ctx.instanceInfo = selection.info;
    ctx.homeOpts = Object.freeze({ home: kbHome, env, instance: selection.instance });
    ctx.wall = null;
    ctx.factory = null;
    ctx.dispatcher = null;

    switch (command) {
      case 'catalog': {
        const sub = commandArgv[0];
        if (sub === 'list') return await cmdCatalogList(ctx, commandArgv.slice(1));
        if (sub === 'brief') return await cmdCatalogBrief(ctx, commandArgv.slice(1));
        if (sub === 'facets') return await cmdCatalogFacets(ctx, commandArgv.slice(1));
        if (sub === 'context') return await cmdCatalogContext(ctx, commandArgv.slice(1));
        if (sub === 'init') return await cmdCatalogInit(ctx, commandArgv.slice(1));
        if (sub === 'add-edge') return await cmdCatalogAddEdge(ctx, commandArgv.slice(1));
        if (sub === 'remove-edge') return await cmdCatalogRemoveEdge(ctx, commandArgv.slice(1));
        if (sub === 'validate') return await cmdCatalogValidate(ctx, commandArgv.slice(1));
        if (sub === 'diff') return await cmdCatalogDiff(ctx, commandArgv.slice(1));
        if (sub === 'stats') return await cmdCatalogStats(ctx, commandArgv.slice(1));
        if (sub === 'tree') return await cmdCatalogTree(ctx, commandArgv.slice(1));
        throw new UsageError(
          'Usage: kb catalog list|brief|facets|init|add-edge|remove-edge|validate|diff|stats|tree|context'
        );
      }
      case 'cache':
        if (commandArgv[0] === 'prune') return await cmdCachePrune(ctx, commandArgv.slice(1));
        throw new UsageError('Usage: kb cache prune [--dry-run] [--json]');
      case 'pack':
        if (commandArgv[0] === 'lint') return await cmdPackLint(ctx, commandArgv.slice(1));
        throw new UsageError('Usage: kb pack lint [--dir <pack> | --source <id>] [--strict] [--public-only] [--json]');
      case 'index':
        if (commandArgv[0] === 'rebuild') return await cmdIndexRebuild(ctx, commandArgv.slice(1));
        throw new UsageError('Usage: kb index rebuild [--dir <pack> | --source <id>] [--json]');
      case 'context':
        return await cmdCatalogContext(ctx, commandArgv);
      case 'stats':
        return await cmdStats(ctx, commandArgv);
      case 'source':
        return await cmdSource(ctx, commandArgv);
      case 'entry':
        return await cmdEntry(ctx, commandArgv);
      case 'sync':
        return await cmdSync(ctx, commandArgv);
      case 'bootstrap':
        return await cmdBootstrap(ctx, commandArgv);
      case 'doctor':
        return await cmdDoctor(ctx, commandArgv);
      case 'update':
        return await cmdUpdate(ctx, commandArgv);
      case 'instance':
        return await cmdInstance(ctx, commandArgv);
      case 'daemon':
        return await cmdDaemon(ctx, commandArgv);
      case 'rom':
        return await cmdRom(ctx, commandArgv);
      case 'mcp':
        return await cmdMcp(ctx, commandArgv);
      default:
        throw new UsageError(`Unknown command '${command}' (run: kb --help)`);
    }
  } catch (err) {
    const normalized = normalizeCliError(err);
    if (ctx.json) {
      stdout.write(`${JSON.stringify({ ok: false, error: { code: normalized.code, message: normalized.message } }, null, 2)}\n`);
    } else {
      stderr.write(`kb: error: ${normalized.message}${normalized.code ? ` [${normalized.code}]` : ''}\n`);
    }
    return normalized instanceof UsageError ? USAGE_EXIT : ERROR_EXIT;
  }
}
