import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { serializeLine1Header } from '../core/header.mjs';
import { serializeJsonl } from '../core/jsonl.mjs';
import {
  BACKEND_TRANSPORT_MAP,
  PHRASES_MAX_ITEMS,
  PHRASE_MAX_LENGTH,
  REASON_CODES,
  TITLE_MAX_LENGTH,
  assertValidSchema,
  reasonCodeFor,
  validateSchema,
} from '../core/schemas.mjs';
import { deriveSummary, extractLineRange, extractSection, scanMarkdown } from '../core/markdown-scan.mjs';
import {
  KB_SEARCH_DEFAULT_LIMIT,
  KB_SEARCH_MAX_LIMIT,
  applyGlobalPage,
  compareEntries,
  defaultSortOrder,
  resolveSortBy,
  sortKeyForEntry,
} from '../pack/query.mjs';
import {
  computeIndexRevision,
  computeQueryHash,
  cursorMatchesBinding,
  decodeCursor,
  encodeCursor,
} from '../pack/cursor.mjs';
import {
  listBatteries,
  pinSource,
  readEndpoints,
  readSources,
  removeSource,
  toggleSource,
  updateSource,
  upsertSource,
} from '../config/registries.mjs';
import { wrapUntrustedEntry } from '../pack/envelope.mjs';
import { buildPackIndexes } from '../pack/indexer.mjs';
import { redactTargets, redactText } from '../pack/links.mjs';
import {
  canTombstone,
  compareTrust,
  effectiveTrust,
  normalizeTrust,
  validateEntryId,
  validatePackId,
} from '../pack/trust.mjs';
import { initLocalBareRepo } from '../drivers/git-driver.mjs';
import { assertNoPrototypeKeys, validateSourceConfig } from '../drivers/normalize.mjs';
import { runHardenedGit } from '../security/git-runner.mjs';
import { assertMirrorDeletable, removeMirrorSafely, resolveMirrorPath } from '../security/mirror-guard.mjs';
import { extractOrigin } from '../security/ssrf-guard.mjs';
import { TokenWall, TokenWallError, runGuardedMutation } from './token-wall.mjs';
import {
  CORE_TOOLS_MAX,
  TOOLS_LIST_MAX_BYTES,
  assertCoreToolBudget,
} from '../rom/endpoint.mjs';
import {
  assertPathInsideWorkspace,
  canonicalizeWorkspaceRoot,
  createDriverFactory,
  createRuntimeDaemonClient,
  findSourceById,
  isRemoteSource,
  kbHomeOf,
  resolveToolProfile,
  validateLocalDirectory,
} from './runtime.mjs';

export { CORE_TOOLS_MAX, TOOLS_LIST_MAX_BYTES, assertCoreToolBudget };
export const CORE_TOOL_COUNT = CORE_TOOLS_MAX;
export const KB_READ_DEFAULT_MAX_BYTES = 8_192;
export const KB_READ_MAX_BYTES = 16_384;
export const KB_READ_OUTLINE_MAX_BYTES = 2_048;
export const TRUST_ENUM = Object.freeze(['official', 'team', 'project', 'personal', 'local']);
export const LEAN_SEARCH_FIELDS = Object.freeze([
  'id',
  'title',
  'category',
  'tags',
  'trust',
  'updatedAt',
  'byteLength',
]);
export const ENVELOPE_META_SYMBOL = Symbol.for('kb.envelopeMeta');
export const MCP_ENFORCE_PROFILE_SYMBOL = Symbol.for('kb.mcpEnforceProfile');

export function approxTokens(bytes) {
  return Math.ceil(Number(bytes) / 4);
}

export function attachEnvelopeMeta(payload, meta) {
  if (payload && typeof payload === 'object') {
    Object.defineProperty(payload, ENVELOPE_META_SYMBOL, {
      value: Object.freeze({ ...meta }),
      enumerable: false,
      configurable: true,
    });
  }
  return payload;
}

export function envelopeMetaOf(payload) {
  return payload && typeof payload === 'object' ? payload[ENVELOPE_META_SYMBOL] : undefined;
}

export function buildEnvelopeMeta(payloadText, meta = {}) {
  const bytes = Buffer.byteLength(payloadText, 'utf8');
  const envelope = {
    bytes,
    approxTokens: approxTokens(bytes),
    truncated: meta.truncated === true,
    truncatedBy: meta.truncated === true ? meta.truncatedBy ?? 'limit' : null,
  };
  if (meta.totalMatches !== undefined) envelope.totalMatches = meta.totalMatches;
  if (meta.truncated === true && typeof meta.nextCursor === 'string' && meta.nextCursor.length > 0) {
    envelope.nextCursor = meta.nextCursor;
  }
  return envelope;
}

export class ToolError extends Error {
  constructor(message, { code = 'KB_TOOL_ERROR' } = {}) {
    super(message);
    this.name = 'ToolError';
    this.code = code;
  }
}

const NULLABLE_STRING = Object.freeze({
  oneOf: Object.freeze([Object.freeze({ type: 'string' }), Object.freeze({ type: 'null' })]),
});
const STRING_LIST = Object.freeze({
  type: 'array',
  items: Object.freeze({ type: 'string' }),
});
const PHRASE_LIST = Object.freeze({
  type: 'array',
  items: Object.freeze({ type: 'string', maxLength: PHRASE_MAX_LENGTH }),
  maxItems: PHRASES_MAX_ITEMS,
});
const SAFE_REF = {
  type: 'string',
  pattern: '^[A-Za-z0-9][A-Za-z0-9._/-]*$',
};
const DRY_RUN_PROPS = Object.freeze({
  dryRun: Object.freeze({ type: 'boolean' }),
  dryRunToken: Object.freeze({ type: 'string', pattern: '^[0-9a-f]{64}$' }),
});
const CONFIRM_PROP = Object.freeze({ type: 'string', minLength: 1, maxLength: 256 });
const TOOL_SURFACE_MAP = new Map();

export function validateToolSurface(surface) {
  const result = validateSchema('toolSurface', surface);
  if (!result.ok) {
    const detail = result.errors.map((e) => `${e.path} ${e.message}`).join('; ');
    throw new ToolError(`Invalid tool surface: ${detail}`, {
      code: 'KB_TOOL_SURFACE_INVALID',
    });
  }
  return Object.freeze({
    ...surface,
    requiresScope: Object.freeze([...surface.requiresScope]),
  });
}

function defineTool(name, description, properties, required, surface) {
  const validated = validateToolSurface({ name, ...surface });
  TOOL_SURFACE_MAP.set(name, validated);
  return Object.freeze({
    name,
    description,
    inputSchema: Object.freeze({
      type: 'object',
      additionalProperties: false,
      required: Object.freeze([...required]),
      properties: Object.freeze(properties),
    }),
  });
}

const ID_PROP = Object.freeze({ type: 'string', pattern: '^[a-z0-9][a-z0-9._-]*$' });
const SOURCE_ID_PROP = Object.freeze({ type: 'string' });
const ENTRY_ID_PROP = Object.freeze({ type: 'string' });

export const CORE_MCP_TOOLS = Object.freeze([
  defineTool(
    'kb_sources_list',
    'List sources and packs.',
    {
      profile: { type: 'string', minLength: 1, maxLength: 128 },
      enabledOnly: { type: 'boolean' },
    },
    [],
    { access: 'read', requiresScope: ['instance'], confirm: 'none', workspaceBound: false }
  ),
  defineTool(
    'kb_search',
    'Search entry metadata with paging.',
    {
      sourceId: SOURCE_ID_PROP,
      allSources: { type: 'boolean' },
      text: { type: 'string' },
      category: { type: 'string' },
      tag: { type: 'string' },
      tags: STRING_LIST,
      minTrust: { type: 'string', enum: TRUST_ENUM },
      status: { type: 'string', enum: Object.freeze(['active', 'draft', 'deprecated']) },
      phrase: { type: 'string' },
      updatedAfter: { type: 'string' },
      updatedBefore: { type: 'string' },
      sortBy: { type: 'string', enum: Object.freeze(['relevance', 'updatedAt', 'title', 'id', 'trust']) },
      fields: { type: 'array', items: { type: 'string' } },
      limit: { type: 'integer', minimum: 1, maximum: KB_SEARCH_MAX_LIMIT },
      offset: { type: 'integer', minimum: 0 },
      maxBytes: { type: 'integer', minimum: 1, maximum: KB_READ_MAX_BYTES },
      cursor: { type: 'string' },
      includeTombstoned: { type: 'boolean' },
      publicOnly: { type: 'boolean' },
    },
    [],
    { access: 'read', requiresScope: ['sourceId'], confirm: 'none', workspaceBound: false }
  ),
  defineTool(
    'kb_read',
    'Read an entry under an untrusted envelope.',
    {
      sourceId: SOURCE_ID_PROP,
      entryId: ENTRY_ID_PROP,
      outline: { type: 'boolean' },
      section: { type: 'string' },
      lineRange: { type: 'string' },
      maxBytes: { type: 'integer', minimum: 1, maximum: KB_READ_MAX_BYTES },
      cursor: { type: 'string' },
      publicOnly: { type: 'boolean' },
    },
    ['sourceId', 'entryId'],
    { access: 'read', requiresScope: ['sourceId', 'entryId'], confirm: 'none', workspaceBound: false }
  ),
  defineTool(
    'kb_context',
    'Fill a token budget from briefs and outlines.',
    {
      budget: { type: 'integer', minimum: 1 },
      sourceId: SOURCE_ID_PROP,
    },
    [],
    { access: 'read', requiresScope: ['sourceId', 'entryId'], confirm: 'none', workspaceBound: false }
  ),
  defineTool(
    'kb_sync',
    'Sync sources.',
    { sourceId: SOURCE_ID_PROP, allSources: { type: 'boolean' }, ...DRY_RUN_PROPS },
    [],
    { access: 'sync', requiresScope: ['sourceId'], confirm: 'none', workspaceBound: true }
  ),
  defineTool(
    'kb_source_init',
    'Init a local git source.',
    {
      id: ID_PROP,
      dir: { type: 'string' },
      packId: ID_PROP,
      title: { type: 'string', maxLength: TITLE_MAX_LENGTH },
      confirm: CONFIRM_PROP,
      ...DRY_RUN_PROPS,
    },
    ['id', 'dir'],
    { access: 'write', requiresScope: ['workspaceRoot'], confirm: 'exact-id', workspaceBound: true }
  ),
  defineTool(
    'kb_source_add',
    'Add a source.',
    {
      id: ID_PROP,
      backend: { type: 'string', enum: Object.freeze(['static', 'dynamic', 'git']) },
      transport: {
        type: 'string',
        enum: Object.freeze(['static-http', 'static-fs', 'rest-api', 'git-local', 'git-remote']),
      },
      uri: { type: 'string' },
      trust: { type: 'string', enum: TRUST_ENUM },
      mode: { type: 'string', enum: Object.freeze(['ro', 'rw']) },
      enabled: { type: 'boolean' },
      packId: ID_PROP,
      pinnedRef: Object.freeze({ oneOf: Object.freeze([SAFE_REF, Object.freeze({ type: 'null' })]) }),
      authRef: NULLABLE_STRING,
      tags: STRING_LIST,
      label: { type: 'string' },
      originAllowlist: { type: 'array', items: { type: 'string' } },
      timeoutMs: { type: 'integer', minimum: 100, maximum: 300000 },
      confirm: CONFIRM_PROP,
      ...DRY_RUN_PROPS,
    },
    ['id', 'backend', 'transport', 'uri', 'trust', 'mode'],
    { access: 'write', requiresScope: ['sourceId', 'workspaceRoot'], confirm: 'exact-id', workspaceBound: true }
  ),
  defineTool(
    'kb_source_update',
    'Update a source.',
    {
      id: SOURCE_ID_PROP,
      label: { type: 'string' },
      tags: STRING_LIST,
      timeoutMs: { type: 'integer', minimum: 100, maximum: 300000 },
      pinnedRef: Object.freeze({ oneOf: Object.freeze([SAFE_REF, Object.freeze({ type: 'null' })]) }),
      enabled: { type: 'boolean' },
      confirm: CONFIRM_PROP,
      ...DRY_RUN_PROPS,
    },
    ['id'],
    { access: 'write', requiresScope: ['sourceId'], confirm: 'exact-id', workspaceBound: true }
  ),
  defineTool(
    'kb_source_doctor',
    'Check source health.',
    { id: SOURCE_ID_PROP },
    ['id'],
    { access: 'read', requiresScope: ['sourceId'], confirm: 'none', workspaceBound: false }
  ),
  defineTool(
    'kb_source_remove',
    'Remove a source.',
    { id: SOURCE_ID_PROP, confirm: CONFIRM_PROP, ...DRY_RUN_PROPS },
    ['id'],
    { access: 'destructive', requiresScope: ['sourceId'], confirm: 'exact-id', workspaceBound: true }
  ),
  defineTool(
    'kb_source_pin',
    'Pin a source ref.',
    {
      id: SOURCE_ID_PROP,
      pinnedRef: { oneOf: Object.freeze([SAFE_REF, Object.freeze({ type: 'null' })]) },
      confirm: CONFIRM_PROP,
      ...DRY_RUN_PROPS,
    },
    ['id', 'pinnedRef'],
    { access: 'write', requiresScope: ['sourceId'], confirm: 'exact-id', workspaceBound: true }
  ),
  defineTool(
    'kb_source_toggle',
    'Toggle a source.',
    { id: SOURCE_ID_PROP, enabled: { type: 'boolean' }, confirm: CONFIRM_PROP, ...DRY_RUN_PROPS },
    ['id', 'enabled'],
    { access: 'write', requiresScope: ['sourceId'], confirm: 'exact-id', workspaceBound: true }
  ),
  defineTool(
    'kb_entry_save',
    'Save an entry.',
    {
      sourceId: SOURCE_ID_PROP,
      entryId: ENTRY_ID_PROP,
      title: { type: 'string', maxLength: TITLE_MAX_LENGTH },
      category: { type: 'string' },
      tags: STRING_LIST,
      phrases: PHRASE_LIST,
      bodyMd: { type: 'string' },
      status: { type: 'string', enum: Object.freeze(['active', 'draft', 'deprecated']) },
      version: { type: 'string' },
      aliases: STRING_LIST,
      updatedAt: { type: 'string', format: 'date-time' },
      path: { type: 'string' },
      branch: { type: 'string' },
      ifSha256: { type: 'string' },
      ifAbsent: { type: 'boolean' },
      confirm: CONFIRM_PROP,
      ...DRY_RUN_PROPS,
    },
    ['sourceId', 'entryId', 'title', 'category', 'bodyMd'],
    { access: 'write', requiresScope: ['sourceId', 'entryId', 'workspaceRoot'], confirm: 'exact-id', workspaceBound: true }
  ),
  defineTool(
    'kb_entry_remove',
    'Remove an entry.',
    {
      sourceId: SOURCE_ID_PROP,
      entryId: ENTRY_ID_PROP,
      reason: { type: 'string' },
      replacedBy: { type: 'string' },
      targetTrust: { type: 'string', enum: TRUST_ENUM },
      emitterTrust: { type: 'string', enum: TRUST_ENUM },
      branch: { type: 'string' },
      confirm: CONFIRM_PROP,
      ...DRY_RUN_PROPS,
    },
    ['sourceId', 'entryId'],
    { access: 'destructive', requiresScope: ['sourceId', 'entryId'], confirm: 'exact-id', workspaceBound: true }
  ),
]);

export const TOOL_SURFACES = Object.freeze(Object.fromEntries(TOOL_SURFACE_MAP.entries()));
export const CORE_TOOL_NAMES = Object.freeze(CORE_MCP_TOOLS.map((t) => t.name));
const TOOL_BY_NAME = new Map(CORE_MCP_TOOLS.map((t) => [t.name, t]));

assertCoreToolBudget(CORE_MCP_TOOLS);

export function toolsForProfile(profile = 'read-only', tools = CORE_MCP_TOOLS) {
  const selected =
    profile === 'write'
      ? tools
      : Object.freeze(
          tools.filter((tool) => TOOL_SURFACE_MAP.get(tool.name)?.access === 'read')
        );
  assertCoreToolBudget(selected);
  return selected;
}

const LEAN_ENTRY_KEYS = Object.freeze([
  'id',
  'packId',
  'sourceId',
  'trust',
  'effectiveTrust',
  'title',
  'category',
  'tags',
  'phrases',
  'updatedAt',
  'byteLength',
  'status',
  'version',
  'aliases',
  'path',
  'sha256',
  'tombstoned',
]);

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function leanEntry(entry) {
  const out = {};
  if (!isPlainObject(entry)) return out;
  for (const key of LEAN_ENTRY_KEYS) {
    if (entry[key] !== undefined) out[key] = entry[key];
  }
  return out;
}

function assertNoBodyMd(value, label) {
  if (Array.isArray(value)) {
    for (const item of value) assertNoBodyMd(item, label);
    return;
  }
  if (!isPlainObject(value)) return;
  if (Object.prototype.hasOwnProperty.call(value, 'bodyMd')) {
    throw new ToolError(`${label} must never expose bodyMd; use kb_read for framed bodies`, {
      code: 'KB_BODY_LEAK_REJECTED',
    });
  }
  for (const key of Object.keys(value)) assertNoBodyMd(value[key], label);
}

export function validateToolArgs(toolDef, args) {
  if (!isPlainObject(args)) {
    throw new ToolError(`Tool '${toolDef.name}' arguments must be a JSON object`, {
      code: 'KB_INVALID_TOOL_ARGS',
    });
  }
  try {
    assertNoPrototypeKeys(args, '$');
  } catch (err) {
    throw new ToolError(`Prohibited prototype key in tool arguments: ${err.message}`, {
      code: 'KB_PROTOTYPE_KEY',
    });
  }
  const result = validateSchema(toolDef.inputSchema, args);
  if (!result.ok) {
    const detail = result.errors.map((e) => `${e.path} ${e.message}`).join('; ');
    throw new ToolError(`Invalid arguments for '${toolDef.name}': ${detail}`, {
      code: 'KB_INVALID_TOOL_ARGS',
    });
  }
  return args;
}

export function normalizeToolError(err) {
  if (err instanceof ToolError) return err;
  if (err instanceof TokenWallError) return new ToolError(err.message, { code: err.code });
  const code = typeof err?.code === 'string' && err.code.length > 0 ? err.code : 'KB_INTERNAL_ERROR';
  return new ToolError(String(err?.message ?? err), { code });
}

function isSafeGitRef(ref) {
  return (
    typeof ref === 'string' &&
    ref.length > 0 &&
    ref.length <= 256 &&
    !ref.startsWith('-') &&
    !ref.includes('..') &&
    !ref.includes('@{') &&
    !ref.endsWith('/') &&
    !ref.endsWith('.lock') &&
    !/[\0\r\n\s\\~^:?*[\]]/.test(ref) &&
    /^[A-Za-z0-9][A-Za-z0-9._/-]*$/.test(ref)
  );
}

function buildCommitEditor(tmpBase) {
  const scriptPath = path.join(tmpBase, 'write-msg.mjs');
  fs.writeFileSync(
    scriptPath,
    [
      "import fs from 'node:fs';",
      'const target = process.argv[2];',
      'if (!target) process.exit(1);',
      "fs.writeFileSync(target, 'kb: initialize pack skeleton\\n', 'utf8');",
      '',
    ].join('\n'),
    { encoding: 'utf8', mode: 0o700 }
  );
  if (process.platform === 'win32') {
    const wrapper = path.join(tmpBase, 'editor.cmd');
    fs.writeFileSync(wrapper, `@echo off\r\n"${process.execPath}" "${scriptPath}" %*\r\n`, {
      encoding: 'utf8',
      mode: 0o700,
    });
    return wrapper;
  }
  const wrapper = path.join(tmpBase, 'editor.sh');
  const node = process.execPath.replace(/'/g, "'\\''");
  const script = scriptPath.replace(/'/g, "'\\''");
  fs.writeFileSync(wrapper, `#!/bin/sh\nexec '${node}' '${script}' "$1"\n`, { encoding: 'utf8', mode: 0o700 });
  fs.chmodSync(wrapper, 0o700);
  return wrapper;
}

export async function seedSkeletonPack(bareDir, { packId, title }) {
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-init-'));
  const workDir = path.join(tmpBase, 'work');
  const gitOpts = { transport: 'git-local', cwd: workDir };
  try {
    await runHardenedGit(['clone', '--no-recurse-submodules', '--', bareDir, workDir], { transport: 'git-local' });
    const manifest = {
      schemaVersion: 1,
      packId,
      title,
      version: '1.0.0',
      trust: 'local',
      entryCount: 0,
      updatedAt: new Date().toISOString(),
    };
    fs.writeFileSync(path.join(workDir, 'pack.jsonl'), serializeJsonl([manifest], { schema: 'pack' }), 'utf8');
    buildPackIndexes(workDir, { write: true });
    await runHardenedGit(['add', '--all'], gitOpts);
    await runHardenedGit(['commit'], {
      ...gitOpts,
      env: {
        ...process.env,
        GIT_EDITOR: buildCommitEditor(tmpBase),
        GIT_AUTHOR_NAME: 'KB Microkernel',
        GIT_AUTHOR_EMAIL: 'kb@local.invalid',
        GIT_COMMITTER_NAME: 'KB Microkernel',
        GIT_COMMITTER_EMAIL: 'kb@local.invalid',
      },
    });
    await runHardenedGit(['push', '--', 'origin', 'HEAD:refs/heads/main'], gitOpts);
    await runHardenedGit(['symbolic-ref', 'HEAD', 'refs/heads/main'], { transport: 'git-local', cwd: bareDir });
    return { seeded: true, branch: 'main', packId };
  } finally {
    try {
      fs.rmSync(tmpBase, { recursive: true, force: true });
    } catch {
      // best-effort cleanup
    }
  }
}

export function createCoreToolDispatcher(opts = {}) {
  const homeOpts = Object.freeze({
    home: opts.home,
    env: opts.env,
    homedir: opts.homedir,
    ...(opts.instance !== undefined ? { instance: opts.instance } : {}),
  });
  const kbHome = kbHomeOf(opts);
  const instance = opts.instance ?? 'default';
  const defaultPublicOnly = opts.publicOnly === true;
  const visibilityOptsFor = (publicOnly) => ({
    publicOnly,
    ...(opts.privateIds !== undefined ? { privateIds: opts.privateIds } : {}),
    ...(opts.publicIds !== undefined ? { publicIds: opts.publicIds } : {}),
    ...(opts.isPublicId !== undefined ? { isPublicId: opts.isPublicId } : {}),
    ...(opts.titleMap !== undefined ? { titleMap: opts.titleMap } : {}),
  });
  const isEntryHidden = (entry, publicOnly) => {
    if (!publicOnly) return false;
    if (!entry) return false;
    if (entry.visibility === 'private' || entry.visibility === 'internal') return true;
    const id = entry.id ?? '';
    if (typeof opts.isPublicId === 'function' && id && !opts.isPublicId(id)) return true;
    if (opts.privateIds instanceof Set && opts.privateIds.has(id)) return true;
    if (Array.isArray(opts.privateIds) && opts.privateIds.includes(id)) return true;
    if (opts.publicIds instanceof Set && id && !opts.publicIds.has(id)) return true;
    if (Array.isArray(opts.publicIds) && id && !opts.publicIds.includes(id)) return true;
    return false;
  };
  const enforceMcpProfile = opts.enforceMcpProfile === true;
  const profileInfo = enforceMcpProfile
    ? opts.toolProfile
      ? typeof opts.toolProfile === 'string'
        ? { profile: opts.toolProfile, workspaceRoot: null, missing: [] }
        : opts.toolProfile
      : resolveToolProfile(opts.env ?? process.env)
    : null;
  const workspaceRoot =
    opts.workspaceRoot !== undefined && opts.workspaceRoot !== null
      ? canonicalizeWorkspaceRoot(opts.workspaceRoot)
      : profileInfo?.workspaceRoot ?? null;
  const wall =
    opts.wall ??
    new TokenWall({ store: opts.tokenStore ?? undefined, defaultTtlMs: opts.dryRunTtlMs });
  const factory = opts.factory ?? createDriverFactory({ ...opts, wall });
  const daemonClient =
    opts.daemonClient !== undefined ? opts.daemonClient : createRuntimeDaemonClient(opts);
  const log = typeof opts.log === 'function' ? opts.log : () => {};

  const listSources = () => readSources(homeOpts);

  function buildScope(source, { packId = null, activeSha = null } = {}) {
    return {
      sourceId: source.id,
      packId: packId ?? source.packId ?? null,
      activeSha: activeSha ?? null,
      instance,
    };
  }

  function buildWriteDisabledError() {
    const missing = Array.isArray(profileInfo?.missing) ? profileInfo.missing : [];
    const detail =
      missing.length > 0
        ? `missing or invalid: ${missing.join(', ')}`
        : 'requires KB_MCP_ENABLE_WRITES and KB_MCP_WORKSPACE_ROOT';
    return new ToolError(`Write surface is disabled in the read-only profile (${detail})`, {
      code: 'KB_WRITE_SURFACE_DISABLED',
    });
  }

  function checkConfirm(expectedId, provided) {
    if (!enforceMcpProfile) return;
    if (provided === undefined || provided === null || provided === '') {
      throw new ToolError('Confirmation required: pass confirm matching the target identifier', {
        code: 'KB_CONFIRM_REQUIRED',
      });
    }
    if (provided !== expectedId) {
      throw new ToolError('Confirmation value does not match target identifier', {
        code: 'KB_CONFIRM_MISMATCH',
      });
    }
  }

  function checkWorkspacePath(targetPath, label) {
    if (!workspaceRoot) return;
    assertPathInsideWorkspace(targetPath, workspaceRoot, { label });
  }

  function rejectDryRunWithToken(args) {
    if (args.dryRun === true && args.dryRunToken !== undefined && args.dryRunToken !== null) {
      throw new TokenWallError('dryRun preview must not carry a dryRunToken', {
        code: 'KB_TOKEN_INVALID_REQUEST',
      });
    }
  }

  function requireSource(id) {
    const found = findSourceById(listSources(), id);
    if (!found) {
      throw new ToolError(`Source '${id}' is not registered in sources.jsonl`, {
        code: 'KB_SOURCE_NOT_FOUND',
      });
    }
    return found;
  }

  function driverFor(source) {
    return factory.get(source);
  }

  function mirrorPathFor(source) {
    return resolveMirrorPath(`${source.id}:${source.uri}`, homeOpts);
  }

  function selectSources(sourceId) {
    if (typeof sourceId === 'string' && sourceId.length > 0) return [requireSource(sourceId)];
    return listSources().filter((source) => source.enabled !== false);
  }

  function resolveScopedSources(args) {
    if (!enforceMcpProfile) return selectSources(args.sourceId);
    const hasSourceId = typeof args.sourceId === 'string' && args.sourceId.length > 0;
    if (!hasSourceId && args.allSources !== true) {
      throw new ToolError('Explicit scope required: provide sourceId or set allSources=true', {
        code: 'KB_SCOPE_TARGET_REQUIRED',
      });
    }
    if (hasSourceId) {
      const target = args.sourceId;
      const all = listSources();
      const byId = all.find((source) => source.id === target);
      if (byId) return [byId];
      const byLabel = all.filter((source) => source.label === target);
      if (byLabel.length > 1) {
        throw new ToolError(`Target label '${target}' matches multiple sources; specify an exact sourceId`, {
          code: 'KB_AMBIGUOUS_TARGET',
        });
      }
      if (byLabel.length === 1) return byLabel;
      throw new ToolError(`Target source '${target}' was not found`, {
        code: 'KB_TARGET_NOT_FOUND',
      });
    }
    return listSources().filter((source) => source.enabled !== false);
  }

  function projectSearchRow(entry, fields) {
    const selected = Array.isArray(fields) && fields.length > 0 ? fields : LEAN_SEARCH_FIELDS;
    const row = {};
    for (const field of selected) {
      if (field === 'trust') {
        const value = entry.trust ?? entry.effectiveTrust;
        if (value !== undefined) row.trust = value;
      } else if (entry[field] !== undefined) {
        row[field] = entry[field];
      }
    }
    return row;
  }

  function validateFields(fields) {
    if (fields === undefined) return undefined;
    if (!Array.isArray(fields) || fields.length === 0) {
      throw new ToolError('fields must be a non-empty array of field names', { code: 'KB_INVALID_TOOL_ARGS' });
    }
    const allowed = new Set(LEAN_ENTRY_KEYS);
    const cleaned = [];
    for (const field of fields) {
      if (typeof field !== 'string' || !allowed.has(field)) {
        throw new ToolError(`Unsupported search field '${String(field)}'`, { code: 'KB_INVALID_TOOL_ARGS' });
      }
      if (!cleaned.includes(field)) cleaned.push(field);
    }
    cleaned.sort();
    return cleaned;
  }

  function normalizeSearchRequest(args) {
    const text = typeof args.text === 'string' && args.text.trim().length > 0 ? args.text.trim() : undefined;
    const fields = validateFields(args.fields);
    const sortBy = args.sortBy ?? resolveSortBy({ text });
    const allowedSort = new Set(['relevance', 'updatedAt', 'title', 'id', 'trust']);
    if (!allowedSort.has(sortBy)) {
      throw new ToolError(`Unsupported sortBy '${String(sortBy)}'`, { code: 'KB_INVALID_TOOL_ARGS' });
    }
    const sortOrder = defaultSortOrder(sortBy);
    const limit = args.limit ?? KB_SEARCH_DEFAULT_LIMIT;
    if (!Number.isInteger(limit) || limit < 1 || limit > KB_SEARCH_MAX_LIMIT) {
      throw new ToolError(`limit must be between 1 and ${KB_SEARCH_MAX_LIMIT}`, {
        code: 'KB_INVALID_TOOL_ARGS',
      });
    }
    const maxBytes = args.maxBytes ?? KB_READ_DEFAULT_MAX_BYTES;
    if (!Number.isInteger(maxBytes) || maxBytes < 1 || maxBytes > KB_READ_MAX_BYTES) {
      throw new ToolError(`maxBytes must be between 1 and ${KB_READ_MAX_BYTES}`, {
        code: 'KB_INVALID_TOOL_ARGS',
      });
    }
    const query = {};
    if (text !== undefined) query.text = text;
    if (typeof args.category === 'string') query.category = args.category;
    if (typeof args.tag === 'string') query.tag = args.tag;
    if (Array.isArray(args.tags) && args.tags.length > 0) query.tags = [...args.tags];
    if (typeof args.minTrust === 'string') query.minTrust = args.minTrust;
    if (typeof args.status === 'string') query.status = args.status;
    if (typeof args.phrase === 'string') query.phrase = args.phrase;
    if (typeof args.updatedAfter === 'string') query.updatedAfter = args.updatedAfter;
    if (typeof args.updatedBefore === 'string') query.updatedBefore = args.updatedBefore;
    query.sortBy = sortBy;
    query.sortOrder = sortOrder;
    if (args.includeTombstoned === true) query.includeTombstoned = true;
    return {
      query,
      text,
      fields,
      sortBy,
      sortOrder,
      limit,
      offset: Number.isInteger(args.offset) && args.offset >= 0 ? args.offset : 0,
      maxBytes,
      cursor: args.cursor,
    };
  }

  async function queryOneSource(source, query) {
    const driver = driverFor(source);
    const driverQuery = { ...query, limit: null, offset: 0 };
    if (source.transport === 'static-fs' && daemonClient) {
      if (query.minTrust && compareTrust(source.trust, query.minTrust) < 0) {
        return { entries: [], total: 0, via: 'daemon' };
      }
      const packDir = path.resolve(source.uri);
      let fellBack = false;
      const viaDaemon = await daemonClient.queryIndex(packDir, { packDir, ...driverQuery }, () => {
        fellBack = true;
        return driver.query(driverQuery);
      });
      if (viaDaemon && Array.isArray(viaDaemon.entries)) {
        const via = fellBack ? 'driver' : viaDaemon.hit === true ? 'daemon-cache' : 'daemon';
        if (source.packId && typeof viaDaemon.packId === 'string' && viaDaemon.packId !== source.packId) {
          return { entries: [], total: 0, via };
        }
        const matched = source.packId
          ? viaDaemon.entries.filter((entry) => entry && entry.packId === source.packId)
          : viaDaemon.entries;
        const clamped = [];
        for (const entry of matched) {
          const lean = leanEntry(entry);
          const entryTrust = typeof lean.trust === 'string' ? normalizeTrust(lean.trust) : source.trust;
          const entryEff = typeof lean.effectiveTrust === 'string' ? normalizeTrust(lean.effectiveTrust) : entryTrust;
          const clampedTrust = effectiveTrust(source.trust, effectiveTrust(entryTrust, entryEff));
          if (query.minTrust && compareTrust(clampedTrust, query.minTrust) < 0) continue;
          clamped.push({ ...lean, packId: lean.packId ?? source.packId ?? source.id, trust: clampedTrust, effectiveTrust: clampedTrust });
        }
        return {
          entries: clamped,
          total: clamped.length !== viaDaemon.entries.length ? clamped.length : viaDaemon.total,
          via,
        };
      }
    }
    const result = await driver.query(driverQuery);
    return { entries: result.entries.map(leanEntry), total: result.total, via: 'driver' };
  }

  async function kb_search(args) {
    const req = normalizeSearchRequest(args);
    const publicOnly = args.publicOnly === true || defaultPublicOnly;
    const visOpts = visibilityOptsFor(publicOnly);
    const entries = [];
    const perSource = [];
    const errors = [];
    const revisionPairs = [];
    const sources = resolveScopedSources(args);
    for (const source of sources) {
      try {
        const driver = driverFor(source);
        const head = await driver.getHead();
        const res = await queryOneSource(source, req.query);
        let sourceVisibleCount = 0;
        for (const entry of res.entries) {
          if (isEntryHidden(entry, publicOnly)) continue;
          sourceVisibleCount += 1;
          entries.push({ ...entry, sourceId: source.id, packId: entry.packId ?? source.packId ?? source.id });
        }
        const resolvedPackId = head?.packId ?? source.packId ?? source.id;
        const resolvedSha = head?.activeSha ?? null;
        revisionPairs.push([resolvedPackId, resolvedSha ?? 'unmounted']);
        const rowPackId = res.entries[0]?.packId ?? source.packId ?? null;
        perSource.push({
          sourceId: source.id,
          packId: rowPackId,
          total: publicOnly ? sourceVisibleCount : res.total,
          via: res.via,
          scope: buildScope(source, { packId: rowPackId, activeSha: resolvedSha }),
        });
      } catch (err) {
        const rowPackId = source.packId ?? null;
        perSource.push({
          sourceId: source.id,
          packId: rowPackId,
          total: 0,
          via: 'error',
          scope: buildScope(source, { packId: rowPackId, activeSha: null }),
        });
        errors.push({
          sourceId: source.id,
          code: typeof err?.code === 'string' ? err.code : 'KB_SOURCE_QUERY_FAILED',
          message: publicOnly ? redactText(String(err?.message ?? err), visOpts) : String(err?.message ?? err),
        });
      }
    }

    const normalizedForCursor = {
      text: req.text ?? null,
      category: req.query.category ?? null,
      tag: req.query.tag ?? null,
      tags: req.query.tags ?? null,
      minTrust: req.query.minTrust ?? null,
      status: req.query.status ?? null,
      phrase: req.query.phrase ?? null,
      updatedAfter: req.query.updatedAfter ?? null,
      updatedBefore: req.query.updatedBefore ?? null,
      sortBy: req.sortBy,
      sortOrder: req.sortOrder,
      fields: req.fields ?? [...LEAN_SEARCH_FIELDS],
      limit: req.limit,
      ...(publicOnly ? { publicOnly: true } : {}),
    };
    const queryHash = computeQueryHash(normalizedForCursor, computeIndexRevision(revisionPairs));
    let after = null;
    if (args.cursor !== undefined) {
      const decoded = decodeCursor(args.cursor);
      cursorMatchesBinding(decoded, queryHash);
      after = decoded.after;
    }

    const page = applyGlobalPage(entries, {
      sortBy: req.sortBy,
      sortOrder: req.sortOrder,
      text: req.text ?? '',
      cursor: after,
      offset: req.offset,
      limit: req.limit,
      project: (entry) => projectSearchRow(entry, req.fields),
    });

    const querySummary = {
      ...req.query,
      limit: req.limit,
      ...(req.fields !== undefined ? { fields: req.fields } : {}),
    };
    let kept = page.items.length;
    let truncated = page.truncated;
    let truncatedBy = page.truncatedBy;
    let payload = null;
    while (true) {
      const rawRows = page.items.slice(0, kept).map((item) => item.row);
      const rows = publicOnly ? redactText(redactTargets(rawRows, visOpts), visOpts) : rawRows;
      payload = {
        entries: rows,
        sources: perSource,
        errors: publicOnly ? redactText(errors, visOpts) : errors,
        query: querySummary,
      };
      const bytes = Buffer.byteLength(JSON.stringify(payload), 'utf8');
      if (bytes <= req.maxBytes || kept <= 1) break;
      kept -= 1;
      if (!truncated || truncatedBy !== 'limit') {
        truncated = true;
        truncatedBy = 'maxBytes';
      }
    }
    if (kept < page.items.length) {
      truncated = true;
      truncatedBy = 'maxBytes';
    }
    let nextCursor;
    if (truncated && kept > 0) {
      const lastRaw = page.items[kept - 1].raw;
      nextCursor = encodeCursor({
        q: queryHash,
        after: {
          k: sortKeyForEntry(lastRaw, req.sortBy, req.text ?? ''),
          id: lastRaw.id,
        },
      });
    }
    assertNoBodyMd(payload, 'kb_search result');
    attachEnvelopeMeta(payload, {
      truncated,
      truncatedBy: truncated ? truncatedBy : null,
      totalMatches: page.totalMatches,
      ...(nextCursor !== undefined ? { nextCursor } : {}),
    });
    return payload;
  }

  async function readEntryOrThrow(source, entryId) {
    const entry = await driverFor(source).readEntry(entryId, { includeBody: true });
    if (!entry) {
      throw new ToolError(`Entry '${entryId}' was not found (or is tombstoned) in source '${source.id}'`, {
        code: 'KB_ENTRY_NOT_FOUND',
      });
    }
    return entry;
  }

  function headerCandidateFromEntry(entry) {
    const meta = isPlainObject(entry.meta) ? entry.meta : entry;
    return {
      id: entry.id ?? meta.id,
      title: meta.title ?? '',
      category: meta.category ?? '',
      tags: Array.isArray(meta.tags) ? meta.tags : [],
      phrases: Array.isArray(meta.phrases) ? meta.phrases : [],
      updatedAt: meta.updatedAt ?? new Date(0).toISOString(),
      ...(meta.status !== undefined ? { status: meta.status } : {}),
      ...(meta.version !== undefined ? { version: meta.version } : {}),
      ...(Array.isArray(meta.aliases) ? { aliases: meta.aliases } : {}),
    };
  }

  function readPayloadFor(entry, source, chunk, activeSha = null) {
    const wrapped = wrapUntrustedEntry(
      {
        id: entry.id,
        packId: entry.packId,
        sourceId: source.id,
        trust: entry.trust,
        meta: entry.meta,
        bodyMd: chunk,
      },
      { sourceId: source.id, trust: entry.trust }
    );
    return {
      untrusted: true,
      kind: 'kb_entry',
      id: wrapped.id,
      packId: wrapped.packId,
      sourceId: wrapped.sourceId,
      trust: wrapped.trust,
      scope: buildScope(source, { packId: wrapped.packId, activeSha }),
      tombstoned: entry.tombstoned === true,
      notice: wrapped.notice,
      meta: wrapped.meta,
      content: wrapped.content,
    };
  }

  function parseLineRange(raw) {
    const match = /^(\d+):(\d+)$/.exec(String(raw ?? '').trim());
    if (!match) {
      throw new ToolError('lineRange must use the form a:b', { code: 'KB_INVALID_TOOL_ARGS' });
    }
    const start = Number(match[1]);
    const end = Number(match[2]);
    if (!Number.isInteger(start) || !Number.isInteger(end) || start < 1 || end < start) {
      throw new ToolError('lineRange must have 1 <= a <= b', { code: 'KB_INVALID_TOOL_ARGS' });
    }
    return { start, end };
  }

  async function kb_read(args) {
    const publicOnly = args.publicOnly === true || defaultPublicOnly;
    const visOpts = visibilityOptsFor(publicOnly);
    const source = requireSource(args.sourceId);
    if (publicOnly && isEntryHidden({ id: args.entryId }, true)) {
      throw new ToolError('Entry is not accessible under publicOnly visibility', {
        code: 'KB_ENTRY_NOT_FOUND',
      });
    }
    const entry = await readEntryOrThrow(source, args.entryId);
    if (publicOnly && isEntryHidden({ id: entry.id, visibility: entry.meta?.visibility }, true)) {
      throw new ToolError('Entry is not accessible under publicOnly visibility', {
        code: 'KB_ENTRY_NOT_FOUND',
      });
    }
    const modes = [
      args.outline === true ? 'outline' : null,
      args.section !== undefined ? 'section' : null,
      args.lineRange !== undefined ? 'lineRange' : null,
    ].filter(Boolean);
    if (modes.length > 1) {
      throw new ToolError('outline, section, and lineRange are mutually exclusive', {
        code: 'KB_INVALID_TOOL_ARGS',
      });
    }
    const maxBytes = args.maxBytes ?? KB_READ_DEFAULT_MAX_BYTES;
    if (!Number.isInteger(maxBytes) || maxBytes < 1 || maxBytes > KB_READ_MAX_BYTES) {
      throw new ToolError(`maxBytes must be between 1 and ${KB_READ_MAX_BYTES}`, {
        code: 'KB_INVALID_TOOL_ARGS',
      });
    }
    let head = null;
    try {
      head = await driverFor(source).getHead();
    } catch {
      head = null;
    }
    const readBinding = {
      entryId: args.entryId,
      outline: args.outline === true,
      section: args.section ?? null,
      lineRange: args.lineRange ?? null,
      maxBytes,
    };
    const queryHash = computeQueryHash(
      readBinding,
      head?.activeSha ? `${head.packId ?? source.packId ?? source.id}:${head.activeSha}` : ''
    );
    let cursor = null;
    if (args.cursor !== undefined) {
      const decoded = decodeCursor(args.cursor);
      cursorMatchesBinding(decoded, queryHash);
      cursor = decoded.after;
    }

    const headerCandidate = headerCandidateFromEntry(entry);
    const doc = serializeLine1Header(headerCandidate, entry.bodyMd ?? '', {
      packId: entry.packId,
      strictBody: false,
    });
    const scan = scanMarkdown(doc);
    const docLines = scan.lines;
    const hasHeader = scan.hasHeader;

    const activeSha = head?.activeSha ?? null;
    if (args.outline === true) {
      const startLine = cursor && typeof cursor.k === 'number' ? cursor.k : 1;
      let headings = scan.headings.filter((heading) => heading.line >= startLine);
      let kept = headings.length;
      let truncated = false;
      let payload;
      while (true) {
        payload = {
          untrusted: true,
          kind: 'kb_entry',
          id: entry.id,
          packId: entry.packId,
          sourceId: source.id,
          trust: entry.trust,
          scope: buildScope(source, { packId: entry.packId, activeSha }),
          outline: headings.slice(0, kept),
        };
        const size = Buffer.byteLength(JSON.stringify(payload), 'utf8');
        if (size <= KB_READ_OUTLINE_MAX_BYTES || kept <= 1) {
          if (kept < headings.length || (size > KB_READ_OUTLINE_MAX_BYTES && kept === 1 && headings.length > 1)) {
            truncated = true;
          }
          break;
        }
        kept -= 1;
        truncated = true;
      }
      if (kept < headings.length) truncated = true;
      let nextCursor;
      if (truncated && kept > 0) {
        const last = headings[kept - 1];
        nextCursor = encodeCursor({ q: queryHash, after: { k: last.line + 1, id: entry.id } });
      }
      attachEnvelopeMeta(payload, {
        truncated,
        truncatedBy: truncated ? 'maxBytes' : null,
        ...(nextCursor !== undefined ? { nextCursor } : {}),
      });
      return payload;
    }

    let baseStartLine = hasHeader ? 2 : 1;
    let baseEndLine = docLines.length;
    if (args.section !== undefined) {
      const sec = extractSection(doc, String(args.section));
      if (!sec) {
        throw new ToolError(`Section '${String(args.section)}' was not found`, {
          code: 'KB_SECTION_NOT_FOUND',
        });
      }
      baseStartLine = sec.startLine;
      baseEndLine = sec.endLine;
    } else if (args.lineRange !== undefined) {
      const range = parseLineRange(args.lineRange);
      baseStartLine = range.start;
      baseEndLine = Math.min(docLines.length, range.end);
    }

    let startLine = baseStartLine;
    let startCp = 0;
    if (cursor) {
      if (typeof cursor.k === 'number') {
        startLine = Math.max(baseStartLine, cursor.k);
      } else if (isPlainObject(cursor.k) && Number.isInteger(cursor.k.line)) {
        startLine = Math.max(baseStartLine, cursor.k.line);
        startCp = Number.isInteger(cursor.k.cp) && cursor.k.cp > 0 ? cursor.k.cp : 0;
      }
    }
    const rawWindowLines = startLine <= baseEndLine ? docLines.slice(startLine - 1, baseEndLine) : [];
    if (rawWindowLines.length > 0 && startCp > 0) {
      rawWindowLines[0] = Array.from(rawWindowLines[0]).slice(startCp).join('');
    }
    const windowLines = publicOnly ? rawWindowLines.map((line) => redactText(line, visOpts)) : rawWindowLines;
    const windowText = windowLines.join('\n');
    let fullPayload = readPayloadFor(entry, source, windowText, activeSha);
    if (publicOnly) {
      fullPayload = { ...fullPayload, meta: redactText(fullPayload.meta, visOpts) };
    }
    if (Buffer.byteLength(JSON.stringify(fullPayload), 'utf8') <= maxBytes) {
      attachEnvelopeMeta(fullPayload, { truncated: false, truncatedBy: null });
      return fullPayload;
    }

    const fits = (chunk) =>
      Buffer.byteLength(JSON.stringify(readPayloadFor(entry, source, chunk, activeSha)), 'utf8') <= maxBytes;
    let chunk = '';
    let consumed = null;
    if (windowLines.length > 0 && fits(windowLines[0])) {
      let low = 1;
      let high = windowLines.length;
      let best = 1;
      while (low <= high) {
        const mid = Math.floor((low + high) / 2);
        const candidate = windowLines.slice(0, mid).join('\n');
        if (fits(candidate)) {
          best = mid;
          low = mid + 1;
        } else {
          high = mid - 1;
        }
      }
      chunk = windowLines.slice(0, best).join('\n');
      const nextLine = startLine + best;
      consumed = nextLine;
    } else if (windowLines.length > 0) {
      const first = windowLines[0];
      const codePoints = Array.from(first);
      let low = 0;
      let high = codePoints.length;
      let best = 0;
      while (low <= high) {
        const mid = Math.floor((low + high) / 2);
        const candidate = codePoints.slice(0, mid).join('');
        if (fits(candidate)) {
          best = mid;
          low = mid + 1;
        } else {
          high = mid - 1;
        }
      }
      if (best === 0) {
        throw new ToolError('maxBytes is too small to fit the read frame', {
          code: 'KB_INVALID_TOOL_ARGS',
        });
      }
      chunk = codePoints.slice(0, best).join('');
      consumed = best >= codePoints.length ? startLine + 1 : { line: startLine, cp: startCp + best };
    } else {
      throw new ToolError('maxBytes is too small to fit the read frame', {
        code: 'KB_INVALID_TOOL_ARGS',
      });
    }
    const payload = publicOnly
      ? { ...readPayloadFor(entry, source, chunk, activeSha), meta: redactText(entry.meta, visOpts) }
      : readPayloadFor(entry, source, chunk, activeSha);
    const hasMore =
      (typeof consumed === 'number' && consumed <= baseEndLine) ||
      (isPlainObject(consumed) && consumed.line <= baseEndLine);
    const truncated = hasMore || chunk.length < windowText.length;
    let nextCursor;
    if (truncated && consumed !== null) {
      nextCursor = encodeCursor({ q: queryHash, after: { k: consumed, id: entry.id } });
    }
    attachEnvelopeMeta(payload, {
      truncated,
      truncatedBy: truncated ? 'maxBytes' : null,
      ...(nextCursor !== undefined ? { nextCursor } : {}),
    });
    return payload;
  }

  async function readEntryRaw(sourceId, entryId) {
    return readEntryOrThrow(requireSource(sourceId), entryId);
  }

  function briefRowForSource(source, manifest, mounted) {
    if (!mounted) {
      return {
        packId: source.packId ?? source.id,
        title: `${source.packId ?? source.id} (unmounted)`,
        trust: source.trust ?? 'local',
        entryCount: 0,
        mounted: false,
      };
    }
    return {
      packId: manifest?.packId ?? source.packId ?? source.id,
      title: manifest?.title ?? source.label ?? source.id,
      trust: manifest?.trust ?? source.trust ?? 'local',
      entryCount: manifest?.entryCount ?? 0,
      mounted: true,
    };
  }

  function fallbackBriefRow(source) {
    const packId = source.packId ?? source.id;
    return {
      packId,
      title: source.label ?? `${packId} (unmounted)`,
      trust: source.trust ?? 'local',
      entryCount: 0,
      mounted: false,
    };
  }

  async function collectBriefRows(sources) {
    const rows = [];
    for (const source of sources) {
      if (source.enabled === false) {
        rows.push(fallbackBriefRow(source));
        continue;
      }
      try {
        const driver = driverFor(source);
        if (driver && typeof driver.getManifest === 'function') {
          const manifest = await driver.getManifest();
          rows.push(briefRowForSource(source, manifest, true));
          continue;
        }
      } catch {
        // Fall through to the safe label-only brief row.
      }
      rows.push(fallbackBriefRow(source));
    }
    return rows;
  }

  async function kb_sync(args) {
    rejectDryRunWithToken(args);
    const sources = resolveScopedSources(args);
    const doSync = async () => {
      const synced = [];
      const errors = [];
      for (const source of sources) {
        try {
          const res = await driverFor(source).sync();
          const head = res?.head ?? null;
          synced.push({
            sourceId: source.id,
            ok: res?.ok !== false,
            packId: head?.packId ?? source.packId ?? null,
            activeSha: head?.activeSha ?? null,
            trust: head?.trust ?? source.trust,
            updatedAt: head?.updatedAt ?? null,
            transport: source.transport,
          });
          factory.invalidate(source.id);
        } catch (err) {
          errors.push({
            sourceId: source.id,
            code: typeof err?.code === 'string' ? err.code : 'KB_SYNC_FAILED',
            message: String(err?.message ?? err),
          });
        }
      }
      return { synced, errors };
    };
    if (!enforceMcpProfile && args.dryRun !== true && args.dryRunToken === undefined) {
      return doSync();
    }
    return runGuardedMutation({
      wall,
      operation: 'kb_sync',
      args,
      boundArgs: { sourceId: args.sourceId ?? null, allSources: args.allSources === true },
      required: enforceMcpProfile,
      preview: async () => ({
        sources: sources.map((source) => source.id),
        allSources: args.allSources === true,
        effects: ['synchronizes selected sources'],
      }),
      commit: doSync,
    });
  }

  async function kb_sources_list(args) {
    const batteryOpts = { ...homeOpts };
    if (typeof args.profile === 'string' && args.profile.length > 0) batteryOpts.profile = args.profile;
    if (args.enabledOnly === true) batteryOpts.enabledOnly = true;
    const allSources = readSources(homeOpts);
    const allEndpoints = readEndpoints(homeOpts);
    const visibleSources = args.enabledOnly === true ? allSources.filter((s) => s.enabled) : allSources;
    const visibleEndpoints = args.enabledOnly === true ? allEndpoints.filter((e) => e.enabled) : allEndpoints;
    const brief = await collectBriefRows(visibleSources);
    const compactSource = (source) => {
      const out = {};
      for (const key of ['id', 'backend', 'transport', 'uri', 'trust', 'mode', 'enabled', 'packId', 'label', 'pinnedRef', 'authRef', 'tags', 'originAllowlist', 'timeoutMs']) {
        const value = source[key];
        if (value === undefined || value === null) continue;
        if (Array.isArray(value) && value.length === 0) continue;
        out[key] = value;
      }
      return out;
    };
    const totalSources = visibleSources.length;
    const payload = {
      kbHome,
      sources: visibleSources,
      endpoints: visibleEndpoints,
      batteries: listBatteries(batteryOpts),
      brief,
      counts: {
        sources: totalSources,
        endpoints: visibleEndpoints.length,
      },
    };
    const payloadBytes = () => Buffer.byteLength(JSON.stringify(payload), 'utf8');
    let truncated = false;
    if (payloadBytes() > 4096) {
      payload.sources = visibleSources.map(compactSource);
    }
    while (payloadBytes() > 4096 && (payload.sources.length > 0 || payload.brief.length > 0)) {
      if (payload.sources.length > 0) payload.sources.pop();
      if (payload.brief.length > 0) payload.brief.pop();
      truncated = true;
    }
    while (payloadBytes() > 4096 && payload.endpoints.length > 0) {
      payload.endpoints.pop();
      truncated = true;
    }
    while (payloadBytes() > 4096 && payload.batteries.length > 0) {
      payload.batteries.pop();
      truncated = true;
    }
    if (payloadBytes() > 4096) {
      delete payload.brief;
      delete payload.endpoints;
      delete payload.batteries;
      delete payload.sources;
      truncated = true;
    }
    attachEnvelopeMeta(payload, {
      truncated,
      truncatedBy: truncated ? 'maxBytes' : null,
      totalMatches: totalSources,
    });
    return payload;
  }

  async function kb_context(args) {
    if (args.budget === undefined || args.budget === null) {
      throw new ToolError('--budget is required', { code: 'KB_BUDGET_REQUIRED' });
    }
    if (!Number.isInteger(args.budget) || args.budget < 1) {
      throw new ToolError('budget must be a positive integer', { code: 'KB_INVALID_TOOL_ARGS' });
    }
    const budgetBytes = args.budget * 4;
    const sources = selectSources(args.sourceId);
    const packRows = await collectBriefRows(sources);
    const candidates = [];
    for (const source of sources) {
      try {
        const driver = driverFor(source);
        const result = await driver.query({ limit: 1, offset: 0, sortBy: 'updatedAt', sortOrder: 'desc' });
        for (const row of result.entries.slice(0, 1)) {
          candidates.push({ source, row });
        }
      } catch {
        // Unmounted sources stay visible in the brief list.
      }
    }
    const singleSource =
      typeof args.sourceId === 'string' && args.sourceId.length > 0
        ? requireSource(args.sourceId)
        : null;
    let singleActiveSha = null;
    if (singleSource) {
      try {
        const head = await driverFor(singleSource).getHead();
        singleActiveSha = head?.activeSha ?? null;
      } catch {
        singleActiveSha = null;
      }
    }
    const payload = {
      budget: args.budget,
      packs: [],
      items: [],
      omitted: { packs: 0, entries: 0, ids: [] },
      ...(singleSource
        ? { scope: buildScope(singleSource, { packId: singleSource.packId ?? null, activeSha: singleActiveSha }) }
        : {}),
    };
    const sizeOf = () => Buffer.byteLength(JSON.stringify(payload), 'utf8');
    for (const packRow of packRows) {
      payload.packs.push(packRow);
      if (sizeOf() > budgetBytes) {
        payload.packs.pop();
        payload.omitted.packs += 1;
      }
    }
    for (const candidate of candidates) {
      let item;
      try {
        const full = await driverFor(candidate.source).readEntry(candidate.row.id, { includeBody: true });
        if (!full) continue;
        const doc = serializeLine1Header(headerCandidateFromEntry(full), full.bodyMd ?? '', {
          packId: full.packId,
          strictBody: false,
        });
        const scan = scanMarkdown(doc);
        item = {
          id: full.id,
          packId: full.packId,
          title: full.meta?.title ?? candidate.row.title,
          headings: scan.headings.slice(0, 8).map((h) => h.slug),
          lead: deriveSummary(doc).slice(0, 240),
        };
      } catch {
        continue;
      }
      payload.items.push(item);
      if (sizeOf() > budgetBytes) {
        payload.items.pop();
        payload.omitted.entries += 1;
        if (payload.omitted.ids.length < 16) payload.omitted.ids.push(item.id);
        if (payload.items.length === 0) payload.omitted.entries += 0;
      }
    }
    attachEnvelopeMeta(payload, {
      truncated: payload.omitted.packs > 0 || payload.omitted.entries > 0,
      truncatedBy: payload.omitted.packs > 0 || payload.omitted.entries > 0 ? 'maxBytes' : null,
    });
    return payload;
  }

  async function kb_source_init(args) {
    rejectDryRunWithToken(args);
    checkConfirm(args.id, args.confirm);
    const packId = validatePackId(args.packId ?? args.id);
    if (findSourceById(listSources(), args.id)) {
      throw new ToolError(`Source '${args.id}' already exists in sources.jsonl`, { code: 'KB_SOURCE_EXISTS' });
    }
    if (!path.isAbsolute(args.dir)) {
      throw new ToolError('source init requires an absolute --dir path', { code: 'KB_INVALID_PATH' });
    }
    checkWorkspacePath(args.dir, 'bare repository directory');
    const target = validateLocalDirectory(args.dir, {
      label: 'bare repository directory',
      allowMissing: true,
    });
    const doInit = async () => {
      if (findSourceById(listSources(), args.id)) {
        throw new ToolError(`Source '${args.id}' already exists in sources.jsonl`, { code: 'KB_SOURCE_EXISTS' });
      }
      const init = await initLocalBareRepo(target.resolved);
      let hasHead = false;
      try {
        await runHardenedGit(['rev-parse', '--verify', 'HEAD'], { transport: 'git-local', cwd: init.repoDir });
        hasHead = true;
      } catch {
        hasHead = false;
      }
      const seeded = hasHead
        ? false
        : (await seedSkeletonPack(init.repoDir, { packId, title: args.title ?? args.id })).seeded;
      const record = {
        id: args.id,
        backend: 'git',
        transport: 'git-local',
        uri: init.repoDir,
        trust: 'local',
        mode: 'rw',
        enabled: true,
        pinnedRef: null,
        authRef: null,
        tags: [],
        packId,
      };
      const upserted = upsertSource(record, homeOpts);
      return { ok: true, source: upserted.source, repoDir: init.repoDir, bare: true, seeded };
    };
    if (!enforceMcpProfile && args.dryRun !== true && args.dryRunToken === undefined) {
      return doInit();
    }
    return runGuardedMutation({
      wall,
      operation: 'kb_source_init',
      args,
      boundArgs: {
        id: args.id,
        dir: target.resolved,
        packId,
        title: args.title ?? args.id,
        ...(enforceMcpProfile ? { confirm: args.confirm } : {}),
      },
      required: enforceMcpProfile,
      preview: async () => ({
        id: args.id,
        dir: target.resolved,
        packId,
        title: args.title ?? args.id,
        effects: ['initializes a local bare git repository and registers it in sources.jsonl (0600)'],
      }),
      commit: doInit,
    });
  }

  function buildSourceRecord(args) {
    let origin = null;
    const record = {
      id: args.id,
      backend: args.backend,
      transport: args.transport,
      uri: args.uri,
      trust: args.trust,
      mode: args.mode,
      enabled: args.enabled ?? true,
      pinnedRef: args.pinnedRef ?? null,
      authRef: args.authRef ?? null,
      tags: Array.isArray(args.tags) ? [...args.tags] : [],
    };
    if (args.packId !== undefined) record.packId = validatePackId(args.packId);
    if (args.label !== undefined) record.label = args.label;
    if (Array.isArray(args.originAllowlist)) record.originAllowlist = [...args.originAllowlist];
    if (args.timeoutMs !== undefined) record.timeoutMs = args.timeoutMs;
    if (record.pinnedRef !== null && !isSafeGitRef(record.pinnedRef)) {
      throw new ToolError(`pinnedRef '${record.pinnedRef}' is not a safe Git ref`, { code: 'KB_GIT_INVALID_REF' });
    }
    if (record.transport === 'static-fs' || record.transport === 'git-local') {
      record.uri = validateLocalDirectory(record.uri, { label: `${record.transport} source uri` }).realPath;
    } else {
      try {
        origin = extractOrigin(record.uri);
      } catch (err) {
        const code = typeof err?.code === 'string' && err.code.startsWith('KB_SSRF_') ? err.code : 'KB_REGISTRY_INVALID_URI';
        throw new ToolError(`Remote source uri rejected: ${err.message}`, { code });
      }
    }
    validateSourceConfig(record, {
      expectedBackend: record.backend,
      allowedTransports: BACKEND_TRANSPORT_MAP[record.backend],
    });
    assertValidSchema('source', record);
    return { record, origin };
  }

  async function kb_source_add(args) {
    rejectDryRunWithToken(args);
    checkConfirm(args.id, args.confirm);
    if (args.transport === 'static-fs' || args.transport === 'git-local') {
      checkWorkspacePath(args.uri, `${args.transport} source uri`);
    }
    const { record: stored, origin } = buildSourceRecord(args);
    const assertAbsent = () => {
      if (findSourceById(listSources(), stored.id)) {
        throw new ToolError(`Source '${stored.id}' already exists in sources.jsonl`, { code: 'KB_SOURCE_EXISTS' });
      }
    };
    if (args.dryRun === true) assertAbsent();
    const remote = isRemoteSource(stored);
    return runGuardedMutation({
      wall,
      operation: 'kb_source_add',
      args,
      boundArgs: {
        source: stored,
        ...(enforceMcpProfile ? { confirm: args.confirm } : {}),
      },
      required: enforceMcpProfile || remote,
      onIssue: (issued) =>
        log({ event: 'dryrun.issued', operation: 'kb_source_add', sha256: issued.canonicalArgsSha256.slice(0, 12) }),
      preview: async () => ({
        source: stored,
        remote,
        origin: remote ? origin : null,
        mirrorDir: stored.transport === 'git-remote' ? resolveMirrorPath(`${stored.id}:${stored.uri}`, homeOpts) : null,
        effects: [
          'appends the source to sources.jsonl (0600) with no plaintext secret fields',
          stored.transport === 'git-remote'
            ? 'materializes a read-only mirror under <kbHome>/cache/mirrors/<sha256> on first sync'
            : 'no remote network traffic is triggered by registration',
        ],
      }),
      commit: async () => {
        assertAbsent();
        const upserted = upsertSource(stored, homeOpts);
        factory.invalidate(stored.id);
        return { ok: true, created: upserted.created, source: upserted.source };
      },
    });
  }

  async function kb_source_remove(args) {
    rejectDryRunWithToken(args);
    const existing = requireSource(args.id);
    checkConfirm(existing.id, args.confirm);
    const remote = isRemoteSource(existing);
    if ((enforceMcpProfile || remote) && args.dryRun !== true) {
      wall.precheck(args.dryRunToken, 'kb_source_remove', { sourceId: existing.id });
    }
    return runGuardedMutation({
      wall,
      operation: 'kb_source_remove',
      args,
      boundArgs: {
        id: existing.id,
        ...(enforceMcpProfile ? { confirm: args.confirm } : {}),
      },
      required: enforceMcpProfile || remote,
      preview: async () => ({
        attachments: { sourceId: existing.id },
        source: existing,
        remote,
        mirrorDir: existing.transport === 'git-remote' ? mirrorPathFor(existing) : null,
        effects: ['removes the source row from sources.jsonl'],
      }),
      commit: async () => {
        const removed = removeSource(args.id, homeOpts);
        let mirrorRemoved = false;
        let mirrorId = null;
        let mirrorError = null;
        if (existing.transport === 'git-remote') {
          const mirrorPath = mirrorPathFor(existing);
          let present = false;
          try {
            present = fs.lstatSync(mirrorPath).isDirectory();
          } catch {
            present = false;
          }
          if (present) {
            try {
              const res = removeMirrorSafely(mirrorPath, homeOpts);
              mirrorRemoved = res.removed === true;
              mirrorId = res.mirrorId;
            } catch (err) {
              mirrorError = typeof err?.code === 'string' ? err.code : 'KB_MIRROR_GUARD_ERROR';
            }
          }
        }
        factory.invalidate(existing.id);
        return { removed: removed.removed, source: removed.source, mirrorRemoved, mirrorId, mirrorError };
      },
    });
  }

  async function kb_source_pin(args) {
    rejectDryRunWithToken(args);
    if (args.pinnedRef !== null && !isSafeGitRef(args.pinnedRef)) {
      throw new ToolError(`pinnedRef '${args.pinnedRef}' is not a safe Git ref`, { code: 'KB_GIT_INVALID_REF' });
    }
    const existing = requireSource(args.id);
    checkConfirm(existing.id, args.confirm);
    const doPin = async () => {
      const pinned = pinSource(args.id, args.pinnedRef, homeOpts);
      factory.invalidate(args.id);
      return { ok: true, source: pinned.source };
    };
    if (!enforceMcpProfile && args.dryRun !== true && args.dryRunToken === undefined) {
      return doPin();
    }
    return runGuardedMutation({
      wall,
      operation: 'kb_source_pin',
      args,
      boundArgs: {
        id: existing.id,
        pinnedRef: args.pinnedRef,
        ...(enforceMcpProfile ? { confirm: args.confirm } : {}),
      },
      required: enforceMcpProfile,
      preview: async () => ({
        attachments: { sourceId: existing.id },
        sourceId: existing.id,
        pinnedRef: args.pinnedRef,
        effects: ['updates pinnedRef in sources.jsonl (0600)'],
      }),
      commit: doPin,
    });
  }

  async function kb_source_toggle(args) {
    rejectDryRunWithToken(args);
    const existing = requireSource(args.id);
    checkConfirm(existing.id, args.confirm);
    const doToggle = async () => {
      const toggled = toggleSource(args.id, args.enabled, homeOpts);
      factory.invalidate(args.id);
      return { ok: true, source: toggled.source };
    };
    if (!enforceMcpProfile && args.dryRun !== true && args.dryRunToken === undefined) {
      return doToggle();
    }
    return runGuardedMutation({
      wall,
      operation: 'kb_source_toggle',
      args,
      boundArgs: {
        id: existing.id,
        enabled: args.enabled,
        ...(enforceMcpProfile ? { confirm: args.confirm } : {}),
      },
      required: enforceMcpProfile,
      preview: async () => ({
        attachments: { sourceId: existing.id },
        sourceId: existing.id,
        enabled: args.enabled,
        effects: ['updates enabled flag in sources.jsonl (0600)'],
      }),
      commit: doToggle,
    });
  }

  function buildEntryFromArgs(args) {
    const meta = {
      id: args.entryId,
      title: args.title,
      category: args.category,
      tags: Array.isArray(args.tags) ? [...args.tags] : [],
      phrases: Array.isArray(args.phrases) ? [...args.phrases] : [],
    };
    if (args.status !== undefined) meta.status = args.status;
    if (args.version !== undefined) meta.version = args.version;
    if (Array.isArray(args.aliases)) meta.aliases = [...args.aliases];
    if (args.updatedAt !== undefined) meta.updatedAt = args.updatedAt;
    const entry = { meta, bodyMd: args.bodyMd };
    if (args.path !== undefined) entry.path = args.path;
    return entry;
  }

  async function kb_source_update(args) {
    rejectDryRunWithToken(args);
    const existing = requireSource(args.id);
    checkConfirm(existing.id, args.confirm);
    const remote = isRemoteSource(existing);
    if ((enforceMcpProfile || remote) && args.dryRun !== true) {
      wall.precheck(args.dryRunToken, 'kb_source_update', { sourceId: existing.id });
    }
    const patch = {};
    if (args.label !== undefined) patch.label = args.label;
    if (Array.isArray(args.tags)) patch.tags = [...args.tags];
    if (args.timeoutMs !== undefined) patch.timeoutMs = args.timeoutMs;
    if (args.enabled !== undefined) patch.enabled = args.enabled;
    if (args.pinnedRef !== undefined) {
      if (args.pinnedRef !== null && !isSafeGitRef(args.pinnedRef)) {
        throw new ToolError(`pinnedRef '${args.pinnedRef}' is not a safe Git ref`, { code: 'KB_GIT_INVALID_REF' });
      }
      patch.pinnedRef = args.pinnedRef;
    }
    const candidate = { ...existing, ...patch };
    validateSourceConfig(candidate, {
      expectedBackend: candidate.backend,
      allowedTransports: BACKEND_TRANSPORT_MAP[candidate.backend],
    });
    assertValidSchema('source', candidate);
    return runGuardedMutation({
      wall,
      operation: 'kb_source_update',
      args,
      boundArgs: {
        id: existing.id,
        patch,
        ...(enforceMcpProfile ? { confirm: args.confirm } : {}),
      },
      required: enforceMcpProfile || remote,
      preview: async () => ({
        attachments: { sourceId: existing.id },
        sourceId: existing.id,
        remote,
        before: {
          label: existing.label ?? null,
          tags: existing.tags ?? [],
          timeoutMs: existing.timeoutMs ?? null,
          pinnedRef: existing.pinnedRef ?? null,
          enabled: existing.enabled,
        },
        patch,
        effects: ['updates source metadata in sources.jsonl (0600)'],
      }),
      commit: async () => {
        const updated = updateSource(existing.id, patch, homeOpts);
        factory.invalidate(args.id);
        return { ok: true, source: updated.source };
      },
    });
  }

  async function kb_source_doctor(args) {
    const source = requireSource(args.id);
    const checks = [];

    const schemaRes = validateSchema('source', source);
    checks.push({
      name: 'config',
      ok: schemaRes.ok,
      ...(schemaRes.ok
        ? { packId: source.packId ?? null, enabled: source.enabled !== false }
        : {
            code: 'KB_VALIDATION_ERROR',
            message: schemaRes.errors.map((e) => `${e.path} ${e.message}`).join('; '),
          }),
    });

    if (source.pinnedRef !== null && source.pinnedRef !== undefined && !isSafeGitRef(source.pinnedRef)) {
      checks.push({
        name: 'pinnedRef',
        ok: false,
        code: 'KB_GIT_INVALID_REF',
        message: `pinnedRef '${source.pinnedRef}' is not a safe Git ref`,
      });
    } else {
      checks.push({ name: 'pinnedRef', ok: true, pinnedRef: source.pinnedRef ?? null });
    }

    try {
      if (source.transport === 'static-fs' || source.transport === 'git-local') {
        const dir = validateLocalDirectory(source.uri, { label: `${source.transport} source uri` });
        checks.push({ name: 'transport', ok: true, path: dir.realPath, mode: source.mode });
      } else if (source.transport === 'static-http' && source.mode === 'rw') {
        checks.push({
          name: 'transport',
          ok: false,
          code: 'KB_DRIVER_READ_ONLY',
          message: "transport 'static-http' does not support mode 'rw'",
        });
      } else {
        const origin = extractOrigin(source.uri);
        checks.push({ name: 'transport', ok: true, origin, mode: source.mode });
      }
    } catch (err) {
      checks.push({
        name: 'transport',
        ok: false,
        code: typeof err?.code === 'string' ? err.code : 'KB_SOURCE_DOCTOR_FAILED',
        message: String(err?.message ?? err),
      });
    }

    if (source.transport === 'git-remote') {
      const mPath = mirrorPathFor(source);
      let stat = null;
      try {
        stat = fs.lstatSync(mPath);
      } catch (err) {
        if (!err || err.code !== 'ENOENT') stat = null;
      }
      if (stat === null) {
        checks.push({ name: 'mirror', ok: true, state: 'absent', path: mPath });
      } else {
        try {
          const verified = assertMirrorDeletable(mPath, homeOpts);
          checks.push({ name: 'mirror', ok: true, state: 'contained', mirrorId: verified.mirrorId });
        } catch (err) {
          checks.push({
            name: 'mirror',
            ok: false,
            code: typeof err?.code === 'string' ? err.code : 'KB_MIRROR_GUARD_ERROR',
            message: String(err?.message ?? err),
          });
        }
      }
    }

    if (source.authRef !== null && source.authRef !== undefined) {
      checks.push({ name: 'auth', ok: true, authRefConfigured: true });
    }

    let manifest = null;
    let activeSha = null;
    try {
      const driver = driverFor(source);
      manifest = await driver.getManifest();
      checks.push({ name: 'manifest', ok: true, packId: manifest.packId, entryCount: manifest.entryCount });
      const head = await driver.getHead();
      activeSha = head.activeSha ?? null;
      checks.push({ name: 'head', ok: true, activeSha: head.activeSha, trust: head.trust });
      const entries = await driver.getIndex('entries');
      const countOk = Array.isArray(entries) && entries.length === manifest.entryCount;
      checks.push({
        name: 'indexes',
        ok: countOk,
        indexedEntries: Array.isArray(entries) ? entries.length : 0,
        expectedEntries: manifest.entryCount,
        ...(countOk ? {} : { code: 'KB_ENTRY_COUNT_MISMATCH' }),
      });
    } catch (err) {
      checks.push({
        name: manifest ? 'head' : 'manifest',
        ok: false,
        code: typeof err?.code === 'string' ? err.code : 'KB_SOURCE_DOCTOR_FAILED',
        message: String(err?.message ?? err),
      });
    }

    return {
      ok: checks.every((check) => check.ok),
      id: source.id,
      backend: source.backend,
      transport: source.transport,
      mode: source.mode,
      trust: source.trust,
      scope: buildScope(source, { packId: manifest?.packId ?? source.packId ?? null, activeSha }),
      checks,
    };
  }

  async function kb_entry_save(args) {
    rejectDryRunWithToken(args);
    const expectedSha256 = args.ifSha256;
    const ifAbsent = args.ifAbsent === true;
    if (expectedSha256 !== undefined && ifAbsent) {
      throw new ToolError('ifSha256 and ifAbsent are mutually exclusive', {
        code: 'KB_INVALID_TOOL_ARGS',
      });
    }
    const source = requireSource(args.sourceId);
    checkConfirm(args.entryId, args.confirm);
    if (source.transport === 'static-fs' || source.transport === 'git-local') {
      checkWorkspacePath(source.uri, `${source.transport} source root`);
      if (args.path !== undefined) {
        if (path.isAbsolute(args.path)) {
          checkWorkspacePath(args.path, 'entry path');
        } else {
          checkWorkspacePath(path.resolve(source.uri, args.path), 'entry path');
        }
      }
    }
    const remote = isRemoteSource(source);
    const entry = buildEntryFromArgs(args);
    const branch = args.branch ?? null;
    const driver = driverFor(source);
    const boundArgs = {
      sourceId: source.id,
      entry,
      branch,
      ...(expectedSha256 !== undefined ? { expectedSha256 } : {}),
      ...(ifAbsent ? { ifAbsent: true } : {}),
      ...(enforceMcpProfile ? { confirm: args.confirm } : {}),
    };
    const entryFor = (meta) => ({ meta, bodyMd: entry.bodyMd, ...(entry.path ? { path: entry.path } : {}) });
    const casOpts = {
      ...(expectedSha256 !== undefined ? { expectedSha256 } : {}),
      ...(ifAbsent ? { ifAbsent: true } : {}),
    };
    return runGuardedMutation({
      wall,
      operation: 'kb_entry_save',
      args,
      boundArgs,
      required: enforceMcpProfile || remote,
      preview: async () => {
        const pinnedMeta = { ...entry.meta };
        if (pinnedMeta.updatedAt === undefined) pinnedMeta.updatedAt = new Date().toISOString();
        const dry = await driver.saveEntry(entryFor(pinnedMeta), {
          dryRun: true,
          ...casOpts,
          ...(branch ? { branch } : {}),
        });
        return {
          attachments: {
            sourceId: source.id,
            entryId: args.entryId,
            pinnedUpdatedAt: pinnedMeta.updatedAt,
            ...(typeof dry?.dryRunToken === 'string' ? { driverDryRunToken: dry.dryRunToken } : {}),
          },
          sourceId: source.id,
          transport: source.transport,
          remote,
          packId: dry?.preview?.packId ?? source.packId ?? null,
          entryId: args.entryId,
          path: dry?.preview?.path ?? entry.path ?? null,
          updatedAt: pinnedMeta.updatedAt,
          branch,
          ...casOpts,
        };
      },
      commit: async (attachments) => {
        const meta = { ...entry.meta };
        if (meta.updatedAt === undefined && typeof attachments.pinnedUpdatedAt === 'string') {
          meta.updatedAt = attachments.pinnedUpdatedAt;
        }
        const driverOpts = { ...casOpts };
        if (branch) driverOpts.branch = branch;
        if (typeof attachments.driverDryRunToken === 'string') driverOpts.dryRunToken = attachments.driverDryRunToken;
        try {
          const res = await driver.saveEntry(entryFor(meta), driverOpts);
          return {
            ok: res?.ok !== false,
            sourceId: source.id,
            packId: res?.packId ?? source.packId ?? null,
            entryId: res?.entryId ?? args.entryId,
            path: res?.path ?? entry.path ?? null,
            branch: res?.branch ?? branch,
            commitSha: res?.commitSha ?? res?.activeSha ?? null,
            sha256: res?.sha256 ?? null,
            updatedAt: meta.updatedAt,
          };
        } catch (err) {
          if (err?.code === 'KB_ENTRY_CONFLICT') {
            throw new ToolError(String(err.message), { code: 'KB_ENTRY_CONFLICT' });
          }
          throw err;
        }
      },
    });
  }

  async function kb_entry_remove(args) {
    rejectDryRunWithToken(args);
    const source = requireSource(args.sourceId);
    checkConfirm(args.entryId, args.confirm);
    if (source.transport === 'static-fs' || source.transport === 'git-local') {
      checkWorkspacePath(source.uri, `${source.transport} source root`);
    }
    const remote = isRemoteSource(source);
    if ((enforceMcpProfile || remote) && args.dryRun !== true) {
      // Fail closed on missing, unknown, replayed, expired, wrong-op, or wrong-target tokens before touching auth/network.
      wall.precheck(args.dryRunToken, 'kb_entry_remove', {
        sourceId: source.id,
        entryId: args.entryId,
      });
    }
    const driver = driverFor(source);
    const manifest = await driver.getManifest();
    const packId = manifest.packId;
    const currentTargetTrust = effectiveTrust(source.trust, manifest.trust);
    let targetTrust = currentTargetTrust;
    if (args.targetTrust !== undefined && compareTrust(normalizeTrust(args.targetTrust), currentTargetTrust) >= 0) {
      targetTrust = normalizeTrust(args.targetTrust);
    }
    const emitterTrust =
      args.emitterTrust !== undefined
        ? effectiveTrust(currentTargetTrust, normalizeTrust(args.emitterTrust))
        : currentTargetTrust;
    validateEntryId(packId, args.entryId);
    if (!canTombstone(packId, emitterTrust, args.entryId, targetTrust)) {
      throw new ToolError(
        `Tombstone rejected for '${args.entryId}': emitter '${packId}' (${emitterTrust}) cannot tombstone a target with trust ${targetTrust} outside its namespace or trust tier`,
        { code: 'KB_TOMBSTONE_UNAUTHORIZED' }
      );
    }
    const reasonCode = reasonCodeFor(args.reason ?? 'removed');
    const replacedBy =
      typeof args.replacedBy === 'string' && args.replacedBy.length > 0 ? args.replacedBy : undefined;
    if (replacedBy !== undefined) {
      validateEntryId(packId, replacedBy);
    }
    if (reasonCode === 'superseded' && replacedBy === undefined) {
      throw new ToolError('superseded requires replacedBy', { code: 'KB_INVALID_TOOL_ARGS' });
    }
    const branch = args.branch ?? null;
    const boundArgs = {
      sourceId: source.id,
      entryId: args.entryId,
      reasonCode,
      ...(replacedBy !== undefined ? { replacedBy } : {}),
      targetTrust,
      emitterTrust,
      branch,
      ...(enforceMcpProfile ? { confirm: args.confirm } : {}),
    };
    return runGuardedMutation({
      wall,
      operation: 'kb_entry_remove',
      args,
      boundArgs,
      required: enforceMcpProfile || remote,
      preview: async () => {
        const dry = await driver.removeEntry(args.entryId, {
          dryRun: true,
          targetTrust,
          emitterTrust,
          emitterPackId: packId,
          reasonCode,
          ...(replacedBy !== undefined ? { replacedBy } : {}),
          ...(branch ? { branch } : {}),
        });
        return {
          attachments: {
            sourceId: source.id,
            entryId: args.entryId,
            ...(typeof dry?.dryRunToken === 'string' ? { driverDryRunToken: dry.dryRunToken } : {}),
          },
          sourceId: source.id,
          transport: source.transport,
          remote,
          packId,
          entryId: args.entryId,
          reasonCode,
          ...(replacedBy !== undefined ? { replacedBy } : {}),
          targetTrust: dry?.preview?.targetTrust ?? targetTrust,
          branch,
        };
      },
      commit: async (attachments) => {
        const driverOpts = { targetTrust, emitterTrust, emitterPackId: packId, reasonCode };
        if (replacedBy !== undefined) driverOpts.replacedBy = replacedBy;
        if (branch) driverOpts.branch = branch;
        if (typeof attachments.driverDryRunToken === 'string') driverOpts.dryRunToken = attachments.driverDryRunToken;
        const res = await driver.removeEntry(args.entryId, driverOpts);
        return {
          ok: res?.ok !== false,
          sourceId: source.id,
          packId,
          entryId: args.entryId,
          tombstoned: res?.tombstoned !== false,
          branch: res?.branch ?? branch,
          commitSha: res?.commitSha ?? res?.activeSha ?? null,
          tombstone: res?.tombstone ?? null,
        };
      },
    });
  }

  const handlers = {
    kb_sources_list,
    kb_search,
    kb_read,
    kb_context,
    kb_sync,
    kb_source_init,
    kb_source_add,
    kb_source_update,
    kb_source_doctor,
    kb_source_remove,
    kb_source_pin,
    kb_source_toggle,
    kb_entry_save,
    kb_entry_remove,
  };

  async function dispatch(name, args = {}) {
    const toolDef = TOOL_BY_NAME.get(name);
    if (!toolDef) {
      throw new ToolError(`Unknown tool '${String(name)}'`, { code: 'KB_TOOL_UNKNOWN' });
    }
    const surface = TOOL_SURFACE_MAP.get(name);
    if (enforceMcpProfile && surface && surface.access !== 'read' && profileInfo.profile !== 'write') {
      throw buildWriteDisabledError();
    }
    validateToolArgs(toolDef, args);
    try {
      return await handlers[name](args);
    } catch (err) {
      throw normalizeToolError(err);
    }
  }

  const dispatcher = {
    kbHome,
    instance,
    wall,
    dispatch,
    readEntryRaw,
    listBatteries(extra = {}) {
      return listBatteries({ ...homeOpts, ...extra });
    },
    listSources,
    factory,
  };
  Object.defineProperty(dispatcher, MCP_ENFORCE_PROFILE_SYMBOL, {
    value(nextOpts = {}) {
      const nextProfileInfo = nextOpts.toolProfile ?? nextOpts;
      return createCoreToolDispatcher({
        ...opts,
        wall,
        factory,
        daemonClient,
        enforceMcpProfile: nextOpts.enforceMcpProfile !== false,
        toolProfile: nextProfileInfo,
      });
    },
    enumerable: false,
    configurable: false,
  });
  return Object.freeze(dispatcher);
}
