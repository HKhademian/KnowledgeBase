import {
  RELEASE_POINTER_SCHEMA,
  DAEMON_IDLE_TIMEOUT_MAX_MS,
  DAEMON_IDLE_TIMEOUT_MIN_MS,
  parseIdleTimeout,
  validateInstanceName,
} from './constants.mjs';

export { RELEASE_POINTER_SCHEMA };

export const TRUST_TIERS = Object.freeze({
  official: 4,
  team: 3,
  project: 2,
  personal: 1,
  local: 0,
});

export const TRUST_NAMES = Object.freeze(['local', 'personal', 'project', 'team', 'official']);

export const TITLE_MAX_LENGTH = 120;
export const PHRASES_MAX_ITEMS = 8;
export const PHRASE_MAX_LENGTH = 64;

export const REASON_CODES = Object.freeze([
  'superseded',
  'duplicate',
  'withdrawn',
  'invalid',
  'reorganized',
]);

export function reasonCodeFor(reason) {
  const raw = typeof reason === 'string' ? reason.trim() : '';
  const lower = raw.toLowerCase();
  if (lower.length === 0) return 'withdrawn';
  if (REASON_CODES.includes(lower)) return lower;
  if (lower.startsWith('superseded') || lower === 'replaced' || lower.startsWith('replaced by')) {
    return 'superseded';
  }
  if (lower === 'dupe') return 'duplicate';
  if (['retired', 'retire', 'removed', 'deprecated'].includes(lower)) return 'withdrawn';
  if (['spam', 'junk', 'broken'].includes(lower)) return 'invalid';
  return 'reorganized';
}

export const BACKEND_FAMILIES = Object.freeze(['static', 'dynamic', 'git']);

export const TRANSPORTS = Object.freeze([
  'static-http',
  'static-fs',
  'rest-api',
  'git-local',
  'git-remote',
]);

export const SOURCE_MODES = Object.freeze(['ro', 'rw']);

export const EVIDENCE_TIERS = Object.freeze([
  'verified-live',
  'verified-code',
  'inferred',
  'unproven',
  'user-statement',
  'reported-by-peer',
]);

export const SOURCE_TRUST_LEVELS = Object.freeze([
  'first-party',
  'tool-verified',
  'third-party',
  'peer-reported',
  'unknown',
]);

// Secret-shape regexes assembled from split fragments so the source file itself
// never carries literal token prefixes.
const SECRET_SOURCE_REF_PATTERNS = Object.freeze([
  new RegExp(
    [
      '-----',
      'BEGIN\\s+(?:[A-Z0-9 ]+\\s+)?',
      'PRIVATE\\s+KEY',
      '(?:\\s+[A-Z0-9 ]+)?',
      '-----',
    ].join('')
  ),
  new RegExp(
    '\\b' +
      ['ey', 'J'].join('') +
      '[A-Za-z0-9_-]{8,}\\.' +
      ['ey', 'J'].join('') +
      '[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\b'
  ),
  new RegExp(
    '\\b(?:' +
      ['gh', 'p_'].join('') +
      '[A-Za-z0-9_]{20,}|' +
      ['github_', 'pat_'].join('') +
      '[A-Za-z0-9_]{20,}|' +
      ['gl', 'pat-'].join('') +
      '[A-Za-z0-9_-]{20,}|' +
      ['AK', 'IA'].join('') +
      '[0-9A-Z]{16}|' +
      ['AI', 'za'].join('') +
      '[0-9A-Za-z_-]{35}|(?:' +
      ['sk', '-proj-'].join('') +
      '|' +
      ['sk', '-ant-'].join('') +
      '|' +
      ['xo', 'xb-'].join('') +
      ')[A-Za-z0-9_-]{12,})\\b'
  ),
]);

export function isSafeSourceRef(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 512) return false;
  if (/[\x00-\x1f\x7f]/.test(value)) return false;
  if (value.startsWith('/') || value.startsWith('//') || value.startsWith('\\\\')) return false;
  if (value.includes('\\')) return false;
  if (/^[A-Za-z]:/.test(value)) return false;
  const segments = value.split('/');
  for (const seg of segments) {
    if (seg === '..') return false;
  }
  for (const re of SECRET_SOURCE_REF_PATTERNS) {
    if (re.test(value)) return false;
  }
  return true;
}

export const PROVENANCE_SCHEMA = Object.freeze({
  $id: 'kb://schemas/provenance',
  type: 'object',
  additionalProperties: false,
  required: ['sourceRef', 'observedAt', 'versionScope', 'sourceTrust'],
  properties: Object.freeze({
    sourceRef: Object.freeze({
      type: 'string',
      minLength: 1,
      maxLength: 512,
      format: 'source-ref',
    }),
    observedAt: Object.freeze({ type: 'string', format: 'date-time' }),
    versionScope: Object.freeze({ type: 'string', minLength: 1, maxLength: 128 }),
    sourceTrust: Object.freeze({ type: 'string', enum: SOURCE_TRUST_LEVELS }),
  }),
});

export const EDGE_RELATIONS = Object.freeze([
  'supersedes',
  'depends_on',
  'relates_to',
  'cites',
  'see_also',
]);

export const ENTRY_EDGE_SCHEMA = Object.freeze({
  $id: 'kb://schemas/entryEdge',
  type: 'object',
  additionalProperties: false,
  required: ['rel', 'target'],
  properties: Object.freeze({
    rel: Object.freeze({ type: 'string', enum: EDGE_RELATIONS }),
    target: Object.freeze({
      type: 'string',
      minLength: 5,
      maxLength: 512,
      pattern: '^kb://',
    }),
  }),
});

export const BOOTSTRAP_OPERATIONS = Object.freeze([
  'register_source',
  'enable_pack',
  'write_harness_mcp_config',
]);

export const BACKEND_TRANSPORT_MAP = Object.freeze(
  Object.assign(Object.create(null), {
    static: Object.freeze(['static-http', 'static-fs']),
    dynamic: Object.freeze(['rest-api']),
    git: Object.freeze(['git-local', 'git-remote']),
  })
);

const PACK_ID_PATTERN = '^[a-z0-9][a-z0-9._-]*$';
const ROM_ID_PATTERN = '^[a-z0-9][a-z0-9_-]{0,63}$';
const ROM_TOOL_PREFIX_PATTERN = '^[a-z0-9][a-z0-9_-]{0,63}_$';
const INSTANCE_SLUG_PATTERN = '^[a-z0-9][a-z0-9_-]{0,31}$';
const IDLE_TIMEOUT_PATTERN = '^(?:0|never|\\d+(?:ms|s|m|h))$';
const ENTRY_ID_PATTERN = '^[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)+$';
const RELATIVE_PATH_PATTERN = '^[^/\\\\\\0]+(?:/[^/\\\\\\0]+)*$';
const SHA256_PATTERN = '^[0-9a-f]{64}$';
const ISO_DATETIME_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(Z|([+-])(\d{2}):(\d{2}))$/;

const NULLABLE_REF_SCHEMA = Object.freeze({
  oneOf: Object.freeze([
    Object.freeze({ type: 'string', minLength: 1, maxLength: 256 }),
    Object.freeze({ type: 'null' }),
  ]),
});

export const PACK_SCHEMA = Object.freeze({
  $id: 'kb://schemas/pack',
  type: 'object',
  additionalProperties: false,
  required: [
    'schemaVersion',
    'packId',
    'title',
    'version',
    'trust',
    'entryCount',
    'updatedAt',
  ],
  properties: Object.freeze({
    schemaVersion: Object.freeze({ type: 'integer', minimum: 1 }),
    packId: Object.freeze({ type: 'string', minLength: 1, maxLength: 128, pattern: PACK_ID_PATTERN }),
    title: Object.freeze({ type: 'string', minLength: 1, maxLength: TITLE_MAX_LENGTH }),
    version: Object.freeze({ type: 'string', minLength: 1, maxLength: 64 }),
    trust: Object.freeze({ type: 'string', enum: TRUST_NAMES }),
    entryCount: Object.freeze({ type: 'integer', minimum: 0 }),
    updatedAt: Object.freeze({ type: 'string', format: 'date-time' }),
    maintainers: Object.freeze({
      type: 'array',
      items: Object.freeze({ type: 'string', minLength: 1, maxLength: 256 }),
    }),
    license: Object.freeze({ type: 'string', minLength: 1, maxLength: 128 }),
  }),
});

export const HEADER_SCHEMA = Object.freeze({
  $id: 'kb://schemas/header',
  type: 'object',
  additionalProperties: false,
  required: ['id', 'title', 'category', 'tags', 'phrases', 'updatedAt'],
  properties: Object.freeze({
    id: Object.freeze({ type: 'string', minLength: 3, maxLength: 256, pattern: ENTRY_ID_PATTERN }),
    title: Object.freeze({ type: 'string', minLength: 1, maxLength: TITLE_MAX_LENGTH }),
    category: Object.freeze({ type: 'string', minLength: 1, maxLength: 128 }),
    tags: Object.freeze({
      type: 'array',
      items: Object.freeze({ type: 'string', minLength: 1, maxLength: 128 }),
    }),
    phrases: Object.freeze({
      type: 'array',
      maxItems: PHRASES_MAX_ITEMS,
      items: Object.freeze({ type: 'string', minLength: 1, maxLength: PHRASE_MAX_LENGTH }),
    }),
    updatedAt: Object.freeze({ type: 'string', format: 'date-time' }),
    status: Object.freeze({ type: 'string', enum: Object.freeze(['active', 'draft', 'deprecated']) }),
    version: Object.freeze({ type: 'string', minLength: 1, maxLength: 64 }),
    aliases: Object.freeze({
      type: 'array',
      items: Object.freeze({ type: 'string', minLength: 1, maxLength: 256 }),
    }),
    refs: Object.freeze({
      type: 'array',
      items: Object.freeze({ type: 'string', minLength: 1, maxLength: 512 }),
    }),
    edges: Object.freeze({
      type: 'array',
      items: ENTRY_EDGE_SCHEMA,
    }),
    supersedes: Object.freeze({
      type: 'array',
      items: Object.freeze({ type: 'string', minLength: 1, maxLength: 512 }),
    }),
    evidenceTier: Object.freeze({ type: 'string', enum: EVIDENCE_TIERS }),
    provenance: PROVENANCE_SCHEMA,
  }),
});

export const REPO_EDGE_SCHEMA = Object.freeze({
  $id: 'kb://schemas/repoEdge',
  type: 'object',
  additionalProperties: false,
  required: ['uri', 'trust'],
  properties: Object.freeze({
    uri: Object.freeze({ type: 'string', minLength: 1, maxLength: 2048 }),
    trust: Object.freeze({ type: 'string', enum: TRUST_NAMES }),
    packId: Object.freeze({ type: 'string', minLength: 1, maxLength: 128, pattern: PACK_ID_PATTERN }),
    label: Object.freeze({ type: 'string', minLength: 1, maxLength: 256 }),
    transport: Object.freeze({ type: 'string', enum: TRANSPORTS }),
    pinnedRef: NULLABLE_REF_SCHEMA,
    authRef: NULLABLE_REF_SCHEMA,
    enabled: Object.freeze({ type: 'boolean' }),
  }),
});

export const TOMBSTONE_SCHEMA = Object.freeze({
  $id: 'kb://schemas/tombstone',
  type: 'object',
  additionalProperties: false,
  required: ['id', 'reasonCode', 'deletedAt'],
  properties: Object.freeze({
    id: Object.freeze({ type: 'string', minLength: 3, maxLength: 256, pattern: ENTRY_ID_PATTERN }),
    reasonCode: Object.freeze({ type: 'string', enum: REASON_CODES }),
    deletedAt: Object.freeze({ type: 'string', format: 'date-time' }),
    emitterPackId: Object.freeze({
      type: 'string',
      minLength: 1,
      maxLength: 128,
      pattern: PACK_ID_PATTERN,
    }),
    replacedBy: Object.freeze({
      type: 'string',
      minLength: 3,
      maxLength: 256,
      pattern: ENTRY_ID_PATTERN,
    }),
    targetTrust: Object.freeze({ type: 'string', enum: TRUST_NAMES }),
    notePath: Object.freeze({
      type: 'string',
      minLength: 1,
      maxLength: 1024,
      pattern: RELATIVE_PATH_PATTERN,
      format: 'relative-path',
    }),
  }),
});

export const INDEX_ENTRY_SCHEMA = Object.freeze({
  $id: 'kb://schemas/indexEntry',
  type: 'object',
  additionalProperties: false,
  required: ['id', 'path', 'title', 'category', 'updatedAt', 'sha256', 'byteLength'],
  properties: Object.freeze({
    id: Object.freeze({ type: 'string', minLength: 3, maxLength: 256, pattern: ENTRY_ID_PATTERN }),
    path: Object.freeze({
      type: 'string',
      minLength: 1,
      maxLength: 1024,
      pattern: RELATIVE_PATH_PATTERN,
      format: 'relative-path',
    }),
    title: Object.freeze({ type: 'string', minLength: 1, maxLength: TITLE_MAX_LENGTH }),
    category: Object.freeze({ type: 'string', minLength: 1, maxLength: 128 }),
    updatedAt: Object.freeze({ type: 'string', format: 'date-time' }),
    sha256: Object.freeze({ type: 'string', pattern: SHA256_PATTERN }),
    byteLength: Object.freeze({ type: 'integer', minimum: 0 }),
    status: Object.freeze({ type: 'string', enum: Object.freeze(['active', 'draft', 'deprecated']) }),
    version: Object.freeze({ type: 'string', minLength: 1, maxLength: 64 }),
  }),
});

export const INDEX_CATEGORY_SCHEMA = Object.freeze({
  $id: 'kb://schemas/indexCategory',
  type: 'object',
  additionalProperties: false,
  required: ['category', 'count', 'ids'],
  properties: Object.freeze({
    category: Object.freeze({ type: 'string', minLength: 1, maxLength: 128 }),
    count: Object.freeze({ type: 'integer', minimum: 0 }),
    ids: Object.freeze({
      type: 'array',
      items: Object.freeze({ type: 'string', minLength: 3, maxLength: 256, pattern: ENTRY_ID_PATTERN }),
    }),
  }),
});

export const INDEX_TAG_SCHEMA = Object.freeze({
  $id: 'kb://schemas/indexTag',
  type: 'object',
  additionalProperties: false,
  required: ['tag', 'count', 'ids'],
  properties: Object.freeze({
    tag: Object.freeze({ type: 'string', minLength: 1, maxLength: 128 }),
    count: Object.freeze({ type: 'integer', minimum: 0 }),
    ids: Object.freeze({
      type: 'array',
      items: Object.freeze({ type: 'string', minLength: 3, maxLength: 256, pattern: ENTRY_ID_PATTERN }),
    }),
  }),
});

export const INDEX_PHRASE_SCHEMA = Object.freeze({
  $id: 'kb://schemas/indexPhrase',
  type: 'object',
  additionalProperties: false,
  required: ['phrase', 'count', 'ids'],
  properties: Object.freeze({
    phrase: Object.freeze({ type: 'string', minLength: 1, maxLength: PHRASE_MAX_LENGTH }),
    count: Object.freeze({ type: 'integer', minimum: 0 }),
    ids: Object.freeze({
      type: 'array',
      items: Object.freeze({ type: 'string', minLength: 3, maxLength: 256, pattern: ENTRY_ID_PATTERN }),
    }),
  }),
});

export const SOURCE_SCHEMA = Object.freeze({
  $id: 'kb://schemas/source',
  type: 'object',
  additionalProperties: false,
  required: ['id', 'backend', 'transport', 'uri', 'trust', 'mode', 'enabled'],
  properties: Object.freeze({
    id: Object.freeze({ type: 'string', minLength: 1, maxLength: 128, pattern: PACK_ID_PATTERN }),
    backend: Object.freeze({ type: 'string', enum: BACKEND_FAMILIES }),
    transport: Object.freeze({ type: 'string', enum: TRANSPORTS }),
    uri: Object.freeze({ type: 'string', minLength: 1, maxLength: 2048 }),
    trust: Object.freeze({ type: 'string', enum: TRUST_NAMES }),
    mode: Object.freeze({ type: 'string', enum: SOURCE_MODES }),
    enabled: Object.freeze({ type: 'boolean' }),
    pinnedRef: NULLABLE_REF_SCHEMA,
    authRef: NULLABLE_REF_SCHEMA,
    tags: Object.freeze({
      type: 'array',
      items: Object.freeze({ type: 'string', minLength: 1, maxLength: 128 }),
    }),
    packId: Object.freeze({ type: 'string', minLength: 1, maxLength: 128, pattern: PACK_ID_PATTERN }),
    label: Object.freeze({ type: 'string', minLength: 1, maxLength: 256 }),
    originAllowlist: Object.freeze({
      type: 'array',
      items: Object.freeze({ type: 'string', minLength: 1, maxLength: 2048 }),
    }),
    timeoutMs: Object.freeze({ type: 'integer', minimum: 100, maximum: 300_000 }),
  }),
});

export const CATALOG_SCHEMA = Object.freeze({
  $id: 'kb://schemas/catalog',
  type: 'object',
  additionalProperties: false,
  required: ['schemaVersion', 'catalogId', 'title', 'updatedAt'],
  properties: Object.freeze({
    schemaVersion: Object.freeze({ type: 'integer', minimum: 1 }),
    catalogId: Object.freeze({
      type: 'string',
      minLength: 1,
      maxLength: 128,
      pattern: PACK_ID_PATTERN,
    }),
    id: Object.freeze({ type: 'string', minLength: 1, maxLength: 128, pattern: PACK_ID_PATTERN }),
    title: Object.freeze({ type: 'string', minLength: 1, maxLength: TITLE_MAX_LENGTH }),
    updatedAt: Object.freeze({ type: 'string', format: 'date-time' }),
    trust: Object.freeze({ type: 'string', enum: TRUST_NAMES }),
    repos: Object.freeze({
      type: 'array',
      items: REPO_EDGE_SCHEMA,
    }),
    sources: Object.freeze({
      type: 'array',
      items: Object.freeze({
        oneOf: Object.freeze([
          Object.freeze({ type: 'string', minLength: 1, maxLength: 2048 }),
          SOURCE_SCHEMA,
        ]),
      }),
    }),
  }),
});

export const ENDPOINT_TRANSPORTS = Object.freeze([
  'stdio',
  'streamable-http',
  'http-sse',
  'unix-socket',
]);

export const ROM_PUBLIC_EXPORT_POLICIES = Object.freeze([
  'allow',
  'strip',
  'exclude',
]);

export const ROM_MANIFEST_SCHEMA = Object.freeze({
  $id: 'kb://schemas/rom',
  type: 'object',
  additionalProperties: false,
  required: ['schemaVersion', 'romId', 'packId', 'version', 'maxTrust'],
  properties: Object.freeze({
    schemaVersion: Object.freeze({ type: 'integer', const: 1 }),
    romId: Object.freeze({
      type: 'string',
      minLength: 1,
      maxLength: 64,
      pattern: ROM_ID_PATTERN,
    }),
    packId: Object.freeze({
      type: 'string',
      minLength: 1,
      maxLength: 128,
      pattern: PACK_ID_PATTERN,
    }),
    version: Object.freeze({ type: 'string', minLength: 1, maxLength: 64 }),
    maxTrust: Object.freeze({ type: 'string', enum: TRUST_NAMES }),
    title: Object.freeze({ type: 'string', minLength: 1, maxLength: TITLE_MAX_LENGTH }),
    mcpToolPrefix: Object.freeze({
      type: 'string',
      minLength: 2,
      maxLength: 65,
      pattern: ROM_TOOL_PREFIX_PATTERN,
    }),
    secretPlane: Object.freeze({ type: 'boolean' }),
    publicExportPolicy: Object.freeze({
      type: 'string',
      enum: ROM_PUBLIC_EXPORT_POLICIES,
    }),
    usesLoopbackTcp: Object.freeze({ type: 'boolean' }),
    romDataDir: Object.freeze({
      type: 'string',
      minLength: 1,
      maxLength: 128,
      pattern: '^rom-data(?:/[a-z0-9][a-z0-9._-]*)*$',
      format: 'relative-path',
    }),
    binary: Object.freeze({
      type: 'string',
      minLength: 1,
      maxLength: 256,
      pattern: '^[a-z0-9][a-z0-9._-]*$',
    }),
    capabilities: Object.freeze({
      type: 'array',
      maxItems: 32,
      uniqueItems: true,
      items: Object.freeze({
        type: 'string',
        minLength: 1,
        maxLength: 64,
        pattern: '^[a-z0-9][a-z0-9._:-]*$',
      }),
    }),
    updatedAt: Object.freeze({ type: 'string', format: 'date-time' }),
  }),
});

export const ENDPOINT_SCHEMA = Object.freeze({
  $id: 'kb://schemas/endpoint',
  type: 'object',
  additionalProperties: false,
  required: ['id', 'url', 'battery', 'profile', 'enabled'],
  properties: Object.freeze({
    id: Object.freeze({ type: 'string', minLength: 1, maxLength: 128, pattern: PACK_ID_PATTERN }),
    url: Object.freeze({ type: 'string', minLength: 1, maxLength: 2048 }),
    battery: Object.freeze({ type: 'string', minLength: 1, maxLength: 128 }),
    profile: Object.freeze({ type: 'string', minLength: 1, maxLength: 128 }),
    enabled: Object.freeze({ type: 'boolean' }),
    romId: Object.freeze({
      type: 'string',
      minLength: 1,
      maxLength: 64,
      pattern: ROM_ID_PATTERN,
    }),
    transport: Object.freeze({ type: 'string', enum: ENDPOINT_TRANSPORTS }),
    mcpToolPrefix: Object.freeze({
      type: 'string',
      minLength: 2,
      maxLength: 65,
      pattern: ROM_TOOL_PREFIX_PATTERN,
    }),
    authRef: NULLABLE_REF_SCHEMA,
    timeoutMs: Object.freeze({ type: 'integer', minimum: 100, maximum: 300_000 }),
  }),
});

export const DAEMON_CONFIG_SCHEMA = Object.freeze({
  $id: 'kb://schemas/daemonConfig',
  type: 'object',
  additionalProperties: false,
  required: ['schemaVersion', 'instance'],
  properties: Object.freeze({
    schemaVersion: Object.freeze({ type: 'integer', const: 1 }),
    instance: Object.freeze({
      type: 'string',
      minLength: 1,
      maxLength: 32,
      pattern: INSTANCE_SLUG_PATTERN,
    }),
    idleTimeout: Object.freeze({
      type: 'string',
      minLength: 1,
      maxLength: 32,
      pattern: IDLE_TIMEOUT_PATTERN,
    }),
    updatedAt: Object.freeze({ type: 'string', format: 'date-time' }),
  }),
});

export const DAEMON_METADATA_SCHEMA = Object.freeze({
  $id: 'kb://schemas/daemonMetadata',
  type: 'object',
  additionalProperties: false,
  required: [
    'schemaVersion',
    'instance',
    'pid',
    'startedAt',
    'updatedAt',
    'idleTimeoutMs',
    'lastActivityAt',
    'expiresAt',
  ],
  properties: Object.freeze({
    schemaVersion: Object.freeze({ type: 'integer', const: 1 }),
    instance: Object.freeze({
      type: 'string',
      minLength: 1,
      maxLength: 32,
      pattern: INSTANCE_SLUG_PATTERN,
    }),
    pid: Object.freeze({ type: 'integer', minimum: 1 }),
    startedAt: Object.freeze({ type: 'string', format: 'date-time' }),
    updatedAt: Object.freeze({ type: 'string', format: 'date-time' }),
    idleTimeoutMs: Object.freeze({
      oneOf: Object.freeze([
        Object.freeze({
          type: 'integer',
          minimum: DAEMON_IDLE_TIMEOUT_MIN_MS,
          maximum: DAEMON_IDLE_TIMEOUT_MAX_MS,
        }),
        Object.freeze({ type: 'null' }),
      ]),
    }),
    lastActivityAt: Object.freeze({ type: 'string', format: 'date-time' }),
    expiresAt: Object.freeze({
      oneOf: Object.freeze([
        Object.freeze({ type: 'string', format: 'date-time' }),
        Object.freeze({ type: 'null' }),
      ]),
    }),
  }),
});

export const INSTANCE_BINDING_SCHEMA = Object.freeze({
  $id: 'kb://schemas/instanceBinding',
  type: 'object',
  additionalProperties: false,
  required: ['dir', 'instance', 'updatedAt'],
  properties: Object.freeze({
    dir: Object.freeze({ type: 'string', minLength: 1, maxLength: 4096 }),
    instance: Object.freeze({
      type: 'string',
      minLength: 1,
      maxLength: 32,
      pattern: INSTANCE_SLUG_PATTERN,
    }),
    idleTimeout: Object.freeze({
      type: 'string',
      minLength: 1,
      maxLength: 32,
      pattern: IDLE_TIMEOUT_PATTERN,
    }),
    updatedAt: Object.freeze({ type: 'string', format: 'date-time' }),
  }),
});

const BOOTSTRAP_REGISTER_SOURCE_OP_SCHEMA = Object.freeze({
  type: 'object',
  additionalProperties: false,
  required: ['op', 'id', 'backend', 'transport', 'uri', 'trust', 'mode'],
  properties: Object.freeze({
    op: Object.freeze({ type: 'string', const: 'register_source' }),
    id: Object.freeze({ type: 'string', minLength: 1, maxLength: 128, pattern: PACK_ID_PATTERN }),
    backend: Object.freeze({ type: 'string', enum: BACKEND_FAMILIES }),
    transport: Object.freeze({ type: 'string', enum: TRANSPORTS }),
    uri: Object.freeze({ type: 'string', minLength: 1, maxLength: 2048 }),
    trust: Object.freeze({ type: 'string', enum: TRUST_NAMES }),
    mode: Object.freeze({ type: 'string', enum: SOURCE_MODES }),
    enabled: Object.freeze({ type: 'boolean' }),
    pinnedRef: NULLABLE_REF_SCHEMA,
    authRef: NULLABLE_REF_SCHEMA,
    tags: Object.freeze({
      type: 'array',
      items: Object.freeze({ type: 'string', minLength: 1, maxLength: 128 }),
    }),
    packId: Object.freeze({ type: 'string', minLength: 1, maxLength: 128, pattern: PACK_ID_PATTERN }),
    label: Object.freeze({
      type: 'string',
      minLength: 1,
      maxLength: 128,
      pattern: '^[A-Za-z0-9][A-Za-z0-9._ -]{0,127}$',
    }),
    originAllowlist: Object.freeze({
      type: 'array',
      items: Object.freeze({ type: 'string', minLength: 1, maxLength: 2048 }),
    }),
    timeoutMs: Object.freeze({ type: 'integer', minimum: 100, maximum: 300_000 }),
  }),
});

const BOOTSTRAP_ENABLE_PACK_OP_SCHEMA = Object.freeze({
  type: 'object',
  additionalProperties: false,
  required: ['op', 'packId'],
  properties: Object.freeze({
    op: Object.freeze({ type: 'string', const: 'enable_pack' }),
    packId: Object.freeze({ type: 'string', minLength: 1, maxLength: 128, pattern: PACK_ID_PATTERN }),
    sourceId: Object.freeze({ type: 'string', minLength: 1, maxLength: 128, pattern: PACK_ID_PATTERN }),
    targetDir: Object.freeze({ type: 'string', minLength: 1, maxLength: 4096 }),
    materializeInstructions: Object.freeze({ type: 'boolean' }),
  }),
});

const BOOTSTRAP_WRITE_MCP_OP_SCHEMA = Object.freeze({
  type: 'object',
  additionalProperties: false,
  required: ['op', 'format', 'configPath'],
  properties: Object.freeze({
    op: Object.freeze({ type: 'string', const: 'write_harness_mcp_config' }),
    format: Object.freeze({
      type: 'string',
      enum: Object.freeze(['vscode', 'json-mcpServers', 'toml']),
    }),
    configPath: Object.freeze({ type: 'string', minLength: 1, maxLength: 4096 }),
    serverName: Object.freeze({
      type: 'string',
      minLength: 1,
      maxLength: 128,
      pattern: '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$',
    }),
    instance: Object.freeze({
      type: 'string',
      minLength: 1,
      maxLength: 32,
      pattern: INSTANCE_SLUG_PATTERN,
    }),
    authRef: NULLABLE_REF_SCHEMA,
  }),
});

export const BOOTSTRAP_MANIFEST_SCHEMA = Object.freeze({
  $id: 'kb://schemas/bootstrapManifest',
  type: 'object',
  additionalProperties: false,
  required: ['schemaVersion', 'title', 'operations'],
  properties: Object.freeze({
    schemaVersion: Object.freeze({ type: 'integer', const: 1 }),
    manifestId: Object.freeze({ type: 'string', minLength: 1, maxLength: 128, pattern: PACK_ID_PATTERN }),
    title: Object.freeze({ type: 'string', minLength: 1, maxLength: TITLE_MAX_LENGTH }),
    trust: Object.freeze({ type: 'string', enum: TRUST_NAMES }),
    updatedAt: Object.freeze({ type: 'string', format: 'date-time' }),
    docsPackId: Object.freeze({ type: 'string', minLength: 1, maxLength: 128, pattern: PACK_ID_PATTERN }),
    signature: Object.freeze({ type: 'string', minLength: 1, maxLength: 512 }),
    operations: Object.freeze({
      type: 'array',
      minItems: 1,
      maxItems: 64,
      items: Object.freeze({
        oneOf: Object.freeze([
          BOOTSTRAP_REGISTER_SOURCE_OP_SCHEMA,
          BOOTSTRAP_ENABLE_PACK_OP_SCHEMA,
          BOOTSTRAP_WRITE_MCP_OP_SCHEMA,
        ]),
      }),
    }),
  }),
});

export const PROVENANCE_ROW_SCHEMA = Object.freeze({
  $id: 'kb://schemas/provenanceRow',
  type: 'object',
  additionalProperties: false,
  required: ['id', 'evidenceTier', 'observedAt', 'versionScope', 'sourceTrust'],
  properties: Object.freeze({
    id: Object.freeze({ type: 'string', minLength: 3, maxLength: 256, pattern: ENTRY_ID_PATTERN }),
    evidenceTier: Object.freeze({ type: 'string', enum: EVIDENCE_TIERS }),
    observedAt: Object.freeze({ type: 'string', format: 'date-time' }),
    versionScope: Object.freeze({ type: 'string', minLength: 1, maxLength: 128 }),
    sourceTrust: Object.freeze({ type: 'string', enum: SOURCE_TRUST_LEVELS }),
    sourceRef: Object.freeze({
      type: 'string',
      minLength: 1,
      maxLength: 512,
      format: 'source-ref',
    }),
    sha256: Object.freeze({ type: 'string', pattern: SHA256_PATTERN }),
  }),
});

export const TOOL_SURFACE_SCHEMA = Object.freeze({
  $id: 'kb://schemas/toolSurface',
  type: 'object',
  additionalProperties: false,
  required: ['name', 'access', 'requiresScope', 'confirm', 'workspaceBound'],
  properties: Object.freeze({
    name: Object.freeze({ type: 'string', minLength: 1, maxLength: 128 }),
    access: Object.freeze({
      type: 'string',
      enum: Object.freeze(['read', 'write', 'destructive', 'sync']),
    }),
    requiresScope: Object.freeze({
      type: 'array',
      uniqueItems: true,
      items: Object.freeze({
        type: 'string',
        enum: Object.freeze(['sourceId', 'entryId', 'workspaceRoot', 'instance']),
      }),
    }),
    confirm: Object.freeze({ type: 'string', enum: Object.freeze(['none', 'exact-id']) }),
    workspaceBound: Object.freeze({ type: 'boolean' }),
  }),
});

export const HASH_ROW_SCHEMA = Object.freeze({
  $id: 'kb://schemas/hashRow',
  type: 'object',
  additionalProperties: false,
  required: ['id', 'sha256', 'byteLength', 'headerBytes'],
  properties: Object.freeze({
    id: Object.freeze({ type: 'string', minLength: 3, maxLength: 256, pattern: ENTRY_ID_PATTERN }),
    sha256: Object.freeze({ type: 'string', pattern: SHA256_PATTERN }),
    byteLength: Object.freeze({ type: 'integer', minimum: 0 }),
    headerBytes: Object.freeze({ type: 'integer', minimum: 0 }),
    summaryRange: Object.freeze({
      type: 'array',
      minItems: 2,
      maxItems: 2,
      items: Object.freeze({ type: 'integer', minimum: 0 }),
    }),
  }),
});

export const SCHEMAS = Object.freeze({
  pack: PACK_SCHEMA,
  header: HEADER_SCHEMA,
  repoEdge: REPO_EDGE_SCHEMA,
  tombstone: TOMBSTONE_SCHEMA,
  indexEntry: INDEX_ENTRY_SCHEMA,
  indexCategory: INDEX_CATEGORY_SCHEMA,
  indexTag: INDEX_TAG_SCHEMA,
  indexPhrase: INDEX_PHRASE_SCHEMA,
  provenanceRow: PROVENANCE_ROW_SCHEMA,
  catalog: CATALOG_SCHEMA,
  source: SOURCE_SCHEMA,
  toolSurface: TOOL_SURFACE_SCHEMA,
  endpoint: ENDPOINT_SCHEMA,
  rom: ROM_MANIFEST_SCHEMA,
});

export class ValidationError extends Error {
  constructor(message, { schemaName = 'unknown', errors = [] } = {}) {
    super(message);
    this.name = 'ValidationError';
    this.code = 'KB_VALIDATION_ERROR';
    this.schemaName = schemaName;
    this.errors = errors;
  }
}

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isValidIsoDateTime(value) {
  const match = ISO_DATETIME_RE.exec(value);
  if (!match) return false;

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);

  if (month < 1 || month > 12) return false;
  if (day < 1 || day > 31) return false;
  if (hour < 0 || hour > 23) return false;
  if (minute < 0 || minute > 59) return false;
  if (second < 0 || second > 59) return false;

  if (match[7] !== 'Z') {
    const offsetHour = Number(match[9]);
    const offsetMinute = Number(match[10]);
    if (offsetHour < 0 || offsetHour > 23 || offsetMinute < 0 || offsetMinute > 59) {
      return false;
    }
  }

  const checkDate = new Date(0);
  checkDate.setUTCFullYear(year, month - 1, day);
  checkDate.setUTCHours(hour, minute, second, 0);
  if (
    Number.isNaN(checkDate.getTime()) ||
    checkDate.getUTCFullYear() !== year ||
    checkDate.getUTCMonth() !== month - 1 ||
    checkDate.getUTCDate() !== day ||
    checkDate.getUTCHours() !== hour ||
    checkDate.getUTCMinutes() !== minute ||
    checkDate.getUTCSeconds() !== second
  ) {
    return false;
  }

  return !Number.isNaN(Date.parse(value));
}

function isSafeRelativePath(value) {
  if (value.length === 0 || value.startsWith('/') || value.endsWith('/')) return false;
  if (value.includes('\\') || value.includes('\0') || value.includes('//')) return false;
  if (/^[A-Za-z]:/.test(value)) return false;
  const segments = value.split('/');
  for (const seg of segments) {
    if (seg.length === 0 || seg === '.' || seg === '..') return false;
  }
  return true;
}

function validateNode(schema, value, pointer, errors, ctx = { persisted: false }) {
  if (Array.isArray(schema.oneOf)) {
    let matches = 0;
    for (const sub of schema.oneOf) {
      const subErrors = [];
      validateNode(sub, value, pointer, subErrors, ctx);
      if (subErrors.length === 0) {
        matches += 1;
      }
    }
    if (matches !== 1) {
      errors.push({
        path: pointer,
        message: `must match exactly one allowed schema (matched ${matches})`,
      });
    }
    return;
  }

  if (schema.type) {
    switch (schema.type) {
      case 'object':
        if (!isPlainObject(value)) {
          errors.push({ path: pointer, message: 'must be a plain object' });
          return;
        }
        break;
      case 'array':
        if (!Array.isArray(value)) {
          errors.push({ path: pointer, message: 'must be an array' });
          return;
        }
        break;
      case 'string':
        if (typeof value !== 'string') {
          errors.push({ path: pointer, message: 'must be a string' });
          return;
        }
        break;
      case 'integer':
        if (typeof value !== 'number' || !Number.isInteger(value)) {
          errors.push({ path: pointer, message: 'must be an integer' });
          return;
        }
        break;
      case 'number':
        if (typeof value !== 'number' || !Number.isFinite(value)) {
          errors.push({ path: pointer, message: 'must be a finite number' });
          return;
        }
        break;
      case 'boolean':
        if (typeof value !== 'boolean') {
          errors.push({ path: pointer, message: 'must be a boolean' });
          return;
        }
        break;
      case 'null':
        if (value !== null) {
          errors.push({ path: pointer, message: 'must be null' });
          return;
        }
        break;
      default:
        errors.push({ path: pointer, message: `unsupported schema type: ${schema.type}` });
        return;
    }
  }

  if (Array.isArray(schema.enum) && !schema.enum.includes(value)) {
    errors.push({
      path: pointer,
      message: `must be one of: ${schema.enum.join(', ')}`,
    });
  }

  if (schema.const !== undefined && value !== schema.const) {
    errors.push({ path: pointer, message: `must equal ${JSON.stringify(schema.const)}` });
  }

  if (typeof value === 'string') {
    if (ctx.persisted && /[\r\n]/.test(value)) {
      errors.push({ path: pointer, message: 'must not contain CR or LF characters' });
    }
    if (schema.minLength !== undefined && value.length < schema.minLength) {
      errors.push({ path: pointer, message: `must have length >= ${schema.minLength}` });
    }
    if (schema.maxLength !== undefined && value.length > schema.maxLength) {
      errors.push({ path: pointer, message: `must have length <= ${schema.maxLength}` });
    }
    if (schema.pattern !== undefined) {
      const re = new RegExp(schema.pattern);
      if (!re.test(value)) {
        errors.push({ path: pointer, message: `must match pattern ${schema.pattern}` });
      }
    }
    if (schema.format === 'date-time' && !isValidIsoDateTime(value)) {
      errors.push({ path: pointer, message: 'must be a valid ISO-8601 date-time string' });
    }
    if (schema.format === 'relative-path' && !isSafeRelativePath(value)) {
      errors.push({
        path: pointer,
        message: 'must be a safe relative POSIX path without leading /, \\, //, or ./.. segments',
      });
    }
    if (schema.format === 'source-ref' && !isSafeSourceRef(value)) {
      errors.push({
        path: pointer,
        message: 'must be a safe relative POSIX path or opaque artifact id without secrets',
      });
    }
  }

  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) {
      errors.push({ path: pointer, message: `must be >= ${schema.minimum}` });
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      errors.push({ path: pointer, message: `must be <= ${schema.maximum}` });
    }
  }

  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) {
      errors.push({ path: pointer, message: `must have at least ${schema.minItems} item(s)` });
    }
    if (schema.maxItems !== undefined && value.length > schema.maxItems) {
      errors.push({ path: pointer, message: `must have at most ${schema.maxItems} item(s)` });
    }
    if (schema.uniqueItems === true) {
      const seen = new Set();
      for (let i = 0; i < value.length; i += 1) {
        const item = value[i];
        const key =
          typeof item === 'object' && item !== null ? JSON.stringify(item) : `${typeof item}:${String(item)}`;
        if (seen.has(key)) {
          errors.push({ path: `${pointer}[${i}]`, message: 'array items must be unique' });
          break;
        }
        seen.add(key);
      }
    }
    if (schema.items) {
      for (let i = 0; i < value.length; i += 1) {
        validateNode(schema.items, value[i], `${pointer}[${i}]`, errors, ctx);
      }
    }
  }

  if (isPlainObject(value)) {
    const props = schema.properties ?? {};
    const required = schema.required ?? [];

    for (const reqKey of required) {
      if (!Object.prototype.hasOwnProperty.call(value, reqKey) || value[reqKey] === undefined) {
        errors.push({ path: `${pointer}.${reqKey}`, message: 'is required' });
      }
    }

    for (const key of Object.keys(value)) {
      const childPath = `${pointer}.${key}`;
      if (!Object.prototype.hasOwnProperty.call(props, key)) {
        if (schema.additionalProperties === false) {
          errors.push({ path: childPath, message: 'additional property is not allowed' });
        }
        continue;
      }
      if (value[key] === undefined) {
        errors.push({ path: childPath, message: 'must not be undefined' });
        continue;
      }
      validateNode(props[key], value[key], childPath, errors, ctx);
    }

    // Semantic guards for instance schemas (slug denylist + strict idle-timeout grammar)
    if (
      (schema.$id === 'kb://schemas/daemonConfig' ||
        schema.$id === 'kb://schemas/daemonMetadata' ||
        schema.$id === 'kb://schemas/instanceBinding') &&
      typeof value.instance === 'string'
    ) {
      try {
        validateInstanceName(value.instance);
      } catch (err) {
        errors.push({ path: `${pointer}.instance`, message: `invalid instance name: ${err.message}` });
      }
    }
    if (
      (schema.$id === 'kb://schemas/daemonConfig' ||
        schema.$id === 'kb://schemas/instanceBinding') &&
      typeof value.idleTimeout === 'string'
    ) {
      try {
        parseIdleTimeout(value.idleTimeout, { allowDisabled: true, allowUnset: false });
      } catch (err) {
        errors.push({ path: `${pointer}.idleTimeout`, message: err.message });
      }
    }

    if (
      schema.$id === 'kb://schemas/hashRow' &&
      typeof value.byteLength === 'number' &&
      Number.isInteger(value.byteLength)
    ) {
      if (typeof value.headerBytes === 'number' && value.headerBytes > value.byteLength) {
        errors.push({
          path: `${pointer}.headerBytes`,
          message: `must be <= byteLength (${value.byteLength})`,
        });
      }
      if (Array.isArray(value.summaryRange) && value.summaryRange.length === 2) {
        const [start, end] = value.summaryRange;
        if (
          typeof start === 'number' &&
          typeof end === 'number' &&
          !(start >= 0 && start < end && end <= value.byteLength)
        ) {
          errors.push({
            path: `${pointer}.summaryRange`,
            message: `must satisfy 0 <= start < end <= byteLength (${value.byteLength})`,
          });
        }
      }
    }

    if (
      schema.$id === 'kb://schemas/tombstone' &&
      value.reasonCode === 'superseded' &&
      (typeof value.replacedBy !== 'string' || value.replacedBy.length === 0)
    ) {
      errors.push({
        path: `${pointer}.replacedBy`,
        message: 'is required when reasonCode is superseded',
      });
    }

    if (
      schema.$id === 'kb://schemas/toolSurface' &&
      typeof value.access === 'string' &&
      value.access !== 'read' &&
      value.workspaceBound !== true
    ) {
      errors.push({
        path: `${pointer}.workspaceBound`,
        message: `must be true for non-read access '${value.access}'`,
      });
    }

    if (schema.$id === 'kb://schemas/rom') {
      if (value.secretPlane === true && value.publicExportPolicy !== 'exclude') {
        errors.push({
          path: `${pointer}.publicExportPolicy`,
          message: "must be 'exclude' when secretPlane is true",
        });
      }
      if (typeof value.mcpToolPrefix === 'string' && value.mcpToolPrefix.startsWith('kb_')) {
        errors.push({
          path: `${pointer}.mcpToolPrefix`,
          message: "must not use reserved core prefix 'kb_'",
        });
      }
    }

    // Semantic guard for source schema: transport must belong to backend family
    if (
      schema.$id === 'kb://schemas/source' &&
      typeof value.backend === 'string' &&
      typeof value.transport === 'string' &&
      Object.prototype.hasOwnProperty.call(BACKEND_TRANSPORT_MAP, value.backend)
    ) {
      const allowedTransports = BACKEND_TRANSPORT_MAP[value.backend];
      if (!allowedTransports.includes(value.transport)) {
        errors.push({
          path: `${pointer}.transport`,
          message: `transport '${value.transport}' is incompatible with backend '${value.backend}'`,
        });
      }
      if (value.transport === 'static-http' && value.mode === 'rw') {
        errors.push({
          path: `${pointer}.mode`,
          message: "transport 'static-http' is read-only and does not support mode 'rw'",
        });
      }
    }
  }
}

function resolveSchema(schemaNameOrObj) {
  if (typeof schemaNameOrObj === 'string') {
    if (schemaNameOrObj === 'rom') {
      return { name: 'rom', schema: ROM_MANIFEST_SCHEMA };
    }
    if (Object.prototype.hasOwnProperty.call(SCHEMAS, schemaNameOrObj)) {
      return { name: schemaNameOrObj, schema: SCHEMAS[schemaNameOrObj] };
    }
    if (schemaNameOrObj === 'releasePointer') {
      return { name: 'releasePointer', schema: RELEASE_POINTER_SCHEMA };
    }
    if (schemaNameOrObj === 'daemonConfig') {
      return { name: 'daemonConfig', schema: DAEMON_CONFIG_SCHEMA };
    }
    if (schemaNameOrObj === 'daemonMetadata') {
      return { name: 'daemonMetadata', schema: DAEMON_METADATA_SCHEMA };
    }
    if (schemaNameOrObj === 'instanceBinding') {
      return { name: 'instanceBinding', schema: INSTANCE_BINDING_SCHEMA };
    }
    if (schemaNameOrObj === 'bootstrapManifest') {
      return { name: 'bootstrapManifest', schema: BOOTSTRAP_MANIFEST_SCHEMA };
    }
    if (schemaNameOrObj === 'entryEdge') {
      return { name: 'entryEdge', schema: ENTRY_EDGE_SCHEMA };
    }
    if (schemaNameOrObj === 'hashRow') {
      return { name: 'hashRow', schema: HASH_ROW_SCHEMA };
    }
    return { name: schemaNameOrObj, schema: null };
  }
  if (isPlainObject(schemaNameOrObj)) {
    return { name: schemaNameOrObj.$id ?? 'anonymous', schema: schemaNameOrObj };
  }
  return { name: 'unknown', schema: null };
}

export function validateSchema(schemaNameOrObj, value) {
  const { name, schema } = resolveSchema(schemaNameOrObj);
  if (!schema) {
    return {
      ok: false,
      errors: [{ path: '$', message: `unknown schema: ${name}` }],
    };
  }
  const errors = [];
  const persisted = typeof schema.$id === 'string' && schema.$id.startsWith('kb://schemas/');
  validateNode(schema, value, '$', errors, { persisted });
  return {
    ok: errors.length === 0,
    errors,
  };
}

export function assertValidSchema(schemaNameOrObj, value) {
  const { name } = resolveSchema(schemaNameOrObj);
  const result = validateSchema(schemaNameOrObj, value);
  if (!result.ok) {
    const detail = result.errors.map((e) => `${e.path} ${e.message}`).join('; ');
    throw new ValidationError(`Schema '${name}' validation failed: ${detail}`, {
      schemaName: name,
      errors: result.errors,
    });
  }
  return value;
}
