import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';

import {
  ACL_CACHE_TTL_MS,
  DAEMON_FALLBACK_TIMEOUT_MS,
  DAEMON_IDLE_TIMEOUT_MS,
  DAEMON_IPC_METHODS,
  DAEMON_MAX_OLD_SPACE_MB,
  DISCOVERY_MAX_DEPTH,
  DISCOVERY_MAX_REPOS,
  LINE1_HEADER_MAX_BYTES,
  POLLER_OFFLINE_TIMEOUT_MS,
  RELEASE_POINTER_FILE,
  RELEASE_POINTER_SCHEMA,
  VAULT_AUTO_LOCK_MS,
  daemonPaths,
  parseIdleTimeout,
  resolveAuth,
  resolveInstanceDir,
  resolveKbHome,
  tlsOptions,
  validateInstanceName,
} from '../../src/core/constants.mjs';
import {
  BACKEND_FAMILIES,
  DAEMON_CONFIG_SCHEMA,
  DAEMON_METADATA_SCHEMA,
  EVIDENCE_TIERS,
  INSTANCE_BINDING_SCHEMA,
  PROVENANCE_ROW_SCHEMA,
  PROVENANCE_SCHEMA,
  SCHEMAS,
  SOURCE_TRUST_LEVELS,
  TRANSPORTS,
  TRUST_NAMES,
  TRUST_TIERS,
  ValidationError,
  assertValidSchema,
  validateSchema,
} from '../../src/core/schemas.mjs';
import { effectiveTrust } from '../../src/pack/trust.mjs';
import {
  JsonlError,
  assertUtf8LfNoBom,
  parseJsonl,
  serializeJsonl,
} from '../../src/core/jsonl.mjs';
import {
  HEADER_MAX_BYTES,
  HeaderValidationError,
  parseLine1Header,
  serializeLine1Header,
} from '../../src/core/header.mjs';

const VALID_SHA256 = 'a'.repeat(64);
const VALID_ISO = '2026-12-30T20:00:00Z';

const VALID_SAMPLES = {
  pack: {
    schemaVersion: 1,
    packId: 'core-pack',
    title: 'Core Knowledge Pack',
    version: '1.0.0',
    trust: 'official',
    entryCount: 42,
    updatedAt: VALID_ISO,
    maintainers: ['maintainer@example.invalid'],
    license: 'LicenseRef-Proprietary',
  },
  header: {
    id: 'core-pack/getting-started',
    title: 'Getting Started',
    category: 'guide',
    tags: ['intro', 'microkernel'],
    phrases: ['getting started', 'local first'],
    updatedAt: VALID_ISO,
    status: 'active',
  },
  repoEdge: {
    uri: 'https://kb.example.invalid/team-pack.git',
    trust: 'team',
    packId: 'team-pack',
    label: 'Team Pack',
    transport: 'git-remote',
    pinnedRef: 'v1.0.0',
    enabled: true,
  },
  tombstone: {
    id: 'core-pack/old-doc',
    reasonCode: 'superseded',
    deletedAt: VALID_ISO,
    emitterPackId: 'core-pack',
    replacedBy: 'core-pack/getting-started',
    targetTrust: 'official',
  },
  indexEntry: {
    id: 'core-pack/getting-started',
    path: 'entries/getting-started.md',
    title: 'Getting Started',
    category: 'guide',
    updatedAt: VALID_ISO,
    sha256: VALID_SHA256,
    byteLength: 128,
  },
  indexCategory: {
    category: 'guide',
    count: 1,
    ids: ['core-pack/getting-started'],
  },
  indexTag: {
    tag: 'intro',
    count: 1,
    ids: ['core-pack/getting-started'],
  },
  indexPhrase: {
    phrase: 'getting started',
    count: 1,
    ids: ['core-pack/getting-started'],
  },
  provenanceRow: {
    id: 'core-pack/getting-started',
    evidenceTier: 'verified-code',
    observedAt: VALID_ISO,
    versionScope: 'v1.0.0',
    sourceTrust: 'first-party',
    sourceRef: 'src/core/schemas.mjs',
    sha256: VALID_SHA256,
  },
  catalog: {
    schemaVersion: 1,
    catalogId: 'default-catalog',
    title: 'Default Catalog',
    updatedAt: VALID_ISO,
    trust: 'official',
    repos: [
      {
        uri: 'https://kb.example.invalid/pack-a.git',
        trust: 'official',
      },
    ],
    sources: ['core-pack'],
  },
  source: {
    id: 'local-default',
    backend: 'git',
    transport: 'git-local',
    uri: 'file:///var/tmp/kb-local.git',
    trust: 'local',
    mode: 'rw',
    enabled: true,
    tags: ['local'],
  },
  toolSurface: {
    name: 'kb_search',
    access: 'read',
    requiresScope: ['sourceId'],
    confirm: 'none',
    workspaceBound: false,
  },
  endpoint: {
    id: 'primary-mcp',
    url: 'https://api.example.invalid/mcp',
    battery: 'core',
    profile: 'default',
    enabled: true,
    romId: 'recorder',
    transport: 'streamable-http',
    mcpToolPrefix: 'recorder_',
    authRef: 'keychain:kb-primary',
    timeoutMs: 2500,
  },
  rom: {
    schemaVersion: 1,
    romId: 'recorder',
    packId: 'recorder-pack',
    version: '1.0.0',
    maxTrust: 'project',
    title: 'Recorder Battery',
    mcpToolPrefix: 'recorder_',
    secretPlane: false,
    publicExportPolicy: 'allow',
    usesLoopbackTcp: false,
    romDataDir: 'rom-data',
    binary: 'kb-rom-recorder',
    capabilities: ['capture', 'provenance'],
    updatedAt: VALID_ISO,
  },
};

test('TC-P1-01: all 14 canonical schemas enforce additionalProperties: false and strict types', () => {
  const names = Object.keys(SCHEMAS);
  assert.equal(names.length, 14);
  assert.deepEqual(TRUST_TIERS, { official: 4, team: 3, project: 2, personal: 1, local: 0 });
  assert.deepEqual(TRUST_NAMES, ['local', 'personal', 'project', 'team', 'official']);
  assert.deepEqual(BACKEND_FAMILIES, ['static', 'dynamic', 'git']);
  assert.deepEqual(TRANSPORTS, ['static-http', 'static-fs', 'rest-api', 'git-local', 'git-remote']);

  for (const name of names) {
    const schema = SCHEMAS[name];
    assert.equal(schema.additionalProperties, false, `Schema ${name} must set additionalProperties: false`);

    const valid = VALID_SAMPLES[name];
    assert.ok(valid, `Missing valid sample for schema ${name}`);
    const okRes = validateSchema(name, valid);
    assert.equal(okRes.ok, true, `Schema ${name} rejected valid sample: ${JSON.stringify(okRes.errors)}`);

    // Reject unknown extra key
    const withExtra = { ...valid, unexpectedExtraField: 'nope' };
    const extraRes = validateSchema(name, withExtra);
    assert.equal(extraRes.ok, false, `Schema ${name} must reject unknown property`);
    assert.ok(
      extraRes.errors.some((e) => e.path === '$.unexpectedExtraField'),
      `Schema ${name} error should reference unknown key`
    );

    // Reject missing required field
    const firstRequired = schema.required[0];
    const missing = { ...valid };
    delete missing[firstRequired];
    assert.throws(() => assertValidSchema(name, missing), ValidationError);

    // Reject non-object value
    assert.equal(validateSchema(name, 'not-an-object').ok, false);
  }

  // Incompatible backend/transport pairing on source schema must fail
  const mismatchedSource = {
    ...VALID_SAMPLES.source,
    backend: 'static',
    transport: 'git-remote',
  };
  assert.equal(validateSchema('source', mismatchedSource).ok, false);

  // static-http with mode: 'rw' must fail schema validation; static-fs with mode: 'rw' stays valid
  assert.equal(
    validateSchema('source', {
      ...VALID_SAMPLES.source,
      backend: 'static',
      transport: 'static-http',
      uri: 'https://packs.example.invalid/demo',
      mode: 'rw',
    }).ok,
    false
  );
  assert.equal(
    validateSchema('source', {
      ...VALID_SAMPLES.source,
      backend: 'static',
      transport: 'static-fs',
      uri: '/tmp/static-rw-pack',
      mode: 'rw',
    }).ok,
    true
  );

  // Prototype-property names on source.backend must not crash validateSchema
  for (const protoBackend of ['constructor', 'toString', 'valueOf']) {
    const res = validateSchema('source', { ...VALID_SAMPLES.source, backend: protoBackend });
    assert.equal(res.ok, false, `backend '${protoBackend}' must fail validation without throwing`);
    assert.ok(Array.isArray(res.errors) && res.errors.length > 0);
  }

  // INDEX_PHRASE_SCHEMA requires count === ids length at lint time and valid non-negative count
  const phraseNoCount = {
    phrase: 'static git kb pack',
    ids: ['kb-docs/decisions/0001-catalog-naming'],
  };
  assert.equal(validateSchema('indexPhrase', phraseNoCount).ok, false);
  assert.equal(validateSchema('indexPhrase', { ...phraseNoCount, count: 1 }).ok, true);
  assert.equal(validateSchema('indexPhrase', { ...phraseNoCount, count: -1 }).ok, false);

  // Multi-segment entry IDs are allowed; traversal and malformed IDs are rejected everywhere
  assert.equal(
    validateSchema('header', { ...VALID_SAMPLES.header, id: 'kb-docs/decisions/0001-catalog-naming' }).ok,
    true
  );
  const badIds = [
    'core-pack/a/../../etc/passwd',
    'core-pack/..',
    'core-pack/.',
    'core-pack/a//b',
    'core-pack/a/',
    'core-pack',
    '/core-pack/doc',
  ];
  for (const badId of badIds) {
    assert.equal(validateSchema('header', { ...VALID_SAMPLES.header, id: badId }).ok, false, `header must reject id ${badId}`);
    assert.equal(validateSchema('indexEntry', { ...VALID_SAMPLES.indexEntry, id: badId }).ok, false, `indexEntry must reject id ${badId}`);
    assert.equal(validateSchema('indexCategory', { ...VALID_SAMPLES.indexCategory, ids: [badId] }).ok, false, `indexCategory must reject id ${badId}`);
    assert.equal(validateSchema('indexTag', { ...VALID_SAMPLES.indexTag, ids: [badId] }).ok, false, `indexTag must reject id ${badId}`);
    assert.equal(validateSchema('indexPhrase', { ...VALID_SAMPLES.indexPhrase, ids: [badId] }).ok, false, `indexPhrase must reject id ${badId}`);
    assert.equal(validateSchema('tombstone', { ...VALID_SAMPLES.tombstone, id: badId }).ok, false, `tombstone must reject id ${badId}`);
  }

  // INDEX_ENTRY_SCHEMA.properties.path rejects absolute, backslash, double-slash, trailing slash, and ./.. segments
  assert.equal(validateSchema('indexEntry', { ...VALID_SAMPLES.indexEntry, path: 'README.md' }).ok, true);
  assert.equal(
    validateSchema('header', {
      ...VALID_SAMPLES.header,
      aliases: ['catalog-naming', 'adr-0001'],
    }).ok,
    true
  );
  assert.equal(
    validateSchema('indexEntry', { ...VALID_SAMPLES.indexEntry, aliases: ['x'] }).ok,
    false
  );
  assert.equal(
    validateSchema('header', { ...VALID_SAMPLES.header, title: 'x'.repeat(121) }).ok,
    false
  );
  assert.equal(
    validateSchema('header', { ...VALID_SAMPLES.header, phrases: Array(9).fill('p') }).ok,
    false
  );
  assert.equal(
    validateSchema('header', { ...VALID_SAMPLES.header, phrases: ['x'.repeat(65)] }).ok,
    false
  );
  assert.equal(
    validateSchema('tombstone', { ...VALID_SAMPLES.tombstone, reasonCode: 'superseded', replacedBy: undefined }).ok,
    false
  );
  for (const badPath of [
    '/etc/passwd',
    '../secret.md',
    'a/../../b.md',
    'a/./b.md',
    'a//b.md',
    'a\\b.md',
    'a/b/',
    '.',
    '..',
    'C:/secret.md',
  ]) {
    assert.equal(
      validateSchema('indexEntry', { ...VALID_SAMPLES.indexEntry, path: badPath }).ok,
      false,
      `indexEntry must reject path '${badPath}'`
    );
  }

  // ISO-8601 date-time rejects impossible calendar dates and out-of-range offsets
  for (const badDate of [
    '2026-02-31T12:00:00Z',
    '2026-02-29T12:00:00Z',
    '2026-04-31T00:00:00Z',
    '2026-12-30T24:00:00Z',
    '2026-12-30T12:00:00+25:00',
    '2026-12-30T12:00:00+02:60',
  ]) {
    assert.equal(
      validateSchema('header', { ...VALID_SAMPLES.header, updatedAt: badDate }).ok,
      false,
      `must reject invalid date-time '${badDate}'`
    );
  }
  assert.equal(
    validateSchema('header', { ...VALID_SAMPLES.header, updatedAt: '2024-02-29T12:00:00Z' }).ok,
    true
  );
  assert.equal(
    validateSchema('header', { ...VALID_SAMPLES.header, updatedAt: '2026-12-30T12:00:00.123+02:30' }).ok,
    true
  );

  // Nullable pinnedRef and authRef allowed on source, endpoint, repoEdge
  assert.equal(
    validateSchema('source', { ...VALID_SAMPLES.source, pinnedRef: null, authRef: null }).ok,
    true
  );
  assert.equal(
    validateSchema('endpoint', { ...VALID_SAMPLES.endpoint, authRef: null }).ok,
    true
  );
  assert.equal(
    validateSchema('repoEdge', { ...VALID_SAMPLES.repoEdge, pinnedRef: null, authRef: null }).ok,
    true
  );
  assert.equal(
    validateSchema('source', { ...VALID_SAMPLES.source, pinnedRef: '' }).ok,
    false
  );
  assert.equal(
    validateSchema('endpoint', { ...VALID_SAMPLES.endpoint, authRef: 42 }).ok,
    false
  );
});

test('TC-P1-01: jsonl.mjs round-trip and strict UTF-8 / LF / no-BOM enforcement', () => {
  const serialized = serializeJsonl([VALID_SAMPLES.pack], { schema: 'pack' });
  assert.ok(serialized.endsWith('\n'));
  assert.ok(!serialized.includes('\r'));
  const parsed = parseJsonl(serialized, { schema: 'pack' });
  assert.deepEqual(parsed, [VALID_SAMPLES.pack]);

  // Empty array -> empty string -> empty array
  assert.equal(serializeJsonl([]), '');
  assert.deepEqual(parseJsonl(''), []);

  // Reject UTF-8 BOM string and raw BOM bytes (0xEF 0xBB 0xBF)
  assert.throws(
    () => parseJsonl(`\uFEFF${serialized}`),
    (err) => err instanceof JsonlError && err.code === 'KB_BOM_REJECTED'
  );
  const bomBuf = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(serialized, 'utf8')]);
  assert.throws(
    () => parseJsonl(bomBuf),
    (err) => err instanceof JsonlError && err.code === 'KB_BOM_REJECTED'
  );

  // Reject CRLF and bare CR
  assert.throws(
    () => parseJsonl(`${JSON.stringify(VALID_SAMPLES.pack)}\r\n`),
    (err) => err instanceof JsonlError && err.code === 'KB_CRLF_REJECTED'
  );
  assert.throws(
    () => parseJsonl(`${JSON.stringify(VALID_SAMPLES.pack)}\r`),
    (err) => err instanceof JsonlError && err.code === 'KB_CR_REJECTED'
  );

  // Reject invalid UTF-8 bytes
  assert.throws(
    () => assertUtf8LfNoBom(Uint8Array.from([0xff, 0xfe, 0xfd])),
    (err) => err instanceof JsonlError && err.code === 'KB_INVALID_UTF8'
  );

  // Reject non-object lines, blank lines, trailing whitespace, invalid JSON, __proto__ keys, and NaN/Infinity
  assert.throws(() => parseJsonl('[1,2,3]\n'), (err) => err.code === 'KB_JSONL_NON_OBJECT');
  assert.throws(() => parseJsonl('{"a":1}\n\n{"b":2}\n'), (err) => err.code === 'KB_JSONL_BLANK_LINE');
  assert.throws(() => parseJsonl('{"a":1} \n'), (err) => err.code === 'KB_JSONL_WHITESPACE');
  assert.throws(() => parseJsonl('{bad json}\n'), (err) => err.code === 'KB_JSONL_SYNTAX');
  assert.throws(
    () => parseJsonl('{"__proto__":{"polluted":true}}\n'),
    (err) => err instanceof JsonlError && err.code === 'KB_JSONL_PROTOTYPE_KEY'
  );
  assert.throws(
    () => parseJsonl('{"nested":{"__proto__":{"polluted":true}}}\n'),
    (err) => err instanceof JsonlError && err.code === 'KB_JSONL_PROTOTYPE_KEY'
  );
  assert.throws(
    () => parseJsonl('{"items":[{"__proto__":{"polluted":true}}]}\n'),
    (err) => err instanceof JsonlError && err.code === 'KB_JSONL_PROTOTYPE_KEY'
  );
  assert.throws(() => serializeJsonl([{ n: Number.NaN }]), (err) => err.code === 'KB_JSONL_NON_FINITE');
  assert.throws(
    () => serializeJsonl([{ n: Number.POSITIVE_INFINITY }]),
    (err) => err.code === 'KB_JSONL_NON_FINITE'
  );
});

test('TC-P1-01: header.mjs parses, serializes, escapes -->, enforces 4096 UTF-8 byte ceiling & packId prefix', () => {
  assert.equal(HEADER_MAX_BYTES, 4096);
  const headerWithCloseSeq = {
    ...VALID_SAMPLES.header,
    title: 'Arrows a --> b and ---> c -->--> d',
  };
  const body = '# Heading\n\nBody content with --> in prose.\n';

  const serialized = serializeLine1Header(headerWithCloseSeq, body, { packId: 'core-pack' });
  const firstLine = serialized.split('\n')[0];
  assert.ok(firstLine.startsWith('<!-- kb: {'));
  assert.ok(firstLine.endsWith('} -->'));

  // Inner JSON payload must have ZERO unescaped --> sequences
  const innerJson = firstLine.slice('<!-- kb: '.length, -' -->'.length);
  assert.ok(!innerJson.includes('-->'), 'Serialized payload must escape literal -->');
  assert.ok(innerJson.includes('--\\u003e'), 'Serialized payload must use --\\u003e escape');

  // Round-trip restores exact literal --> strings and body
  const parsed = parseLine1Header(serialized, { packId: 'core-pack' });
  assert.deepEqual(parsed.header, headerWithCloseSeq);
  assert.equal(parsed.bodyMd, body);
  assert.equal(parsed.byteLength, Buffer.byteLength(firstLine, 'utf8'));

  // Unescaped --> inside payload is rejected on parse
  const unescaped = `<!-- kb: ${JSON.stringify(headerWithCloseSeq)} -->\n# Body\n`;
  assert.throws(
    () => parseLine1Header(unescaped),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_HEADER_UNESCAPED_COMMENT_CLOSE'
  );

  // Exact 4096-byte boundary: 4096 passes, 4097 fails
  const baseHeader = {
    id: 'core-pack/boundary-test',
    title: 'Boundary Test',
    category: 'spec',
    tags: ['size'],
    phrases: [],
    updatedAt: VALID_ISO,
  };
  // Fill with valid <=256-char aliases to land exactly on 4096 bytes
  const fillerAliases = Array.from({ length: 18 }, (_, i) => `p${String(i).padStart(2, '0')}-${'a'.repeat(200)}`);
  const probeLine = serializeLine1Header({ ...baseHeader, aliases: [...fillerAliases, 'x'] }).split('\n')[0];
  const remainingBytes = LINE1_HEADER_MAX_BYTES - (Buffer.byteLength(probeLine, 'utf8') - 1);
  assert.ok(remainingBytes > 1 && remainingBytes <= 256, `Unexpected remaining bytes: ${remainingBytes}`);

  const header4096 = { ...baseHeader, aliases: [...fillerAliases, 'a'.repeat(remainingBytes)] };
  const exact4096Doc = serializeLine1Header(header4096);
  const exact4096Line1 = exact4096Doc.split('\n')[0];
  assert.equal(Buffer.byteLength(exact4096Line1, 'utf8'), 4096);
  const parsed4096 = parseLine1Header(exact4096Doc);
  assert.equal(parsed4096.byteLength, 4096);

  // 4097 bytes MUST fail on both serialize and parse
  const header4097 = { ...baseHeader, aliases: [...fillerAliases, 'a'.repeat(remainingBytes + 1)] };
  assert.throws(
    () => serializeLine1Header(header4097),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_HEADER_TOO_LARGE'
  );
  const raw4097 = `<!-- kb: ${JSON.stringify(header4097)} -->\n`;
  assert.equal(Buffer.byteLength(raw4097.split('\n')[0], 'utf8'), 4097);
  assert.throws(
    () => parseLine1Header(raw4097),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_HEADER_TOO_LARGE'
  );

  // Multi-byte UTF-8 byte counting (NOT .length character count!):
  // Each '€' is 1 UTF-16 code unit (1 char) but 3 UTF-8 bytes.
  // 15 aliases x 100 '€' chars => ~1700 JS chars (< 4096), but > 4600 UTF-8 bytes (> 4096)!
  const multiByteAliases = Array.from({ length: 15 }, () => '€'.repeat(100));
  const multiByteHeader = {
    id: 'core-pack/utf8-bytes',
    title: 'UTF-8 Byte Count',
    category: 'spec',
    tags: ['utf8'],
    phrases: [],
    aliases: multiByteAliases,
    updatedAt: VALID_ISO,
  };
  const multiByteLine1 = `<!-- kb: ${JSON.stringify(multiByteHeader)} -->`;
  assert.ok(multiByteLine1.length < 4096, 'Character length must be < 4096 for this test');
  assert.ok(
    Buffer.byteLength(multiByteLine1, 'utf8') > 4096,
    'UTF-8 byte length must be > 4096 for this test'
  );
  assert.throws(
    () => serializeLine1Header(multiByteHeader),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_HEADER_TOO_LARGE'
  );
  assert.throws(
    () => parseLine1Header(`${multiByteLine1}\n`),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_HEADER_TOO_LARGE'
  );

  // packId namespace prefix enforcement (anti-spoofing) and traversal ID rejection
  assert.throws(
    () => parseLine1Header(serialized, { packId: 'other-pack' }),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_HEADER_PACK_MISMATCH'
  );
  assert.throws(
    () => serializeLine1Header(VALID_SAMPLES.header, '', { packId: 'other-pack' }),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_HEADER_PACK_MISMATCH'
  );
  const traversalHeaderLine = `<!-- kb: ${JSON.stringify({
    ...VALID_SAMPLES.header,
    id: 'core-pack/a/../../etc/passwd',
  })} -->\n# Body\n`;
  assert.throws(
    () => parseLine1Header(traversalHeaderLine, { packId: 'core-pack' }),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_HEADER_SCHEMA_INVALID'
  );

  // Reject missing / non-line-1 comment, extra unknown field, BOM, CRLF
  assert.throws(
    () => parseLine1Header(`\n${serialized}`),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_HEADER_MALFORMED'
  );
  assert.throws(
    () => parseLine1Header('# No header\n'),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_HEADER_MALFORMED'
  );
  assert.throws(
    () => parseLine1Header(`<!-- kb: ${JSON.stringify({ ...VALID_SAMPLES.header, extra: 1 })} -->\n`),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_HEADER_SCHEMA_INVALID'
  );
  assert.throws(
    () => parseLine1Header(`\uFEFF${serialized}`),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_BOM_REJECTED'
  );
  assert.throws(
    () => parseLine1Header(serialized.replace('\n', '\r\n')),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_CRLF_REJECTED'
  );
});

test('constants.mjs: resolveKbHome, daemonPaths, release pointer, IPC methods, resolveAuth, tlsOptions', async () => {
  // Constants sanity
  assert.equal(DAEMON_MAX_OLD_SPACE_MB, 128);
  assert.equal(DAEMON_IDLE_TIMEOUT_MS, 3_600_000);
  assert.equal(VAULT_AUTO_LOCK_MS, 3_600_000);
  assert.equal(parseIdleTimeout('60m').idleTimeoutMs, 3_600_000);
  assert.equal(DAEMON_FALLBACK_TIMEOUT_MS, 150);
  assert.equal(POLLER_OFFLINE_TIMEOUT_MS, 2500);
  assert.equal(LINE1_HEADER_MAX_BYTES, 4096);
  assert.equal(DISCOVERY_MAX_DEPTH, 3);
  assert.equal(DISCOVERY_MAX_REPOS, 32);
  assert.equal(ACL_CACHE_TTL_MS, 300_000);
  assert.equal(RELEASE_POINTER_FILE, 'current-release.json');

  for (const method of [
    'health',
    'ping',
    'index.query',
    'index.get',
    'index.reload',
    'ref.check',
    'secret.unlock',
    'secret.get',
    'secret.lock',
    'shutdown',
  ]) {
    assert.ok(DAEMON_IPC_METHODS.includes(method), `Missing IPC method ${method}`);
  }

  // RELEASE_POINTER_SCHEMA validation
  const validPointer = {
    schemaVersion: 1,
    version: '0.2.0',
    releaseDir: 'releases/0.2.0',
    sha256: VALID_SHA256,
    activatedAt: VALID_ISO,
    previousVersion: '0.1.0',
  };
  assert.equal(validateSchema(RELEASE_POINTER_SCHEMA, validPointer).ok, true);
  assert.equal(validateSchema('releasePointer', { ...validPointer, extra: true }).ok, false);

  // resolveKbHome precedence: --home > KB_HOME > ~/.kb
  const homedir = '/tmp/synthetic-home';
  assert.equal(
    resolveKbHome({ home: '/tmp/flag-home', env: { KB_HOME: '/tmp/env-home' }, homedir }),
    path.resolve('/tmp/flag-home')
  );
  assert.equal(
    resolveKbHome({ env: { KB_HOME: '/tmp/env-home' }, homedir }),
    path.resolve('/tmp/env-home')
  );
  assert.equal(resolveKbHome({ env: {}, homedir }), path.resolve(path.join(homedir, '.kb')));
  assert.throws(() => resolveKbHome({ home: '' }));
  assert.throws(() => resolveKbHome({ home: '/tmp/bad\0path' }));

  // daemonPaths POSIX (macOS/Linux): canonical <hash12>.sock + optional tmpRoot override
  const canonicalTmp = (() => {
    try {
      return fs.realpathSync('/tmp');
    } catch {
      return path.resolve('/tmp');
    }
  })();
  const rawCanonicalHome = path.join(canonicalTmp, 'kb-test-home');
  const canonicalHome =
    process.platform === 'win32' ? rawCanonicalHome.toLowerCase() : rawCanonicalHome;
  const expectedHash = crypto
    .createHash('sha256')
    .update(`${canonicalHome}\0default`, 'utf8')
    .digest('hex')
    .slice(0, 12);
  const posix = daemonPaths({ platform: 'darwin', uid: 501, home: '/tmp/kb-test-home' });
  assert.equal(posix.transport, 'unix-socket');
  assert.equal(posix.dir, '/tmp/kb-501');
  assert.equal(posix.hash12, expectedHash);
  assert.equal(posix.socketPath, `/tmp/kb-501/${expectedHash}.sock`);
  assert.equal(path.extname(posix.socketPath), '.sock');
  assert.ok(Buffer.byteLength(posix.socketPath, 'utf8') <= 104);
  assert.equal(posix.tokenFile, path.join(path.resolve('/tmp/kb-test-home'), 'daemon.token'));
  assert.equal(posix.pidFile, path.join(path.resolve('/tmp/kb-test-home'), 'daemon.pid'));

  const customTmp = daemonPaths({
    platform: 'linux',
    uid: 1000,
    home: '/tmp/kb-test-home',
    tmpRoot: '/var/tmp/',
  });
  assert.equal(customTmp.dir, '/var/tmp/kb-1000');
  assert.equal(customTmp.hash12, expectedHash);
  assert.equal(customTmp.socketPath, `/var/tmp/kb-1000/${expectedHash}.sock`);
  assert.equal(path.extname(customTmp.socketPath), '.sock');
  assert.throws(
    () =>
      daemonPaths({
        platform: 'darwin',
        uid: 501,
        home: '/tmp/kb-test-home',
        tmpRoot: `/tmp/${'x'.repeat(95)}`,
      }),
    RangeError
  );

  const instancePaths = resolveInstanceDir({ home: '/tmp/kb-test-home', instance: 'work' });
  assert.equal(instancePaths.instance, 'work');
  assert.equal(instancePaths.isDefault, false);
  assert.equal(instancePaths.instanceDir, path.join(path.resolve('/tmp/kb-test-home'), 'instances', 'work'));
  assert.throws(() => validateInstanceName('../escape'), { code: 'E_INVALID_INSTANCE' });

  // daemonPaths win32
  const win = daemonPaths({
    platform: 'win32',
    home: 'C:\\kb-home',
    username: 'Dev User!',
  });
  assert.equal(win.transport, 'named-pipe');
  assert.match(win.pipePath, /^\\\\\.\\pipe\\kb-daemon-Dev_User_-[0-9a-f]{12}$/);
  assert.equal(win.socketPath, win.pipePath);
  assert.equal(win.tokenFile, 'C:\\kb-home\\daemon.token');

  // New daemon config/metadata/binding schemas enforce additionalProperties: false
  for (const schema of [DAEMON_CONFIG_SCHEMA, DAEMON_METADATA_SCHEMA, INSTANCE_BINDING_SCHEMA]) {
    assert.equal(schema.additionalProperties, false);
  }
  assert.equal(
    validateSchema('daemonMetadata', {
      schemaVersion: 1,
      instance: 'default',
      pid: 123,
      startedAt: VALID_ISO,
      updatedAt: VALID_ISO,
      idleTimeoutMs: 3_600_000,
      lastActivityAt: VALID_ISO,
      expiresAt: null,
    }).ok,
    true
  );
  assert.equal(
    validateSchema('daemonMetadata', {
      schemaVersion: 1,
      instance: 'default',
      pid: 123,
      startedAt: VALID_ISO,
      updatedAt: VALID_ISO,
      idleTimeoutMs: 3_600_000,
      lastActivityAt: VALID_ISO,
      expiresAt: null,
      secretToken: 'nope',
    }).ok,
    false
  );

  // resolveAuth contract
  assert.deepEqual(await resolveAuth('keychain:token-1'), {
    ok: false,
    token: null,
    reason: 'no_auth_resolver',
  });
  assert.deepEqual(await resolveAuth(''), {
    ok: false,
    token: null,
    reason: 'invalid_auth_ref',
  });
  assert.deepEqual(
    await resolveAuth('keychain:token-1', { resolveAuth: async () => 'ephemeral-token' }),
    { ok: true, token: 'ephemeral-token', reason: 'resolved' }
  );

  // tlsOptions contract
  assert.deepEqual(tlsOptions({ env: {} }), { rejectUnauthorized: true });
  for (const badReject of [false, 0, null, 'true', '']) {
    assert.throws(() => tlsOptions({ rejectUnauthorized: badReject }));
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-ca-'));
  try {
    const customPem = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n';
    const caPath = path.join(tmpDir, 'corp-ca.pem');
    fs.writeFileSync(caPath, customPem, 'utf8');

    const tlsRes = tlsOptions({ env: { NODE_EXTRA_CA_CERTS: caPath } });
    assert.equal(tlsRes.rejectUnauthorized, true);
    assert.equal(tlsRes.caFile, caPath);
    assert.ok(Buffer.isBuffer(tlsRes.ca));
    const pemBundle = tlsRes.ca.toString('utf8');
    assert.ok(pemBundle.includes(customPem), 'Combined CA bundle must include custom cert');
    assert.ok(
      tls.rootCertificates.length > 0 && pemBundle.includes(tls.rootCertificates[0]),
      'Combined CA bundle must preserve Node system root certificates'
    );

    const customOnly = tlsOptions({ caFile: caPath, includeSystemRoots: false });
    assert.equal(customOnly.ca.toString('utf8'), customPem);

    const invalidPemPath = path.join(tmpDir, 'not-a-cert.pem');
    fs.writeFileSync(invalidPemPath, 'not a pem certificate\n', 'utf8');
    assert.throws(() => tlsOptions({ caFile: invalidPemPath }));

    const emptyPemPath = path.join(tmpDir, 'empty.pem');
    fs.writeFileSync(emptyPemPath, '', 'utf8');
    assert.throws(() => tlsOptions({ caFile: emptyPemPath }));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('PA-062: evidenceTier and provenance validation, typed errors, no-echo source-ref, 4096 boundary, and trust invariant', () => {
  assert.equal(PROVENANCE_SCHEMA.additionalProperties, false);
  assert.equal(PROVENANCE_ROW_SCHEMA.additionalProperties, false);
  assert.deepEqual(EVIDENCE_TIERS, [
    'verified-live',
    'verified-code',
    'inferred',
    'unproven',
    'user-statement',
    'reported-by-peer',
  ]);
  assert.deepEqual(SOURCE_TRUST_LEVELS, [
    'first-party',
    'tool-verified',
    'third-party',
    'peer-reported',
    'unknown',
  ]);

  const validProv = {
    sourceRef: 'docs/guide.md',
    observedAt: VALID_ISO,
    versionScope: `sha256:${'b'.repeat(64)}`,
    sourceTrust: 'first-party',
  };

  for (const tier of EVIDENCE_TIERS) {
    const h = { ...VALID_SAMPLES.header, evidenceTier: tier, provenance: validProv };
    const line = serializeLine1Header(h, '# Body\n', { packId: 'core-pack' });
    const parsed = parseLine1Header(line, { packId: 'core-pack' });
    assert.equal(parsed.header.evidenceTier, tier);
    assert.deepEqual(parsed.header.provenance, validProv);
  }

  for (const trustLevel of SOURCE_TRUST_LEVELS) {
    const h = {
      ...VALID_SAMPLES.header,
      evidenceTier: 'inferred',
      provenance: { ...validProv, sourceTrust: trustLevel },
    };
    assert.equal(validateSchema('header', h).ok, true);
  }

  // Trust invariant: evidenceTier never elevates pack/source trust.
  assert.equal(effectiveTrust('personal', 'personal'), 'personal');

  // Unknown evidenceTier maps to KB_EVIDENCE_TIER_INVALID on parse and serialize.
  const badTierHeader = { ...VALID_SAMPLES.header, evidenceTier: 'made-up-tier' };
  assert.throws(
    () => parseLine1Header(`<!-- kb: ${JSON.stringify(badTierHeader)} -->\n`),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_EVIDENCE_TIER_INVALID'
  );
  assert.throws(
    () => serializeLine1Header(badTierHeader),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_EVIDENCE_TIER_INVALID'
  );

  // Missing observedAt maps to KB_PROVENANCE_SCHEMA_INVALID.
  const missingObservedAt = { ...validProv };
  delete missingObservedAt.observedAt;
  assert.throws(
    () =>
      parseLine1Header(
        `<!-- kb: ${JSON.stringify({ ...VALID_SAMPLES.header, provenance: missingObservedAt })} -->\n`
      ),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_PROVENANCE_SCHEMA_INVALID'
  );

  // Unknown provenance key maps to KB_PROVENANCE_SCHEMA_INVALID.
  const extraProvKey = { ...validProv, extraNote: 'not-allowed' };
  assert.throws(
    () =>
      parseLine1Header(
        `<!-- kb: ${JSON.stringify({ ...VALID_SAMPLES.header, provenance: extraProvKey })} -->\n`
      ),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_PROVENANCE_SCHEMA_INVALID'
  );

  // Reject unsafe sourceRef values and verify zero-echo against unique SENTINEL tokens.
  const secretToken = ['gh', 'p_'].join('') + 'SENTINEL99887766554433221100AABB';
  const badRefs = [
    '/etc/passwd/SENTINEL_ABS',
    'C:/secret/SENTINEL_DRIVE',
    '\\\\server\\share\\SENTINEL_UNC',
    'docs\\nested\\SENTINEL_SLASH',
    'docs/../SENTINEL_TRAV',
    'docs/bad\u0000SENTINEL_CTL',
    secretToken,
  ];
  for (const badRef of badRefs) {
    const sentinel = badRef.includes('SENTINEL') ? badRef.match(/SENTINEL[A-Z0-9_]*/)[0] : badRef;
    const raw = `<!-- kb: ${JSON.stringify({
      ...VALID_SAMPLES.header,
      provenance: { ...validProv, sourceRef: badRef },
    })} -->\n`;
    assert.throws(
      () => parseLine1Header(raw),
      (err) => {
        assert.equal(err instanceof HeaderValidationError, true);
        assert.equal(err.code, 'KB_PROVENANCE_SCHEMA_INVALID');
        assert.equal(err.message.includes(sentinel), false, 'error message must not echo SENTINEL');
        assert.equal(
          JSON.stringify(err.errors ?? []).includes(sentinel),
          false,
          'error details must not echo SENTINEL'
        );
        return true;
      }
    );
  }

  // Exact 4,096-byte header boundary WITH maximal provenance object.
  const maxProv = {
    sourceRef: 'artifacts/evidence/run-2026-12-30/output.json',
    observedAt: '2026-12-30T20:00:00.123Z',
    versionScope: `artifact:sha256:${'c'.repeat(64)}`,
    sourceTrust: 'tool-verified',
  };
  const baseWithProv = {
    id: 'core-pack/prov-boundary',
    title: 'Provenance Boundary',
    category: 'spec',
    tags: ['size'],
    phrases: [],
    updatedAt: VALID_ISO,
    evidenceTier: 'reported-by-peer',
    provenance: maxProv,
  };
  const fillers = Array.from({ length: 17 }, (_, i) => `p${String(i).padStart(2, '0')}-${'a'.repeat(200)}`);
  const probe = serializeLine1Header({ ...baseWithProv, aliases: [...fillers, 'x'] }).split('\n')[0];
  const remaining = LINE1_HEADER_MAX_BYTES - (Buffer.byteLength(probe, 'utf8') - 1);
  assert.ok(remaining > 1 && remaining <= 256, `Unexpected remaining bytes: ${remaining}`);

  const doc4096 = serializeLine1Header({ ...baseWithProv, aliases: [...fillers, 'a'.repeat(remaining)] });
  assert.equal(Buffer.byteLength(doc4096.split('\n')[0], 'utf8'), 4096);
  assert.equal(parseLine1Header(doc4096).byteLength, 4096);

  const raw4097 = `<!-- kb: ${JSON.stringify({
    ...baseWithProv,
    aliases: [...fillers, 'a'.repeat(remaining + 1)],
  })} -->\n`;
  assert.equal(Buffer.byteLength(raw4097.split('\n')[0], 'utf8'), 4097);
  assert.throws(
    () => parseLine1Header(raw4097),
    (err) => err instanceof HeaderValidationError && err.code === 'KB_HEADER_TOO_LARGE'
  );
});
