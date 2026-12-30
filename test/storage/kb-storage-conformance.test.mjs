import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  KB_STORAGE_METHODS,
  MAX_LEASE_TTL_MS,
  StorageError,
  assertKbStorageImplementation,
  assertStorageCapabilities,
  isPlainObject as contractIsPlainObject,
} from '../../src/storage/contract.mjs';
import {
  CANONICAL_ENTITIES,
  MAX_FIELD_NAME_LENGTH,
  SQL_RESERVED_WORDS,
  assertEntityFieldPortability,
  assertValidEntityRow,
  hasForbiddenJsonValue,
  isPlainObject as entitiesIsPlainObject,
  isSqlReservedWord,
  isUlid,
  validateEntityRow,
} from '../../src/storage/entities.mjs';
import {
  KbStorage_File,
  createKbStorageFile,
} from '../../src/storage/file-adapter.mjs';
import { assertValidSchema } from '../../src/core/schemas.mjs';

async function withTempStorage(optsOrFn, maybeFn) {
  const fn = typeof optsOrFn === 'function' ? optsOrFn : maybeFn;
  const opts = typeof optsOrFn === 'function' ? {} : optsOrFn;
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-tc-p1-06-'));
  const storeDir = path.join(tmpRoot, 'storage');
  try {
    const storage = createKbStorageFile(storeDir, opts);
    return await fn(storage, storeDir, tmpRoot);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

function makeValidPackManifest(overrides = {}) {
  const pack = {
    schemaVersion: 1,
    packId: 'core-pack',
    title: 'Core Knowledge Pack',
    version: '1.0.0',
    trust: 'official',
    description: 'Domain-agnostic microkernel conformance test pack',
    entryCount: 2,
    updatedAt: '2026-12-30T20:00:00Z',
    ...overrides,
  };
  assertValidSchema('pack', pack);
  return pack;
}

test('TC-P1-06: all 9 canonical entities enforce <=22-char non-reserved SQL field names', () => {
  assert.equal(MAX_FIELD_NAME_LENGTH, 22);
  assert.ok(SQL_RESERVED_WORDS.size >= 80);

  const expectedEntities = {
    RepoHead: ['sourceKey', 'activeSha', 'trust', 'packJson', 'updatedAt', 'etag'],
    KbEntryRow: ['sourceKey', 'commitSha', 'entryId', 'payloadJson'],
    RepoEdgeRow: ['sourceKey', 'commitSha', 'childUri', 'declaredTrust'],
    UserSubRow: ['principalId', 'sourceId', 'enabled', 'pinnedRef', 'updatedAt'],
    RegPolicyRow: ['scopeKey', 'version', 'policyJson', 'updatedAt'],
    ReceiptRow: ['receiptId', 'scopeKey', 'createdAt', 'payloadJson'],
    LeaseRow: ['leaseKey', 'holderId', 'fencingToken', 'expiresAt'],
    ScheduleRow: ['scheduleId', 'nextRunAt', 'claimedBy', 'fencingToken', 'payloadJson'],
    QuotaRow: ['principalId', 'bucketDay', 'usedCount', 'limitCount'],
  };

  assert.deepEqual(Object.keys(CANONICAL_ENTITIES), Object.keys(expectedEntities));

  for (const [entityName, expectedFields] of Object.entries(expectedEntities)) {
    const def = CANONICAL_ENTITIES[entityName];
    assert.ok(def, `Missing entity ${entityName}`);
    assert.deepEqual(def.fields, expectedFields);
    assert.ok(entityName.length <= MAX_FIELD_NAME_LENGTH);
    assert.equal(isSqlReservedWord(entityName), false);

    for (const field of def.fields) {
      assert.ok(
        field.length <= MAX_FIELD_NAME_LENGTH,
        `${entityName}.${field} exceeds ${MAX_FIELD_NAME_LENGTH} chars`
      );
      assert.equal(
        isSqlReservedWord(field),
        false,
        `${entityName}.${field} collided with SQL reserved keyword`
      );
    }
  }

  assert.equal(assertEntityFieldPortability(), true);
  assert.equal(
    assertEntityFieldPortability(new Map([['CustomRow', ['customId', 'createdAt']]])),
    true
  );

  // Reject > 22 character field identifier
  assert.throws(
    () =>
      assertEntityFieldPortability({
        BadEntity: { fields: ['thisFieldNameIs23CharsX'] },
      }),
    (err) => err instanceof StorageError && err.code === 'KB_FIELD_NAME_TOO_LONG' && err.statusCode === 400
  );

  // Reject SQL reserved words regardless of casing
  for (const reserved of ['select', 'SELECT', 'order', 'group', 'user', 'where', 'table', 'key']) {
    assert.equal(isSqlReservedWord(reserved), true);
    assert.throws(
      () =>
        assertEntityFieldPortability({
          BadSqlRow: { fields: ['rowId', reserved] },
        }),
      (err) => err instanceof StorageError && err.code === 'KB_RESERVED_SQL_WORD' && err.statusCode === 400
    );
  }

  // Reject duplicate case-colliding fields
  assert.throws(
    () =>
      assertEntityFieldPortability({
        CaseCollisionRow: { fields: ['sourceKey', 'sourcekey'] },
      }),
    (err) => err instanceof StorageError && err.code === 'KB_DUPLICATE_ENTITY_FIELD'
  );
});

test('TC-P1-06: validateEntityRow and isUlid validate all 9 canonical row schemas strictly', () => {
  const validUlid = '01ARZ3NDEKTSV4RRFFQ69G5FAV';
  assert.equal(isUlid(validUlid), true);
  assert.equal(isUlid('01HZZZZZZZZZZZZZZZZZZZZZZZ'), true);
  // Reject invalid ULIDs: forbidden letters I/L/O/U, lowercase, overflow >7, wrong length
  assert.equal(isUlid('01ARZ3NDEKTSV4RRFFQ69G5FAI'), false);
  assert.equal(isUlid('01ARZ3NDEKTSV4RRFFQ69G5FAL'), false);
  assert.equal(isUlid('01ARZ3NDEKTSV4RRFFQ69G5FAO'), false);
  assert.equal(isUlid('01ARZ3NDEKTSV4RRFFQ69G5FAU'), false);
  assert.equal(isUlid('01arz3ndektsv4rrffq69g5fav'), false);
  assert.equal(isUlid('81ARZ3NDEKTSV4RRFFQ69G5FAV'), false);
  assert.equal(isUlid('01ARZ3NDEKTSV4RRFFQ69G5FA'), false);

  const iso = '2026-12-30T20:00:00Z';
  const sha = 'a'.repeat(40);
  const validRows = {
    RepoHead: {
      sourceKey: 'core-pack',
      activeSha: sha,
      trust: 'official',
      packJson: makeValidPackManifest(),
      updatedAt: iso,
      etag: '"v1"',
    },
    KbEntryRow: {
      sourceKey: 'core-pack',
      commitSha: sha,
      entryId: 'core-pack/intro',
      payloadJson: {
        meta: { id: 'core-pack/intro', title: 'Intro', category: 'guide', tags: ['start'] },
        bodyMd: '# Intro\n',
        tombstoned: false,
      },
    },
    RepoEdgeRow: {
      sourceKey: 'core-pack',
      commitSha: sha,
      childUri: 'https://kb.example.invalid/team-pack.git',
      declaredTrust: 'team',
    },
    UserSubRow: {
      principalId: 'principal-1',
      sourceId: 'core-pack',
      enabled: true,
      pinnedRef: null,
      updatedAt: iso,
    },
    RegPolicyRow: {
      scopeKey: 'org-default',
      version: 1,
      policyJson: { maxRepos: 16 },
      updatedAt: iso,
    },
    ReceiptRow: {
      receiptId: validUlid,
      scopeKey: 'org-default',
      createdAt: iso,
      payloadJson: { action: 'index.rebuild', ok: true },
    },
    LeaseRow: {
      leaseKey: 'sync:core-pack',
      holderId: 'pod-1',
      fencingToken: 1,
      expiresAt: iso,
    },
    ScheduleRow: {
      scheduleId: 'poll:core-pack',
      nextRunAt: iso,
      claimedBy: null,
      fencingToken: 0,
      payloadJson: { intervalSec: 60 },
    },
    QuotaRow: {
      principalId: 'principal-1',
      bucketDay: '2026-12-30',
      usedCount: 3,
      limitCount: 100,
    },
  };

  for (const [entityName, row] of Object.entries(validRows)) {
    const res = validateEntityRow(entityName, row);
    assert.equal(res.ok, true, `Expected ${entityName} to pass: ${JSON.stringify(res.errors)}`);
    assert.deepEqual(assertValidEntityRow(entityName, row), row);

    // Reject unknown extra field
    const withExtra = { ...row, unexpectedExtraField: true };
    assert.equal(validateEntityRow(entityName, withExtra).ok, false);
    assert.throws(
      () => assertValidEntityRow(entityName, withExtra),
      (err) => err instanceof StorageError && err.statusCode === 400
    );
  }

  assert.equal(validateEntityRow('NonExistentEntity', {}).ok, false);
  assert.equal(
    validateEntityRow('QuotaRow', { ...validRows.QuotaRow, bucketDay: '2026-02-30' }).ok,
    false
  );
});

test('TC-P1-06: 18-method KbStorage contract & capabilities fail-closed startup guard', async () => {
  assert.equal(MAX_LEASE_TTL_MS, 180_000);
  assert.equal(Object.isFrozen(KB_STORAGE_METHODS), true);
  assert.equal(KB_STORAGE_METHODS.length, 18);
  assert.deepEqual(KB_STORAGE_METHODS, [
    'getRepoHead',
    'putRepoHead',
    'writeEntryShard',
    'readEntryShard',
    'pruneOldShards',
    'writeEdges',
    'readEdges',
    'syncUserSubs',
    'readPolicySnapshot',
    'writePolicySnapshot',
    'appendReceipt',
    'queryReceipts',
    'tryAcquireLease',
    'renewLease',
    'releaseLease',
    'reapExpiredLeases',
    'claimDueScheduleCas',
    'tryConsumeDailyQuota',
  ]);

  await withTempStorage(async (storage) => {
    assert.ok(storage instanceof KbStorage_File);
    assert.equal(assertKbStorageImplementation(storage), storage);
    assert.deepEqual(storage.capabilities, { multiPod: false, scheduler: false });
    assert.equal(Object.isFrozen(storage.capabilities), true);

    assert.throws(() => {
      storage.capabilities = { multiPod: true, scheduler: true };
    }, TypeError);

    // Single-pod local mode passes startup check
    assert.equal(assertStorageCapabilities(storage), storage);
    assert.equal(
      assertStorageCapabilities(storage, { multiPod: false, scheduler: false }),
      storage
    );

    // Fail-closed startup guard when multiPod or scheduler is required against KbStorage_File
    assert.throws(
      () => assertStorageCapabilities(storage, { multiPod: true }),
      (err) =>
        err instanceof StorageError &&
        err.code === 'KB_CAPABILITY_UNSUPPORTED' &&
        err.statusCode === 503 &&
        assert.deepEqual(err.details.missing, ['multiPod']) === undefined
    );

    assert.throws(
      () => assertStorageCapabilities(storage, { scheduler: true }),
      (err) =>
        err instanceof StorageError &&
        err.code === 'KB_CAPABILITY_UNSUPPORTED' &&
        err.statusCode === 503 &&
        assert.deepEqual(err.details.missing, ['scheduler']) === undefined
    );

    assert.throws(
      () => assertStorageCapabilities(storage, { multiPod: true, scheduler: true }),
      (err) =>
        err instanceof StorageError &&
        err.code === 'KB_CAPABILITY_UNSUPPORTED' &&
        err.statusCode === 503 &&
        assert.deepEqual(err.details.missing, ['multiPod', 'scheduler']) === undefined
    );

    // Incomplete adapter fails closed
    assert.throws(
      () => assertKbStorageImplementation({ capabilities: { multiPod: false, scheduler: false } }),
      (err) => err instanceof StorageError && err.code === 'KB_INCOMPLETE_STORAGE_ADAPTER'
    );
    assert.throws(
      () => assertKbStorageImplementation({ capabilities: { multiPod: 'no', scheduler: false } }),
      (err) => err instanceof StorageError && err.code === 'KB_INVALID_STORAGE_CAPABILITIES'
    );
  });
});

test('TC-P1-06: methods #1-#2 RepoHead.packJson persistence and atomic activeSha CAS flip', async () => {
  const fixedNow = '2026-12-30T21:00:00.000Z';
  await withTempStorage({ now: () => new Date(fixedNow) }, async (storage, storeDir) => {
    assert.equal(await storage.getRepoHead('core-pack'), null);

    const sha1 = '1'.repeat(40);
    const sha2 = '2'.repeat(40);
    const packV1 = makeValidPackManifest({ version: '1.0.0', entryCount: 2 });
    const packV2 = makeValidPackManifest({ version: '1.1.0', entryCount: 5 });

    // Expecting an existing SHA when no head exists fails CAS with 409
    await assert.rejects(
      () =>
        storage.putRepoHead(
          {
            sourceKey: 'core-pack',
            activeSha: sha1,
            trust: 'official',
            packJson: packV1,
            etag: '"etag-v1"',
          },
          sha1
        ),
      (err) => err instanceof StorageError && err.code === 'KB_CAS_CONFLICT' && err.statusCode === 409
    );

    // Initial CAS creation with expectedActiveSha = null
    const written1 = await storage.putRepoHead(
      {
        sourceKey: 'core-pack',
        activeSha: sha1,
        trust: 'official',
        packJson: packV1,
        etag: '"etag-v1"',
      },
      null
    );
    assert.equal(written1.activeSha, sha1);
    assert.equal(written1.etag, '"etag-v1"');
    assert.equal(written1.updatedAt, fixedNow);
    assert.deepEqual(written1.packJson, packV1);

    // Duplicate initial insert with expectedActiveSha = null fails CAS with 409
    await assert.rejects(
      () =>
        storage.putRepoHead(
          {
            sourceKey: 'core-pack',
            activeSha: sha2,
            trust: 'official',
            packJson: packV2,
            etag: '"etag-v2"',
          },
          null
        ),
      (err) => err instanceof StorageError && err.code === 'KB_CAS_CONFLICT' && err.statusCode === 409
    );

    // Stale expectedActiveSha fails CAS with 409 and leaves sha1 intact
    await assert.rejects(
      () =>
        storage.putRepoHead(
          {
            sourceKey: 'core-pack',
            activeSha: sha2,
            trust: 'official',
            packJson: packV2,
            etag: '"etag-v2"',
          },
          'f'.repeat(40)
        ),
      (err) => err instanceof StorageError && err.code === 'KB_CAS_CONFLICT' && err.statusCode === 409
    );
    assert.equal((await storage.getRepoHead('core-pack')).activeSha, sha1);

    // Matching expectedActiveSha flips pointer atomically
    const written2 = await storage.putRepoHead(
      {
        sourceKey: 'core-pack',
        activeSha: sha2,
        trust: 'official',
        packJson: packV2,
        etag: '"etag-v2"',
      },
      sha1
    );
    assert.equal(written2.activeSha, sha2);
    assert.equal(written2.etag, '"etag-v2"');
    assert.deepEqual(written2.packJson, packV2);

    // Survives adapter re-instantiation on disk
    const reopened = createKbStorageFile(storeDir);
    const headFromDisk = await reopened.getRepoHead('core-pack');
    assert.deepEqual(headFromDisk, written2);
  });
});

test('TC-P1-06: methods #3-#7 entry shards (metadata-only default vs includeBody), edges, and pruneOldShards', async () => {
  await withTempStorage(async (storage) => {
    const shaOld = 'a'.repeat(40);
    const shaKeep = 'b'.repeat(40);
    const shaActive = 'c'.repeat(40);

    const sampleRows = [
      {
        entryId: 'core-pack/zeta',
        meta: {
          id: 'core-pack/zeta',
          title: 'Zeta Guide',
          category: 'operations',
          tags: ['ops', 'runbook'],
        },
        bodyMd: '# Zeta Guide\n\nDetailed runbook prose.\n',
        tombstoned: false,
      },
      {
        entryId: 'core-pack/alpha',
        meta: {
          id: 'core-pack/alpha',
          title: 'Alpha Architecture',
          category: 'architecture',
          tags: ['design', 'microkernel'],
        },
        bodyMd: '# Alpha Architecture\n\nCore microkernel prose.\n',
        tombstoned: false,
      },
      {
        entryId: 'core-pack/retired',
        meta: {
          id: 'core-pack/retired',
          title: 'Retired Entry',
          category: 'architecture',
          tags: ['deprecated'],
        },
        bodyMd: '',
        tombstoned: true,
      },
    ];

    const writeRes1 = await storage.writeEntryShard('core-pack', shaActive, sampleRows);
    assert.equal(writeRes1.count, 3);
    assert.equal(writeRes1.idempotent, false);

    // Identical write is idempotent
    const writeResIdem = await storage.writeEntryShard('core-pack', shaActive, sampleRows);
    assert.equal(writeResIdem.idempotent, true);

    // Conflicting mutation to existing immutable (sourceKey, commitSha) shard throws 409
    await assert.rejects(
      () =>
        storage.writeEntryShard('core-pack', shaActive, [
          { ...sampleRows[0], bodyMd: '# Tampered\n' },
        ]),
      (err) =>
        err instanceof StorageError &&
        err.code === 'KB_SHARD_IMMUTABLE_CONFLICT' &&
        err.statusCode === 409
    );

    // Default readEntryShard returns deterministic sorted metadata-only projection (strictly omitting bodyMd)
    const leanRows = await storage.readEntryShard('core-pack', shaActive);
    assert.equal(leanRows.length, 3);
    assert.deepEqual(
      leanRows.map((r) => r.entryId),
      ['core-pack/alpha', 'core-pack/retired', 'core-pack/zeta']
    );
    for (const row of leanRows) {
      assert.equal('bodyMd' in row, false, 'Default projection must omit bodyMd');
      assert.equal(Object.prototype.hasOwnProperty.call(row, 'meta'), true);
      assert.equal(typeof row.tombstoned, 'boolean');
    }

    // includeBody: true returns full bodyMd
    const withBody = await storage.readEntryShard('core-pack', shaActive, {
      entryId: 'core-pack/alpha',
      includeBody: true,
    });
    assert.equal(withBody.length, 1);
    assert.equal(withBody[0].bodyMd, '# Alpha Architecture\n\nCore microkernel prose.\n');
    assert.equal(withBody[0].tombstoned, false);

    // Filter by category, tag, includeTombstoned: false, offset & limit
    const activeArch = await storage.readEntryShard('core-pack', shaActive, {
      category: 'architecture',
      includeTombstoned: false,
    });
    assert.deepEqual(activeArch.map((r) => r.entryId), ['core-pack/alpha']);

    const byTag = await storage.readEntryShard('core-pack', shaActive, { tag: 'runbook' });
    assert.deepEqual(byTag.map((r) => r.entryId), ['core-pack/zeta']);

    const paged = await storage.readEntryShard('core-pack', shaActive, { offset: 1, limit: 1 });
    assert.deepEqual(paged.map((r) => r.entryId), ['core-pack/retired']);

    // Edges (#6-#7)
    await storage.writeEdges('core-pack', shaActive, [
      { childUri: 'https://kb.example.invalid/team-b.git', declaredTrust: 'team' },
      { uri: 'https://kb.example.invalid/project-a.git', trust: 'project' },
    ]);
    const edgesActive = await storage.readEdges('core-pack', shaActive);
    assert.deepEqual(edgesActive, [
      {
        sourceKey: 'core-pack',
        commitSha: shaActive,
        childUri: 'https://kb.example.invalid/project-a.git',
        declaredTrust: 'project',
      },
      {
        sourceKey: 'core-pack',
        commitSha: shaActive,
        childUri: 'https://kb.example.invalid/team-b.git',
        declaredTrust: 'team',
      },
    ]);

    await assert.rejects(
      () =>
        storage.writeEdges('core-pack', shaActive, [
          { childUri: 'https://kb.example.invalid/other.git', declaredTrust: 'local' },
        ]),
      (err) => err instanceof StorageError && err.statusCode === 409
    );

    // Write historical shards + another pack's shard to verify safe pruneOldShards (#5)
    await storage.writeEntryShard('core-pack', shaOld, [sampleRows[0]]);
    await storage.writeEdges('core-pack', shaOld, [
      { childUri: 'https://kb.example.invalid/old.git', declaredTrust: 'local' },
    ]);
    await storage.writeEntryShard('core-pack', shaKeep, [sampleRows[1]]);
    await storage.writeEntryShard('other-pack', shaOld, [
      {
        entryId: 'other-pack/doc',
        meta: { id: 'other-pack/doc', title: 'Other', category: 'misc', tags: [] },
        bodyMd: 'Other pack body\n',
        tombstoned: false,
      },
    ]);

    await storage.putRepoHead(
      {
        sourceKey: 'core-pack',
        activeSha: shaActive,
        trust: 'official',
        packJson: makeValidPackManifest(),
        etag: '"active"',
      },
      null
    );

    // Notice shaActive is NOT passed in keepShas, yet pruneOldShards MUST still protect RepoHead.activeSha!
    const pruneResult = await storage.pruneOldShards('core-pack', [shaKeep]);
    assert.deepEqual(pruneResult.prunedShas, [shaOld]);
    assert.deepEqual(pruneResult.keptShas, [shaKeep, shaActive].sort());

    assert.deepEqual(await storage.readEntryShard('core-pack', shaOld), []);
    assert.deepEqual(await storage.readEdges('core-pack', shaOld), []);
    assert.equal((await storage.readEntryShard('core-pack', shaKeep)).length, 1);
    assert.equal((await storage.readEntryShard('core-pack', shaActive)).length, 3);
    assert.equal((await storage.readEdges('core-pack', shaActive)).length, 2);
    // Unrelated sourceKey shard untouched
    assert.equal((await storage.readEntryShard('other-pack', shaOld)).length, 1);
  });
});

test('TC-P1-06: methods #8-#12 user subscriptions, policy snapshot CAS, and ULID idempotent receipts', async () => {
  let clockMs = Date.parse('2026-12-30T10:00:00.000Z');
  await withTempStorage({ now: () => new Date(clockMs) }, async (storage) => {
    // #8 syncUserSubs
    assert.deepEqual(await storage.syncUserSubs('alice'), []);

    const subsAfterUpsert = await storage.syncUserSubs('alice', [
      { op: 'upsert', sourceId: 'team-pack', enabled: true, pinnedRef: 'v1.2.0' },
      { op: 'upsert', sourceId: 'core-pack', enabled: true, pinnedRef: null },
    ]);
    assert.deepEqual(
      subsAfterUpsert.map((s) => ({
        sourceId: s.sourceId,
        enabled: s.enabled,
        pinnedRef: s.pinnedRef,
      })),
      [
        { sourceId: 'core-pack', enabled: true, pinnedRef: null },
        { sourceId: 'team-pack', enabled: true, pinnedRef: 'v1.2.0' },
      ]
    );

    clockMs += 5_000;
    const subsAfterToggleAndRemove = await storage.syncUserSubs('alice', [
      { op: 'toggle', sourceId: 'core-pack' },
      { op: 'remove', sourceId: 'team-pack' },
    ]);
    assert.equal(subsAfterToggleAndRemove.length, 1);
    assert.equal(subsAfterToggleAndRemove[0].sourceId, 'core-pack');
    assert.equal(subsAfterToggleAndRemove[0].enabled, false);
    assert.deepEqual(await storage.syncUserSubs('alice'), subsAfterToggleAndRemove);
    assert.deepEqual(await storage.syncUserSubs('bob'), []);

    await assert.rejects(
      () => storage.syncUserSubs('alice', [{ op: 'toggle', sourceId: 'missing-pack' }]),
      (err) => err instanceof StorageError && err.statusCode === 404
    );

    // #9-#10 readPolicySnapshot / writePolicySnapshot CAS
    assert.equal(await storage.readPolicySnapshot('catalog:root'), null);

    await assert.rejects(
      () => storage.writePolicySnapshot('catalog:root', { maxDepth: 3 }, 1),
      (err) => err instanceof StorageError && err.code === 'KB_CAS_CONFLICT' && err.statusCode === 409
    );

    const snap1 = await storage.writePolicySnapshot(
      'catalog:root',
      { maxDepth: 3, maxRepos: 32 },
      0
    );
    assert.equal(snap1.version, 1);
    assert.deepEqual(snap1.policyJson, { maxDepth: 3, maxRepos: 32 });

    await assert.rejects(
      () => storage.writePolicySnapshot('catalog:root', { maxDepth: 2 }, 0),
      (err) => err instanceof StorageError && err.code === 'KB_CAS_CONFLICT' && err.statusCode === 409
    );

    const snap2 = await storage.writePolicySnapshot(
      'catalog:root',
      { maxDepth: 2, maxRepos: 16 },
      1
    );
    assert.equal(snap2.version, 2);
    assert.deepEqual((await storage.readPolicySnapshot('catalog:root')).policyJson, {
      maxDepth: 2,
      maxRepos: 16,
    });

    // #11-#12 appendReceipt (ULID validation + idempotency) & queryReceipts pagination
    await assert.rejects(
      () =>
        storage.appendReceipt({
          receiptId: 'not-a-valid-ulid',
          scopeKey: 'catalog:root',
          payloadJson: { event: 'bad' },
        }),
      (err) => err instanceof StorageError && err.code === 'KB_INVALID_ULID' && err.statusCode === 400
    );

    const ulids = [
      '01ARZ3NDEKTSV4RRFFQ69G5FA1',
      '01ARZ3NDEKTSV4RRFFQ69G5FA2',
      '01ARZ3NDEKTSV4RRFFQ69G5FA3',
      '01ARZ3NDEKTSV4RRFFQ69G5FA4',
    ];

    const r1 = await storage.appendReceipt({
      receiptId: ulids[0],
      scopeKey: 'scope-a',
      createdAt: '2026-12-30T10:01:00Z',
      payloadJson: { seq: 1 },
    });
    // Duplicate receiptId returns existing row without duplicating
    const r1Dup = await storage.appendReceipt({
      receiptId: ulids[0],
      scopeKey: 'scope-a',
      createdAt: '2026-12-30T10:59:00Z',
      payloadJson: { seq: 999 },
    });
    assert.deepEqual(r1Dup, r1);

    await storage.appendReceipt({
      receiptId: ulids[1],
      scopeKey: 'scope-a',
      createdAt: '2026-12-30T10:02:00Z',
      payloadJson: { seq: 2 },
    });
    await storage.appendReceipt({
      receiptId: ulids[2],
      scopeKey: 'scope-a',
      createdAt: '2026-12-30T10:03:00Z',
      payloadJson: { seq: 3 },
    });
    await storage.appendReceipt({
      receiptId: ulids[3],
      scopeKey: 'scope-b',
      createdAt: '2026-12-30T10:04:00Z',
      payloadJson: { seq: 4 },
    });

    const page1 = await storage.queryReceipts({ scopeKey: 'scope-a', limit: 2 });
    assert.deepEqual(
      page1.items.map((x) => x.receiptId),
      [ulids[0], ulids[1]]
    );
    assert.equal(page1.nextCursor, ulids[1]);

    const page2 = await storage.queryReceipts({
      scopeKey: 'scope-a',
      limit: 2,
      cursor: page1.nextCursor,
    });
    assert.deepEqual(
      page2.items.map((x) => x.receiptId),
      [ulids[2]]
    );
    assert.equal(page2.nextCursor, null);

    const timeFiltered = await storage.queryReceipts({
      scopeKey: 'scope-a',
      since: '2026-12-30T10:01:30Z',
      until: '2026-12-30T10:02:30Z',
    });
    assert.deepEqual(
      timeFiltered.items.map((x) => x.receiptId),
      [ulids[1]]
    );
  });
});

test('TC-P1-06: methods #13-#16 fenced TTL leases (<=180_000ms ceiling, monotonic tokens, 409 stale renew/release, reap)', async () => {
  let clockMs = Date.parse('2026-12-30T12:00:00.000Z');
  const clockOpts = { now: () => new Date(clockMs) };

  await withTempStorage(clockOpts, async (storage, storeDir) => {
    // Reject ttlMs <= 0 and ttlMs > 180_000
    for (const badTtl of [0, -100, 180_001, 500_000, Number.NaN]) {
      await assert.rejects(
        () => storage.tryAcquireLease('ingest:core', 'worker-a', badTtl),
        (err) =>
          err instanceof StorageError &&
          err.code === 'KB_INVALID_LEASE_TTL' &&
          err.statusCode === 400
      );
    }

    // Acquire first lease at exact 180_000 ceiling
    const acq1 = await storage.tryAcquireLease('ingest:core', 'worker-a', 180_000);
    assert.equal(acq1.acquired, true);
    assert.equal(acq1.lease.fencingToken, 1);
    assert.equal(acq1.lease.holderId, 'worker-a');

    // Contending acquire while unexpired returns acquired: false with current lease
    clockMs += 30_000;
    const contender = await storage.tryAcquireLease('ingest:core', 'worker-b', 60_000);
    assert.equal(contender.acquired, false);
    assert.deepEqual(contender.lease, acq1.lease);

    // Wrong holder or wrong fencingToken on renew/release rejected with 409
    await assert.rejects(
      () => storage.renewLease('ingest:core', 'worker-b', 1, 60_000),
      (err) => err instanceof StorageError && err.statusCode === 409
    );
    await assert.rejects(
      () => storage.renewLease('ingest:core', 'worker-a', 99, 60_000),
      (err) => err instanceof StorageError && err.statusCode === 409
    );
    await assert.rejects(
      () => storage.releaseLease('ingest:core', 'worker-b', 1),
      (err) => err instanceof StorageError && err.statusCode === 409
    );

    // Valid renew extends expiresAt while preserving fencingToken
    const renewed = await storage.renewLease('ingest:core', 'worker-a', 1, 60_000);
    assert.equal(renewed.fencingToken, 1);
    assert.equal(renewed.expiresAt, new Date(clockMs + 60_000).toISOString());

    // Valid release frees lease; duplicate release throws 409
    const rel = await storage.releaseLease('ingest:core', 'worker-a', 1);
    assert.equal(rel.released, true);
    await assert.rejects(
      () => storage.releaseLease('ingest:core', 'worker-a', 1),
      (err) => err instanceof StorageError && err.statusCode === 409
    );

    // Re-acquiring after release issues strictly higher fencingToken (2 > 1)
    const acq2 = await storage.tryAcquireLease('ingest:core', 'worker-b', 10_000);
    assert.equal(acq2.acquired, true);
    assert.equal(acq2.lease.fencingToken, 2);

    const acq3 = await storage.tryAcquireLease('ingest:aux', 'worker-c', 20_000);
    assert.equal(acq3.acquired, true);
    assert.equal(acq3.lease.fencingToken, 3);

    // Advance clock past both TTLs -> renew on expired lease throws 409
    clockMs += 25_000;
    await assert.rejects(
      () => storage.renewLease('ingest:core', 'worker-b', 2, 10_000),
      (err) => err instanceof StorageError && err.statusCode === 409
    );

    // Reap expired leases respecting limit
    const reapedFirst = await storage.reapExpiredLeases(new Date(clockMs).toISOString(), 1);
    assert.equal(reapedFirst.length, 1);
    const reapedSecond = await storage.reapExpiredLeases(new Date(clockMs).toISOString(), 10);
    assert.equal(reapedSecond.length, 1);

    // Reopen fresh KbStorage_File instance on same directory -> fencingToken continues monotonically (4 > 3)
    const reopened = createKbStorageFile(storeDir, clockOpts);
    const acq4 = await reopened.tryAcquireLease('ingest:core', 'worker-a', 15_000);
    assert.equal(acq4.acquired, true);
    assert.equal(acq4.lease.fencingToken, 4);
  });
});

test('TC-P1-06: method #17 claimDueScheduleCas upsert/advance/remove/claim CAS & stale fencing rejection', async () => {
  let clockMs = Date.parse('2026-12-30T14:00:00.000Z');
  await withTempStorage({ now: () => new Date(clockMs) }, async (storage) => {
    const lease1 = await storage.tryAcquireLease('scheduler:leader', 'pod-a', 60_000);
    assert.equal(lease1.acquired, true);
    const token1 = lease1.lease.fencingToken;

    // Atomically upsert 3 schedules (2 due now, 1 in the future) and claim with limit=1
    const t0 = '2026-12-30T14:00:00.000Z';
    const claimBatch1 = await storage.claimDueScheduleCas(t0, 'pod-a', token1, 1, [
      {
        op: 'upsert',
        scheduleId: 'job-b',
        nextRunAt: '2026-12-30T14:00:00.000Z',
        payloadJson: { packId: 'pack-b' },
      },
      {
        op: 'upsert',
        scheduleId: 'job-a',
        nextRunAt: '2026-12-30T13:59:00.000Z',
        payloadJson: { packId: 'pack-a' },
      },
      {
        op: 'upsert',
        scheduleId: 'job-future',
        nextRunAt: '2026-12-30T14:30:00.000Z',
        payloadJson: { packId: 'pack-future' },
      },
    ]);

    assert.equal(claimBatch1.length, 1);
    assert.equal(claimBatch1[0].scheduleId, 'job-a');
    assert.equal(claimBatch1[0].claimedBy, 'pod-a');
    assert.equal(claimBatch1[0].fencingToken, token1);

    // Next call by pod-a claims remaining due job-b without double-claiming job-a
    const claimBatch2 = await storage.claimDueScheduleCas(t0, 'pod-a', token1, 5);
    assert.deepEqual(
      claimBatch2.map((r) => r.scheduleId),
      ['job-b']
    );

    // Mismatched holderId using token1 is rejected with 409
    await assert.rejects(
      () => storage.claimDueScheduleCas(t0, 'pod-impostor', token1, 5),
      (err) =>
        err instanceof StorageError &&
        err.code === 'KB_FENCING_CONFLICT' &&
        err.statusCode === 409
    );

    // Advance job-a to 14:20 and remove job-b atomically; nothing due at 14:10
    const afterAdvance = await storage.claimDueScheduleCas(
      '2026-12-30T14:10:00.000Z',
      'pod-a',
      token1,
      5,
      [
        {
          op: 'advance',
          scheduleId: 'job-a',
          nextRunAt: '2026-12-30T14:20:00.000Z',
          payloadJson: { packId: 'pack-a', run: 2 },
        },
        {
          op: 'remove',
          scheduleId: 'job-b',
        },
      ]
    );
    assert.deepEqual(afterAdvance, []);

    // Simulate leader failover: lease1 expires, pod-b acquires scheduler lease with token2 > token1
    clockMs += 65_000;
    const lease2 = await storage.tryAcquireLease('scheduler:leader', 'pod-b', 60_000);
    assert.equal(lease2.acquired, true);
    const token2 = lease2.lease.fencingToken;
    assert.ok(token2 > token1);

    // Zombie pod-a attempting claimDueScheduleCas with superseded token1 is rejected immediately with 409
    await assert.rejects(
      () => storage.claimDueScheduleCas('2026-12-30T14:25:00.000Z', 'pod-a', token1, 5),
      (err) =>
        err instanceof StorageError &&
        err.code === 'KB_FENCING_CONFLICT' &&
        err.statusCode === 409
    );

    // pod-b with token2 claims both due jobs at 14:35
    const claimedByPodB = await storage.claimDueScheduleCas(
      '2026-12-30T14:35:00.000Z',
      'pod-b',
      token2,
      10
    );
    assert.deepEqual(
      claimedByPodB.map((r) => ({
        id: r.scheduleId,
        by: r.claimedBy,
        token: r.fencingToken,
      })),
      [
        { id: 'job-a', by: 'pod-b', token: token2 },
        { id: 'job-future', by: 'pod-b', token: token2 },
      ]
    );

    // Stale token1 continues to be rejected after token2 commit
    await assert.rejects(
      () =>
        storage.claimDueScheduleCas('2026-12-30T14:36:00.000Z', 'pod-a', token1, 5, [
          { op: 'remove', scheduleId: 'job-a' },
        ]),
      (err) => err instanceof StorageError && err.statusCode === 409
    );
  });
});

test('TC-P1-06: method #18 tryConsumeDailyQuota atomic check-and-increment', async () => {
  await withTempStorage(async (storage, storeDir) => {
    await assert.rejects(
      () => storage.tryConsumeDailyQuota('user-1', '2026-12-30', -1, 10),
      (err) => err instanceof StorageError && err.statusCode === 400
    );
    await assert.rejects(
      () => storage.tryConsumeDailyQuota('user-1', '2026-12-30', 1, -5),
      (err) => err instanceof StorageError && err.statusCode === 400
    );
    await assert.rejects(
      () => storage.tryConsumeDailyQuota('user-1', '2026-13-45', 1, 10),
      (err) => err instanceof StorageError && err.statusCode === 400
    );

    const q1 = await storage.tryConsumeDailyQuota('user-1', '2026-12-30', 4, 10);
    assert.deepEqual(q1, {
      allowed: true,
      usedCount: 4,
      limitCount: 10,
      remaining: 6,
    });

    const q2 = await storage.tryConsumeDailyQuota('user-1', '2026-12-30', 6, 10);
    assert.deepEqual(q2, {
      allowed: true,
      usedCount: 10,
      limitCount: 10,
      remaining: 0,
    });

    // Over-limit request fails closed without mutating usedCount
    const qDenied = await storage.tryConsumeDailyQuota('user-1', '2026-12-30', 1, 10);
    assert.deepEqual(qDenied, {
      allowed: false,
      usedCount: 10,
      limitCount: 10,
      remaining: 0,
    });

    // Zero-cost peek remains allowed at exact ceiling
    const qPeek = await storage.tryConsumeDailyQuota('user-1', '2026-12-30', 0, 10);
    assert.deepEqual(qPeek, {
      allowed: true,
      usedCount: 10,
      limitCount: 10,
      remaining: 0,
    });

    // Isolated per principalId and per bucketDay
    const qOtherUser = await storage.tryConsumeDailyQuota('user-2', '2026-12-30', 7, 10);
    assert.equal(qOtherUser.allowed, true);
    assert.equal(qOtherUser.remaining, 3);

    const qNextDay = await storage.tryConsumeDailyQuota('user-1', '2026-12-31', 5, 10);
    assert.equal(qNextDay.allowed, true);
    assert.equal(qNextDay.usedCount, 5);

    // Persisted across restart
    const reopened = createKbStorageFile(storeDir);
    const qAfterRestart = await reopened.tryConsumeDailyQuota('user-1', '2026-12-30', 1, 10);
    assert.equal(qAfterRestart.allowed, false);
    assert.equal(qAfterRestart.usedCount, 10);
  });
});

test('TC-P1-06: strict isPlainObject rejects Date, Map, Set, RegExp, Uint8Array, and class instances top-level and nested', async () => {
  assert.equal(Object.is(contractIsPlainObject, entitiesIsPlainObject), true);
  assert.equal(contractIsPlainObject({}), true);
  assert.equal(contractIsPlainObject(Object.create(null)), true);

  class CustomRecord {
    constructor() {
      this.flag = true;
    }
  }

  const makeNonPlainSamples = () => [
    new Date('2026-12-30T00:00:00.000Z'),
    new Map([['alpha', 1]]),
    new Set(['alpha']),
    /alpha/i,
    new Uint8Array([1, 2, 3]),
    new CustomRecord(),
  ];

  for (const sample of makeNonPlainSamples()) {
    assert.equal(contractIsPlainObject(sample), false);
    assert.equal(hasForbiddenJsonValue(sample), true);
    assert.equal(hasForbiddenJsonValue({ nested: sample }), true);
    assert.equal(hasForbiddenJsonValue({ list: [sample] }), true);
  }

  const assertValidationError400 = (err) =>
    err instanceof StorageError &&
    err.code === 'KB_VALIDATION_ERROR' &&
    err.statusCode === 400;

  await withTempStorage(async (storage) => {
    const sha = 'd'.repeat(40);
    const nowIso = '2026-12-30T16:00:00.000Z';
    const ulid = '01ARZ3NDEKTSV4RRFFQ69G5FB1';
    const lease = await storage.tryAcquireLease('sched:strict-plain', 'pod-1', 60_000);
    const token = lease.lease.fencingToken;

    // Seed one valid schedule so we can also test 'advance' rejection without mutating state
    await storage.claimDueScheduleCas(nowIso, 'pod-1', token, 0, [
      {
        op: 'upsert',
        scheduleId: 'seed-job',
        nextRunAt: '2026-12-30T16:30:00.000Z',
        payloadJson: { ok: true },
      },
    ]);

    for (const bad of makeNonPlainSamples()) {
      const nestedObj = { nested: bad };
      const nestedArr = { items: [bad] };

      // 1. putRepoHead (top-level head, top-level packJson, nested packJson)
      await assert.rejects(() => storage.putRepoHead(bad, null), assertValidationError400);
      await assert.rejects(
        () =>
          storage.putRepoHead(
            {
              sourceKey: 'strict-pack',
              activeSha: sha,
              trust: 'official',
              packJson: bad,
            },
            null
          ),
        assertValidationError400
      );
      for (const nested of [nestedObj, nestedArr]) {
        await assert.rejects(
          () =>
            storage.putRepoHead(
              {
                sourceKey: 'strict-pack',
                activeSha: sha,
                trust: 'official',
                packJson: nested,
              },
              null
            ),
          assertValidationError400
        );
      }

      // 2. writePolicySnapshot (top-level and nested)
      await assert.rejects(
        () => storage.writePolicySnapshot('scope:strict', bad, 0),
        assertValidationError400
      );
      for (const nested of [nestedObj, nestedArr]) {
        await assert.rejects(
          () => storage.writePolicySnapshot('scope:strict', nested, 0),
          assertValidationError400
        );
      }

      // 3. writeEntryShard (row, shorthand meta top-level & nested, canonical payloadJson top-level & nested)
      await assert.rejects(
        () => storage.writeEntryShard('strict-pack', sha, [bad]),
        assertValidationError400
      );
      await assert.rejects(
        () =>
          storage.writeEntryShard('strict-pack', sha, [
            { entryId: 'strict-pack/e1', meta: bad, bodyMd: '', tombstoned: false },
          ]),
        assertValidationError400
      );
      await assert.rejects(
        () =>
          storage.writeEntryShard('strict-pack', sha, [
            {
              entryId: 'strict-pack/e1',
              meta: { id: 'strict-pack/e1', bad },
              bodyMd: '',
              tombstoned: false,
            },
          ]),
        assertValidationError400
      );
      await assert.rejects(
        () =>
          storage.writeEntryShard('strict-pack', sha, [
            { entryId: 'strict-pack/e1', payloadJson: bad },
          ]),
        assertValidationError400
      );
      await assert.rejects(
        () =>
          storage.writeEntryShard('strict-pack', sha, [
            {
              entryId: 'strict-pack/e1',
              payloadJson: {
                meta: { id: 'strict-pack/e1', list: [bad] },
                bodyMd: '',
                tombstoned: false,
              },
            },
          ]),
        assertValidationError400
      );

      // 4. appendReceipt (top-level receipt, top-level payloadJson, nested payloadJson)
      await assert.rejects(() => storage.appendReceipt(bad), assertValidationError400);
      await assert.rejects(
        () =>
          storage.appendReceipt({
            receiptId: ulid,
            scopeKey: 'scope:strict',
            createdAt: nowIso,
            payloadJson: bad,
          }),
        assertValidationError400
      );
      for (const nested of [nestedObj, nestedArr]) {
        await assert.rejects(
          () =>
            storage.appendReceipt({
              receiptId: ulid,
              scopeKey: 'scope:strict',
              createdAt: nowIso,
              payloadJson: nested,
            }),
          assertValidationError400
        );
      }

      // 5. claimDueScheduleCas (op item, upsert top-level & nested, advance top-level & nested)
      await assert.rejects(
        () => storage.claimDueScheduleCas(nowIso, 'pod-1', token, 0, [bad]),
        assertValidationError400
      );
      for (const candidatePayload of [bad, nestedObj, nestedArr]) {
        await assert.rejects(
          () =>
            storage.claimDueScheduleCas(nowIso, 'pod-1', token, 0, [
              {
                op: 'upsert',
                scheduleId: 'bad-job',
                nextRunAt: nowIso,
                payloadJson: candidatePayload,
              },
            ]),
          assertValidationError400
        );
        await assert.rejects(
          () =>
            storage.claimDueScheduleCas(nowIso, 'pod-1', token, 0, [
              {
                op: 'advance',
                scheduleId: 'seed-job',
                nextRunAt: '2026-12-30T17:00:00.000Z',
                payloadJson: candidatePayload,
              },
            ]),
          assertValidationError400
        );
      }
    }

    // Confirm nothing invalid was persisted
    assert.equal(await storage.getRepoHead('strict-pack'), null);
    assert.equal(await storage.readPolicySnapshot('scope:strict'), null);
    assert.deepEqual(await storage.readEntryShard('strict-pack', sha), []);
    assert.deepEqual((await storage.queryReceipts({ scopeKey: 'scope:strict' })).items, []);
  });
});

test('TC-P1-06: cyclic objects, functions, and symbols reject cleanly with StorageError 400 (no RangeError or DataCloneError)', async () => {
  // Shared non-cyclic DAG references MUST still succeed (unwind deletes from cycle set)
  const sharedLeaf = { tag: 'reused', count: 2 };
  const dagPayload = { first: sharedLeaf, second: sharedLeaf, list: [sharedLeaf, sharedLeaf] };
  assert.equal(hasForbiddenJsonValue(dagPayload), false);

  const selfCycle = { name: 'self' };
  selfCycle.self = selfCycle;

  const mutualA = { node: 'a' };
  const mutualB = { node: 'b', parent: mutualA };
  mutualA.child = mutualB;

  const arrayCycle = [];
  arrayCycle.push(arrayCycle);
  const wrappedArrayCycle = { items: arrayCycle };

  const sym = Symbol('uncloneable');
  const symKeyObj = { ok: true, [sym]: 'hidden' };

  // Direct validateEntityRow returns { ok: false } without throwing RangeError
  for (const badPayload of [
    selfCycle,
    mutualA,
    wrappedArrayCycle,
    { fn: () => 1 },
    { sym },
    symKeyObj,
  ]) {
    const res = validateEntityRow('RegPolicyRow', {
      scopeKey: 'org-default',
      version: 1,
      policyJson: badPayload,
      updatedAt: '2026-12-30T18:00:00Z',
    });
    assert.equal(res.ok, false);
  }

  const assertCleanValidation400 = (err) => {
    assert.equal(err instanceof RangeError, false);
    assert.notEqual(err?.name, 'DataCloneError');
    return (
      err instanceof StorageError &&
      err.code === 'KB_VALIDATION_ERROR' &&
      err.statusCode === 400
    );
  };

  await withTempStorage(async (storage) => {
    const sha = 'e'.repeat(40);
    const nowIso = '2026-12-30T18:00:00.000Z';
    const ulid = '01ARZ3NDEKTSV4RRFFQ69G5FB2';
    const lease = await storage.tryAcquireLease('sched:cycles-fns', 'pod-1', 60_000);
    const token = lease.lease.fencingToken;

    // Non-cyclic shared DAG persists cleanly
    const dagSnap = await storage.writePolicySnapshot('scope:dag', dagPayload, 0);
    assert.deepEqual(dagSnap.policyJson, dagPayload);

    const invalidPayloads = [
      selfCycle,
      mutualA,
      wrappedArrayCycle,
      () => 1,
      { fn: () => 1 },
      { nested: { handlers: [() => 1] } },
      sym,
      { sym },
      { nested: [sym] },
      symKeyObj,
    ];

    for (const bad of invalidPayloads) {
      await assert.rejects(
        () =>
          storage.putRepoHead(
            {
              sourceKey: 'cycle-pack',
              activeSha: sha,
              trust: 'official',
              packJson: bad,
            },
            null
          ),
        assertCleanValidation400
      );

      await assert.rejects(
        () => storage.writePolicySnapshot('scope:bad', bad, 0),
        assertCleanValidation400
      );

      await assert.rejects(
        () =>
          storage.writeEntryShard('cycle-pack', sha, [
            {
              entryId: 'cycle-pack/doc',
              meta: typeof bad === 'object' && bad !== null ? bad : { id: 'cycle-pack/doc', bad },
              bodyMd: '',
              tombstoned: false,
            },
          ]),
        assertCleanValidation400
      );

      await assert.rejects(
        () =>
          storage.writeEntryShard('cycle-pack', sha, [
            {
              entryId: 'cycle-pack/doc',
              payloadJson: bad,
            },
          ]),
        assertCleanValidation400
      );

      await assert.rejects(
        () =>
          storage.appendReceipt({
            receiptId: ulid,
            scopeKey: 'scope:bad',
            createdAt: nowIso,
            payloadJson: bad,
          }),
        assertCleanValidation400
      );

      await assert.rejects(
        () =>
          storage.claimDueScheduleCas(nowIso, 'pod-1', token, 0, [
            {
              op: 'upsert',
              scheduleId: 'bad-cycle-job',
              nextRunAt: nowIso,
              payloadJson: bad,
            },
          ]),
        assertCleanValidation400
      );
    }

    // Symbol own-properties directly on envelope objects also reject cleanly with 400
    await assert.rejects(
      () =>
        storage.putRepoHead(
          {
            sourceKey: 'cycle-pack',
            activeSha: sha,
            trust: 'official',
            packJson: makeValidPackManifest(),
            [sym]: () => 1,
          },
          null
        ),
      assertCleanValidation400
    );
    await assert.rejects(
      () =>
        storage.appendReceipt({
          receiptId: ulid,
          scopeKey: 'scope:bad',
          createdAt: nowIso,
          payloadJson: { ok: true },
          [sym]: sym,
        }),
      assertCleanValidation400
    );
  });
});

test('TC-P1-06: claimDueScheduleCas rejects expired unreaped unsuperseded lease token with 409', async () => {
  let clockMs = Date.parse('2026-12-30T19:00:00.000Z');
  await withTempStorage({ now: () => new Date(clockMs) }, async (storage) => {
    const acquired = await storage.tryAcquireLease('scheduler:unreaped', 'pod-a', 30_000);
    assert.equal(acquired.acquired, true);
    const token = acquired.lease.fencingToken;

    // Seed a job while lease is still active (t + 10s < 30s TTL)
    clockMs += 10_000;
    await storage.claimDueScheduleCas(
      new Date(clockMs).toISOString(),
      'pod-a',
      token,
      0,
      [
        {
          op: 'upsert',
          scheduleId: 'unreaped-check-job',
          nextRunAt: '2026-12-30T19:00:25.000Z',
          payloadJson: { step: 1 },
        },
      ]
    );

    // Advance to exact expiry boundary (t + 30s === expiresAt) WITHOUT reaping or superseding
    clockMs += 20_000;
    await assert.rejects(
      () =>
        storage.claimDueScheduleCas(
          new Date(clockMs).toISOString(),
          'pod-a',
          token,
          5
        ),
      (err) =>
        err instanceof StorageError &&
        err.code === 'KB_FENCING_CONFLICT' &&
        err.statusCode === 409
    );

    // Advance further past expiry (t + 45s > expiresAt), still unreaped and unsuperseded
    clockMs += 15_000;
    await assert.rejects(
      () =>
        storage.claimDueScheduleCas(
          new Date(clockMs).toISOString(),
          'pod-a',
          token,
          5,
          [{ op: 'remove', scheduleId: 'unreaped-check-job' }]
        ),
      (err) =>
        err instanceof StorageError &&
        err.code === 'KB_FENCING_CONFLICT' &&
        err.statusCode === 409
    );

    // Fresh lease acquisition succeeds and can claim the untouched due schedule
    const nextLease = await storage.tryAcquireLease('scheduler:unreaped', 'pod-a', 30_000);
    assert.equal(nextLease.acquired, true);
    assert.ok(nextLease.lease.fencingToken > token);

    const claimed = await storage.claimDueScheduleCas(
      new Date(clockMs).toISOString(),
      'pod-a',
      nextLease.lease.fencingToken,
      5
    );
    assert.equal(claimed.length, 1);
    assert.equal(claimed[0].scheduleId, 'unreaped-check-job');
  });
});
