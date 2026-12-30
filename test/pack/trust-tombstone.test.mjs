import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { TRUST_NAMES, TRUST_TIERS } from '../../src/core/schemas.mjs';
import {
  TRUST_RANK,
  TrustError,
  canTombstone,
  compareTrust,
  effectiveTrust,
  normalizeTrust,
  resolveEntryCollision,
  validateEntryId,
} from '../../src/pack/trust.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PACK_SRC_DIR = path.resolve(__dirname, '..', '..', 'src', 'pack');

const ORDERED_TIERS_ASC = ['local', 'personal', 'project', 'team', 'official'];

test('SEC-P1-01: TRUST_RANK matches core TRUST_TIERS and is frozen', () => {
  assert.deepEqual(TRUST_RANK, TRUST_TIERS);
  assert.deepEqual(TRUST_RANK, {
    official: 4,
    team: 3,
    project: 2,
    personal: 1,
    local: 0,
  });
  assert.equal(Object.isFrozen(TRUST_RANK), true);
  assert.deepEqual(TRUST_NAMES, ORDERED_TIERS_ASC);

  for (let i = 0; i < ORDERED_TIERS_ASC.length; i += 1) {
    const tier = ORDERED_TIERS_ASC[i];
    assert.equal(TRUST_RANK[tier], i);
    assert.equal(normalizeTrust(tier), tier);
    assert.equal(normalizeTrust(`  ${tier.toUpperCase()}  `), tier);
  }
});

test('SEC-P1-01: prototype keys and malformed trust inputs are strictly rejected everywhere', () => {
  const prototypeAndInvalidKeys = [
    'constructor',
    'toString',
    '__proto__',
    'valueOf',
    'hasOwnProperty',
    'isPrototypeOf',
    'propertyIsEnumerable',
    'toLocaleString',
    '',
    '   ',
    'superadmin',
    'root',
    null,
    undefined,
    4,
    0,
    {},
    [],
  ];

  for (const bad of prototypeAndInvalidKeys) {
    assert.throws(
      () => normalizeTrust(bad),
      (err) => err instanceof TrustError && err.code === 'KB_INVALID_TRUST',
      `normalizeTrust must reject ${String(bad)}`
    );
    assert.throws(
      () => compareTrust(bad, 'local'),
      (err) => err instanceof TrustError && err.code === 'KB_INVALID_TRUST'
    );
    assert.throws(
      () => compareTrust('official', bad),
      (err) => err instanceof TrustError && err.code === 'KB_INVALID_TRUST'
    );
    assert.throws(
      () => effectiveTrust(bad, 'official'),
      (err) => err instanceof TrustError && err.code === 'KB_INVALID_TRUST'
    );
    assert.throws(
      () => effectiveTrust('official', bad),
      (err) => err instanceof TrustError && err.code === 'KB_INVALID_TRUST'
    );
    assert.throws(
      () => canTombstone('pack-a', bad, 'pack-a/doc', 'local'),
      (err) => err instanceof TrustError && err.code === 'KB_INVALID_TRUST'
    );
    assert.throws(
      () => canTombstone('pack-a', 'official', 'pack-a/doc', bad),
      (err) => err instanceof TrustError && err.code === 'KB_INVALID_TRUST'
    );
  }
});

test('SEC-P1-01: exhaustive 5x5 trust matrix for compareTrust, effectiveTrust, and canTombstone', () => {
  let sameNsAllowedCount = 0;
  let sameNsRejectedCount = 0;

  for (let i = 0; i < ORDERED_TIERS_ASC.length; i += 1) {
    const tierA = ORDERED_TIERS_ASC[i];
    for (let j = 0; j < ORDERED_TIERS_ASC.length; j += 1) {
      const tierB = ORDERED_TIERS_ASC[j];

      // 1. compareTrust
      const expectedCmp = i > j ? 1 : i < j ? -1 : 0;
      assert.equal(
        compareTrust(tierA, tierB),
        expectedCmp,
        `compareTrust(${tierA}, ${tierB}) expected ${expectedCmp}`
      );

      // 2. effectiveTrust = min(rank(parent), rank(child))
      const expectedEffective = ORDERED_TIERS_ASC[Math.min(i, j)];
      assert.equal(
        effectiveTrust(tierA, tierB),
        expectedEffective,
        `effectiveTrust(${tierA}, ${tierB}) expected ${expectedEffective}`
      );

      // 3. Same-namespace canTombstone: allowed iff rank(emitter) >= rank(target)
      const expectedSameNs = i >= j;
      const actualSameNs = canTombstone('pack-alpha', tierA, 'pack-alpha/entry-1', tierB);
      assert.equal(
        actualSameNs,
        expectedSameNs,
        `same-namespace canTombstone(${tierA} -> ${tierB}) expected ${expectedSameNs}`
      );
      if (actualSameNs) {
        sameNsAllowedCount += 1;
      } else {
        sameNsRejectedCount += 1;
      }

      // 4. Cross-namespace canTombstone: MUST be false across all 25 pairs (even official -> local!)
      const actualCrossNs = canTombstone('pack-beta', tierA, 'pack-alpha/entry-1', tierB);
      assert.equal(
        actualCrossNs,
        false,
        `cross-namespace canTombstone(pack-beta[${tierA}] -> pack-alpha/entry-1[${tierB}]) must be false`
      );
    }
  }

  assert.equal(sameNsAllowedCount, 15);
  assert.equal(sameNsRejectedCount, 10);

  // Explicit named adversarial cases from SPEC §2.1 & §4 SEC-P1-01
  assert.equal(canTombstone('pack-b', 'team', 'pack-a/architecture', 'team'), false);
  assert.equal(canTombstone('pack-b', 'official', 'pack-a/architecture', 'local'), false);
  assert.equal(canTombstone('pack-a', 'team', 'pack-a/architecture', 'official'), false);
  assert.equal(canTombstone('pack-a', 'local', 'pack-a/architecture', 'project'), false);
  assert.equal(canTombstone('pack-a', 'personal', 'pack-a/architecture', 'team'), false);
  assert.equal(canTombstone('pack-a', 'official', 'pack-a/architecture', 'official'), true);
  assert.equal(canTombstone('pack-a', 'team', 'pack-a/architecture', 'project'), true);

  // Prefix boundary check: pack-a must NOT match pack-ab/doc
  assert.equal(canTombstone('pack-a', 'official', 'pack-ab/doc', 'local'), false);
  // Traversal target IDs must return false in canTombstone
  assert.equal(canTombstone('pack-a', 'official', 'pack-a/../pack-b/doc', 'local'), false);
  assert.equal(canTombstone('pack-a', 'official', 'pack-a/..', 'local'), false);
});

test('SEC-P1-01: validateEntryId enforces packId/ prefix and rejects traversal and malformed IDs', () => {
  assert.equal(validateEntryId('core-pack', 'core-pack/overview'), 'core-pack/overview');
  assert.equal(
    validateEntryId('core-pack', 'core-pack/decisions/0001-catalog-naming'),
    'core-pack/decisions/0001-catalog-naming'
  );

  // Missing or mismatched packId/ prefix
  for (const wrongNamespaceId of [
    'other-pack/overview',
    'core-pack-extra/overview',
    'overview',
    'core-pack',
    'core-pack/',
    '/core-pack/overview',
  ]) {
    assert.throws(
      () => validateEntryId('core-pack', wrongNamespaceId),
      (err) => err instanceof TrustError,
      `validateEntryId must reject '${wrongNamespaceId}'`
    );
  }

  // Traversal and unsafe segment attacks
  for (const traversalId of [
    'core-pack/../secret',
    'core-pack/a/../../etc/passwd',
    'core-pack/.',
    'core-pack/..',
    'core-pack/a/./b',
    'core-pack/a//b',
    'core-pack/a\\b',
    'core-pack/a\0b',
    'core-pack/-flag',
  ]) {
    assert.throws(
      () => validateEntryId('core-pack', traversalId),
      (err) => err instanceof TrustError,
      `validateEntryId must reject traversal/unsafe id '${traversalId}'`
    );
  }

  // Invalid packId arguments
  for (const badPackId of ['', '../evil', 'PackUpper', '-bad', 'a/b', 'a\0b', null, 42]) {
    assert.throws(
      () => validateEntryId(badPackId, 'core-pack/doc'),
      (err) => err instanceof TrustError
    );
  }
});

test('SEC-P1-01: resolveEntryCollision picks higher effective trust with commutative tie-breakers', () => {
  const officialEntry = {
    id: 'shared-pack/guide',
    packId: 'shared-pack',
    sourceId: 'source-official',
    trust: 'official',
    title: 'Official Guide',
    updatedAt: '2026-12-30T10:00:00Z',
  };
  const teamEntry = {
    id: 'shared-pack/guide',
    packId: 'shared-pack',
    sourceId: 'source-team',
    trust: 'team',
    title: 'Team Guide',
    updatedAt: '2026-12-30T23:00:00Z', // Newer timestamp STILL loses to higher trust!
  };

  assert.equal(resolveEntryCollision(teamEntry, officialEntry), officialEntry);
  assert.equal(resolveEntryCollision(officialEntry, teamEntry), officialEntry);

  // Equal trust: newer updatedAt wins deterministically regardless of order
  const olderTeam = {
    id: 'shared-pack/guide',
    packId: 'shared-pack',
    sourceId: 'source-a',
    effectiveTrust: 'team',
    updatedAt: '2026-12-29T10:00:00Z',
  };
  const newerTeam = {
    id: 'shared-pack/guide',
    packId: 'shared-pack',
    sourceId: 'source-z',
    effectiveTrust: 'team',
    updatedAt: '2026-12-30T10:00:00Z',
  };
  assert.equal(resolveEntryCollision(olderTeam, newerTeam), newerTeam);
  assert.equal(resolveEntryCollision(newerTeam, olderTeam), newerTeam);

  // Equal trust & equal updatedAt: deterministic sourceId tie-breaker
  const mirrorA = {
    id: 'shared-pack/guide',
    packId: 'shared-pack',
    sourceId: 'mirror-a',
    effectiveTrust: 'project',
    updatedAt: '2026-12-30T10:00:00Z',
  };
  const mirrorB = {
    id: 'shared-pack/guide',
    packId: 'shared-pack',
    sourceId: 'mirror-b',
    effectiveTrust: 'project',
    updatedAt: '2026-12-30T10:00:00Z',
  };
  assert.equal(resolveEntryCollision(mirrorA, mirrorB), mirrorA);
  assert.equal(resolveEntryCollision(mirrorB, mirrorA), mirrorA);

  // Spoofed packId on candidate is rejected
  const spoofedCandidate = {
    id: 'shared-pack/guide',
    packId: 'attacker-pack',
    trust: 'official',
    updatedAt: '2026-12-30T10:00:00Z',
  };
  assert.throws(() => resolveEntryCollision(teamEntry, spoofedCandidate), TrustError);
});

test('structural: all sibling src/pack/*.mjs modules import ./trust.mjs', () => {
  const files = fs.readdirSync(PACK_SRC_DIR).filter((name) => name.endsWith('.mjs'));
  assert.ok(files.includes('trust.mjs'));
  const siblings = files.filter((name) => name !== 'trust.mjs');
  assert.ok(siblings.length >= 4, 'Expected indexer, discovery, query, and envelope modules');

  for (const file of siblings) {
    const src = fs.readFileSync(path.join(PACK_SRC_DIR, file), 'utf8');
    assert.match(
      src,
      /from\s+['"]\.\/trust\.mjs['"]/,
      `Expected src/pack/${file} to import from './trust.mjs'`
    );
  }
});
