import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  ACL_CACHE_TTL_SECONDS,
  AclCache,
  hashAclCacheKey,
  PartitionedShardCache,
} from '../../src/security/acl-cache.mjs';

describe('SEC-P1-07: Partitioned serialized shard cache and 300s hashed LRU ACL cache', () => {
  it('partitions shard cache strictly by (host, projectId, activeSha) and preserves JSON immutability', () => {
    const cache = new PartitionedShardCache({ maxEntries: 3 });

    const original = { entries: [{ id: 'pack-a/intro', title: 'Intro' }] };
    cache.set('git.example.com', 'proj-1', 'sha-111', original);

    // Mutating original input MUST NOT corrupt cached shard
    original.entries.push({ id: 'pack-a/tampered', title: 'Tampered' });
    const fetched = cache.get('git.example.com', 'proj-1', 'sha-111');
    assert.equal(fetched.entries.length, 1);
    assert.equal(fetched.entries[0].id, 'pack-a/intro');

    // Mutating returned object MUST NOT corrupt cached shard
    fetched.entries[0].title = 'Mutated';
    const fetchedAgain = cache.get('git.example.com', 'proj-1', 'sha-111');
    assert.equal(fetchedAgain.entries[0].title, 'Intro');

    // Raw internal representation is an immutable serialized JSON string
    const raw = cache.getRaw('git.example.com', 'proj-1', 'sha-111');
    assert.equal(typeof raw, 'string');

    // Strict partitioning across host, projectId, and activeSha
    cache.set('git.example.com', 'proj-2', 'sha-111', { entries: [{ id: 'pack-b/secret' }] });
    cache.set('other.example.com', 'proj-1', 'sha-111', { entries: [{ id: 'pack-c/other' }] });

    assert.equal(cache.get('git.example.com', 'proj-1', 'sha-222'), undefined);
    assert.deepEqual(cache.get('git.example.com', 'proj-2', 'sha-111'), {
      entries: [{ id: 'pack-b/secret' }],
    });
    assert.deepEqual(cache.get('other.example.com', 'proj-1', 'sha-111'), {
      entries: [{ id: 'pack-c/other' }],
    });

    // Bounded LRU eviction (access proj-1 to keep it hot, then insert 4th entry -> evicts proj-2)
    cache.get('git.example.com', 'proj-1', 'sha-111');
    cache.set({ host: 'git.example.com', projectId: 'proj-3', activeSha: 'sha-333' }, { entries: [] });
    assert.equal(cache.size, 3);
    assert.equal(cache.get('git.example.com', 'proj-2', 'sha-111'), undefined);
    assert.ok(cache.get('git.example.com', 'proj-1', 'sha-111'));

    // Rejects missing partition components
    assert.throws(() => cache.set('', 'proj-1', 'sha-111', {}), TypeError);
    assert.throws(() => cache.set('git.example.com', '', 'sha-111', {}), TypeError);
    assert.throws(() => cache.set('git.example.com', 'proj-1', '', {}), TypeError);
  });

  it('hashes ACL cache keys as SHA-256 of (verifiedCallerPrincipalId, sourceId, aclScope) and rejects raw tokens', () => {
    const k1 = hashAclCacheKey('principal:user-alice', 'src-private', 'read');
    const k2 = hashAclCacheKey('principal:user-bob', 'src-private', 'read');

    assert.match(k1, /^[0-9a-f]{64}$/);
    assert.notEqual(k1, k2);
    assert.equal(k1.includes('user-alice'), false);
    assert.equal(k1.includes('src-private'), false);

    assert.throws(
      () => hashAclCacheKey('Bearer secret-access-token', 'src-private', 'read'),
      TypeError
    );
    const syntheticJwt =
      ['ey', 'J'].join('') + 'hbGciOiJIUzI1NiJ9.' +
      ['ey', 'J'].join('') + 'zdWIiOiJ1c2VyIn0.signaturevalue123';
    assert.throws(() => hashAclCacheKey(syntheticJwt, 'src-private', 'read'), TypeError);

    // Reject PAT and cloud access key prefixes (constructed via split fragments)
    const syntheticPat = ['gh', 'p_'].join('') + 'A'.repeat(36);
    const syntheticFinePat = ['github_', 'pat_'].join('') + 'B'.repeat(36);
    const syntheticCloudKey = ['AK', 'IA'].join('') + '0123456789ABCDEF';
    for (const rawCred of [syntheticPat, syntheticFinePat, syntheticCloudKey]) {
      assert.throws(() => hashAclCacheKey(rawCred, 'src-private', 'read'), TypeError);
    }
  });

  it('isolates principals, enforces 300s TTL expiry, bounded LRU, and immediate 401/403 invalidation', () => {
    assert.equal(ACL_CACHE_TTL_SECONDS, 300);

    let nowMs = 1_700_000_000_000;
    const acl = new AclCache({ maxEntries: 3, now: () => nowMs });
    assert.equal(acl.ttlMs, 300_000);

    const keyAlice = acl.set('principal:alice', 'src-team', 'read', { allowed: true, role: 'member' });
    acl.set('principal:bob', 'src-team', 'read', { allowed: false, role: 'none' });

    // Cross-principal isolation
    assert.deepEqual(acl.get('principal:alice', 'src-team', 'read'), {
      allowed: true,
      role: 'member',
    });
    assert.deepEqual(acl.get('principal:bob', 'src-team', 'read'), {
      allowed: false,
      role: 'none',
    });
    assert.equal(acl.get('principal:charlie', 'src-team', 'read'), undefined);

    // Keys stored internally are ONLY 64-hex SHA-256 digests (no raw principals/tokens)
    for (const storedKey of acl.keys()) {
      assert.match(storedKey, /^[0-9a-f]{64}$/);
      assert.equal(storedKey.includes('alice'), false);
      assert.equal(storedKey.includes('bob'), false);
    }

    // Returned decision object is an immutable copy
    const dec = acl.get('principal:alice', 'src-team', 'read');
    dec.allowed = false;
    assert.equal(acl.get('principal:alice', 'src-team', 'read').allowed, true);

    // Immediate invalidation on 401 and 403 (but not 200 or 500)
    assert.equal(acl.invalidateOnStatus(200, keyAlice), false);
    assert.equal(acl.invalidateOnStatus(500, keyAlice), false);
    assert.ok(acl.get('principal:alice', 'src-team', 'read'));

    assert.equal(acl.invalidateOnStatus(401, keyAlice), true);
    assert.equal(acl.get('principal:alice', 'src-team', 'read'), undefined);

    assert.equal(acl.invalidateOnStatus(403, ['principal:bob', 'src-team', 'read']), true);
    assert.equal(acl.get('principal:bob', 'src-team', 'read'), undefined);

    // 300s TTL expiry
    acl.set('principal:alice', 'src-team', 'write', { allowed: true });
    nowMs += 299_999;
    assert.deepEqual(acl.get('principal:alice', 'src-team', 'write'), { allowed: true });
    nowMs += 1;
    assert.equal(acl.get('principal:alice', 'src-team', 'write'), undefined);

    // Bounded LRU eviction (maxEntries = 3)
    acl.set('principal:u1', 'src-1', 'read', { allowed: true });
    acl.set('principal:u2', 'src-1', 'read', { allowed: true });
    acl.set('principal:u3', 'src-1', 'read', { allowed: true });
    // Touch u1 so u2 becomes LRU
    acl.get('principal:u1', 'src-1', 'read');
    acl.set('principal:u4', 'src-1', 'read', { allowed: true });
    assert.equal(acl.size, 3);
    assert.equal(acl.get('principal:u2', 'src-1', 'read'), undefined);
    assert.ok(acl.get('principal:u1', 'src-1', 'read'));

    // Bulk invalidation by principal and by source (cache holds [u1/src-1, u4/src-1, u1/src-2])
    acl.set('principal:u1', 'src-2', 'read', { allowed: true });
    assert.equal(acl.invalidatePrincipal('principal:u1'), 2);
    assert.equal(acl.get('principal:u1', 'src-1', 'read'), undefined);
    assert.equal(acl.invalidateSource('src-1'), 1);
    assert.equal(acl.size, 0);

    // Fail-closed 401/403 invalidation clears cache when keyOrTuple is missing or invalid
    for (const invalidSelector of [
      undefined,
      null,
      {},
      { unknown: 'field' },
      'not-a-valid-sha256-key',
      '',
      ['only-two', 'items'],
      { principalId: '   ' },
    ]) {
      acl.set('principal:alice', 'src-1', 'read', { allowed: true });
      acl.set('principal:bob', 'src-2', 'read', { allowed: true });
      assert.equal(acl.size, 2);
      assert.equal(acl.invalidateOnStatus(401, invalidSelector), true);
      assert.equal(acl.size, 0, `Expected fail-closed clear for selector ${JSON.stringify(invalidSelector)}`);
    }

    acl.set('principal:alice', 'src-1', 'read', { allowed: true });
    assert.equal(acl.invalidateOnStatus(403, undefined), true);
    assert.equal(acl.size, 0);
  });
});
