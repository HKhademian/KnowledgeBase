import test from 'node:test';
import assert from 'node:assert/strict';

import {
  DiscoveryError,
  canonicalizeRepoUri,
  discoverCatalog,
} from '../../src/pack/discovery.mjs';

test('TC-P1-04: canonicalizeRepoUri normalizes git@, ssh://, https://, ports, trailing slash and .git', () => {
  const expected = 'https://kb.example.invalid/org/core-pack';

  const equivalentVariants = [
    'git@KB.Example.Invalid:org/core-pack.git',
    'git@kb.example.invalid:org/core-pack',
    'git@kb.example.invalid:org/core-pack.git/',
    'ssh://git@KB.Example.Invalid/org/core-pack.git',
    'ssh://git@kb.example.invalid:22/org/core-pack.git/',
    'ssh://kb.example.invalid:22/org/core-pack',
    'https://KB.Example.Invalid/org/core-pack.git',
    'https://kb.example.invalid:443/org/core-pack/',
    'https://kb.example.invalid:443/org/core-pack.git/',
  ];

  for (const variant of equivalentVariants) {
    assert.equal(
      canonicalizeRepoUri(variant),
      expected,
      `Expected '${variant}' to canonicalize to '${expected}'`
    );
  }

  // Non-default ports are preserved
  assert.equal(
    canonicalizeRepoUri('https://KB.Example.Invalid:8443/org/core-pack.git/'),
    'https://kb.example.invalid:8443/org/core-pack'
  );
  assert.equal(
    canonicalizeRepoUri('ssh://git@KB.Example.Invalid:2222/org/core-pack.git/'),
    'ssh://kb.example.invalid:2222/org/core-pack'
  );

  // Local file:// bare repositories normalize cleanly
  assert.equal(
    canonicalizeRepoUri('file:///var/tmp/kb-local.git/'),
    'file:///var/tmp/kb-local'
  );
});

test('TC-P1-04 / SEC-P1-03: canonicalizeRepoUri rejects invalid schemes, userinfo credentials, flags, and traversal', () => {
  const invalidUris = [
    // URL userinfo attacks
    'https://user:pass@kb.example.invalid/org/repo.git',
    'https://token@kb.example.invalid/org/repo.git',
    'https://:@kb.example.invalid/org/repo.git',
    'ssh://git:secret@kb.example.invalid/org/repo.git',
    'ssh://alice:secret@kb.example.invalid/org/repo.git',
    'ssh://alice@kb.example.invalid/org/repo.git',
    'user:pass@kb.example.invalid:org/repo.git',
    'alice@kb.example.invalid:org/repo.git',
    'file://user@localhost/var/tmp/repo.git',

    // Prohibited / insecure schemes
    'http://kb.example.invalid/org/repo.git',
    'ftp://kb.example.invalid/org/repo.git',
    'git://kb.example.invalid/org/repo.git',
    'ext::sh -c touch% /tmp/pwn',
    'javascript:alert(1)',
    'data:text/plain;base64,SGVsbG8=',
    'ws://kb.example.invalid/org/repo',

    // Flag injection, traversal, query/hash, malformed
    '--upload-pack=/bin/sh',
    '-oProxyCommand=evil',
    'https://kb.example.invalid/org/../evil.git',
    'https://kb.example.invalid/org/%2e%2e/evil.git',
    'https://kb.example.invalid/org//repo.git',
    'https://kb.example.invalid/org/.git',
    'https://kb.example.invalid/org/.git/',
    'https://kb.example.invalid/org/.GIT',
    'https://kb.example.invalid/org/.git.git',
    'https://kb.example.invalid/org/repo/.git/config',
    'ssh://git@kb.example.invalid/org/.git',
    'git@kb.example.invalid:org/.git',
    'git@kb.example.invalid:.git',
    'file:///var/tmp/org/.git',
    'https://kb.example.invalid/.git',
    'https://kb.example.invalid/',
    'https://kb.example.invalid/org/repo.git?ref=main',
    'https://kb.example.invalid/org/repo.git#readme',
    'https://kb.example.invalid/org/repo\0.git',
    'https://kb.example.invalid/org/repo with spaces.git',
    'git@kb.example.invalid:~/repo.git',
    '',
    '   ',
    null,
    123,
  ];

  for (const badUri of invalidUris) {
    assert.throws(
      () => canonicalizeRepoUri(badUri),
      (err) => err instanceof DiscoveryError,
      `canonicalizeRepoUri must reject '${String(badUri)}'`
    );
  }
});

test('TC-P1-04: diamond graphs (symmetric and asymmetric depth) preserve max-trust non-escalating path and dedupe URIs', async () => {
  // Symmetric diamond + canonical URI dedupe:
  // Root (official) -> A (local, via https://) -> X (official, via git@)
  // Root (official) -> B (team, via git@)     -> X (official, via ssh://)
  // Expected: X discovered once, effectiveTrust === 'team', cyclesDetected === 0
  const loadCalls = [];
  const graph = new Map([
    [
      'https://kb.example.invalid/org/root',
      [
        { uri: 'https://kb.example.invalid/org/node-a.git', trust: 'local' },
        { uri: 'git@kb.example.invalid:org/node-b.git', trust: 'team' },
      ],
    ],
    [
      'https://kb.example.invalid/org/node-a',
      [{ uri: 'git@KB.Example.Invalid:org/target-x.git', trust: 'official' }],
    ],
    [
      'https://kb.example.invalid/org/node-b',
      [{ uri: 'ssh://git@kb.example.invalid:22/org/target-x/', trust: 'official' }],
    ],
    ['https://kb.example.invalid/org/target-x', []],
  ]);

  const res = await discoverCatalog(
    [{ uri: 'https://kb.example.invalid:443/org/root.git/', trust: 'official' }],
    {
      loadEdges: async (node) => {
        loadCalls.push(node.canonicalUri);
        return graph.get(node.canonicalUri) ?? [];
      },
    }
  );

  assert.equal(res.stats.visited, 4);
  assert.equal(res.stats.cyclesDetected, 0);
  assert.equal(res.stats.truncatedByDepth, 0);
  assert.equal(res.stats.truncatedByLimit, 0);
  assert.equal(res.stats.maxDepthUsed, 2);

  // loadEdges called at most once per canonical repository
  assert.equal(new Set(loadCalls).size, loadCalls.length);

  const byUri = new Map(res.repos.map((r) => [r.canonicalUri, r]));
  assert.equal(byUri.get('https://kb.example.invalid/org/root').effectiveTrust, 'official');
  assert.equal(byUri.get('https://kb.example.invalid/org/node-a').effectiveTrust, 'local');
  assert.equal(byUri.get('https://kb.example.invalid/org/node-b').effectiveTrust, 'team');
  assert.equal(byUri.get('https://kb.example.invalid/org/target-x').effectiveTrust, 'team');

  // Deterministic canonical URI sort order
  const uris = res.repos.map((r) => r.canonicalUri);
  assert.deepEqual(uris, [...uris].sort());

  // Asymmetric-depth diamond where short path (depth 1) is low-trust ('local')
  // and longer path (depth 2) is high-trust ('team'), plus downstream child Y (depth 3):
  // Root(official) -> X(local) [depth 1]
  // Root(official) -> B(team) -> X(official) [depth 2] -> Y(team) [depth 3]
  const asymLoadCount = new Map();
  const asymGraph = new Map([
    [
      'https://kb.example.invalid/asym/root',
      [
        { uri: 'https://kb.example.invalid/asym/x.git', trust: 'local' },
        { uri: 'https://kb.example.invalid/asym/b.git', trust: 'team' },
      ],
    ],
    [
      'https://kb.example.invalid/asym/b',
      [{ uri: 'https://kb.example.invalid/asym/x.git', trust: 'official' }],
    ],
    [
      'https://kb.example.invalid/asym/x',
      [{ uri: 'https://kb.example.invalid/asym/y.git', trust: 'team' }],
    ],
    ['https://kb.example.invalid/asym/y', []],
  ]);

  const asymRes = await discoverCatalog(
    [{ uri: 'https://kb.example.invalid/asym/root.git', trust: 'official' }],
    {
      loadEdges: async (node) => {
        asymLoadCount.set(node.canonicalUri, (asymLoadCount.get(node.canonicalUri) ?? 0) + 1);
        return asymGraph.get(node.canonicalUri) ?? [];
      },
    }
  );

  const asymByUri = new Map(asymRes.repos.map((r) => [r.canonicalUri, r]));
  assert.equal(asymByUri.get('https://kb.example.invalid/asym/x').effectiveTrust, 'team');
  assert.equal(asymByUri.get('https://kb.example.invalid/asym/y').effectiveTrust, 'team');
  assert.equal(asymRes.stats.cyclesDetected, 0);
  for (const count of asymLoadCount.values()) {
    assert.equal(count, 1, 'Each repository edges manifest must be fetched at most once');
  }
});

test('TC-P1-04: non-escalating trust chain clamps child declared trust at every hop', async () => {
  // Root(project=2) -> Child(official=4) -> Grandchild(team=3) -> Leaf(personal=1)
  const chain = new Map([
    ['https://kb.example.invalid/chain/r0', [{ uri: 'https://kb.example.invalid/chain/r1', trust: 'official' }]],
    ['https://kb.example.invalid/chain/r1', [{ uri: 'https://kb.example.invalid/chain/r2', trust: 'team' }]],
    ['https://kb.example.invalid/chain/r2', [{ uri: 'https://kb.example.invalid/chain/r3', trust: 'personal' }]],
    ['https://kb.example.invalid/chain/r3', []],
  ]);

  const res = await discoverCatalog(
    [{ uri: 'https://kb.example.invalid/chain/r0', trust: 'project' }],
    { loadEdges: async (node) => chain.get(node.canonicalUri) ?? [] }
  );

  const trusts = Object.fromEntries(res.repos.map((r) => [r.canonicalUri.split('/').pop(), r.effectiveTrust]));
  assert.deepEqual(trusts, {
    r0: 'project',
    r1: 'project',
    r2: 'project',
    r3: 'personal',
  });
});

test('TC-P1-04: cycles (self-loop, multi-hop back-edge, and sibling mutual cycle) terminate cleanly', async () => {
  const cyclicGraph = new Map([
    [
      'https://kb.example.invalid/cyc/root',
      [
        { uri: 'https://kb.example.invalid/cyc/a.git', trust: 'team' },
        { uri: 'https://kb.example.invalid/cyc/b.git', trust: 'team' },
      ],
    ],
    [
      'https://kb.example.invalid/cyc/a',
      [
        { uri: 'git@kb.example.invalid:cyc/a.git', trust: 'official' }, // Self-loop via git@ alias!
        { uri: 'https://kb.example.invalid/cyc/b', trust: 'team' },
      ],
    ],
    [
      'https://kb.example.invalid/cyc/b',
      [
        { uri: 'https://kb.example.invalid/cyc/a', trust: 'team' }, // Mutual sibling cycle
        { uri: 'https://kb.example.invalid/cyc/root', trust: 'official' }, // Back-edge to root
      ],
    ],
  ]);

  const res = await discoverCatalog(
    [{ uri: 'https://kb.example.invalid/cyc/root', trust: 'official' }],
    { loadEdges: async (node) => cyclicGraph.get(node.canonicalUri) ?? [] }
  );

  assert.equal(res.stats.visited, 3);
  assert.ok(res.stats.cyclesDetected >= 3, `Expected >= 3 cycles, got ${res.stats.cyclesDetected}`);
  assert.ok(res.edges.some((e) => e.cycle === true));
});

test('TC-P1-04: hard-clamps maxDepth <= 3 even if caller requests maxDepth: 10, and maxRepos <= 32 even if caller requests maxRepos: 100', async () => {
  // 1. Depth chain 0 -> 1 -> 2 -> 3 -> 4 -> 5 with requested maxDepth: 10
  const loadedNodes = new Set();
  const depthChain = new Map([
    ['https://kb.example.invalid/deep/d0', [{ uri: 'https://kb.example.invalid/deep/d1', trust: 'official' }]],
    ['https://kb.example.invalid/deep/d1', [{ uri: 'https://kb.example.invalid/deep/d2', trust: 'official' }]],
    ['https://kb.example.invalid/deep/d2', [{ uri: 'https://kb.example.invalid/deep/d3', trust: 'official' }]],
    ['https://kb.example.invalid/deep/d3', [{ uri: 'https://kb.example.invalid/deep/d4', trust: 'official' }]],
    ['https://kb.example.invalid/deep/d4', [{ uri: 'https://kb.example.invalid/deep/d5', trust: 'official' }]],
  ]);

  const depthRes = await discoverCatalog(
    [{ uri: 'https://kb.example.invalid/deep/d0', trust: 'official' }],
    {
      maxDepth: 10,
      loadEdges: async (node) => {
        loadedNodes.add(node.canonicalUri);
        return depthChain.get(node.canonicalUri) ?? [];
      },
    }
  );

  assert.equal(depthRes.stats.maxDepthUsed, 3);
  assert.equal(depthRes.stats.visited, 4);
  assert.equal(depthRes.stats.truncatedByDepth, 1);
  assert.deepEqual(
    depthRes.repos.map((r) => r.canonicalUri.split('/').pop()),
    ['d0', 'd1', 'd2', 'd3']
  );
  assert.equal(loadedNodes.has('https://kb.example.invalid/deep/d4'), false);
  assert.equal(
    depthRes.skipped.some(
      (s) => s.canonicalUri === 'https://kb.example.invalid/deep/d4' && s.reason === 'max_depth_exceeded'
    ),
    true
  );

  // 2. Wide fanout of 45 children with requested maxRepos: 100
  const children = [];
  for (let i = 0; i < 45; i += 1) {
    const slug = `repo-${String(i).padStart(2, '0')}`;
    children.push({
      uri: `https://kb.example.invalid/fanout/${slug}.git`,
      trust: i >= 40 ? 'official' : 'local',
    });
  }

  const limitRes = await discoverCatalog(
    [{ uri: 'https://kb.example.invalid/fanout/root.git', trust: 'official' }],
    {
      maxRepos: 100,
      loadEdges: async (node) =>
        node.canonicalUri.endsWith('/root') ? children : [],
    }
  );

  assert.equal(limitRes.repos.length, 32);
  assert.equal(limitRes.stats.visited, 32);
  assert.equal(limitRes.stats.truncatedByLimit, 14); // 1 root + 45 children - 32 cap = 14 truncated
  // Higher-trust ('official') children repo-40..repo-44 must have been prioritized over 'local'
  const admittedNames = new Set(limitRes.repos.map((r) => r.canonicalUri.split('/').pop()));
  for (let i = 40; i < 45; i += 1) {
    assert.equal(admittedNames.has(`repo-${i}`), true);
  }
});

test('TC-P1-04: per-source timeoutMs and maxBytes caps isolate misbehaving sources without stalling healthy siblings', async () => {
  const rootUri = 'https://kb.example.invalid/limits/root';
  const slowUri = 'https://kb.example.invalid/limits/slow';
  const hugeUri = 'https://kb.example.invalid/limits/huge';
  const healthyUri = 'https://kb.example.invalid/limits/healthy';
  const leafUri = 'https://kb.example.invalid/limits/leaf';

  const res = await discoverCatalog([{ uri: rootUri, trust: 'official' }], {
    timeoutMs: 25,
    maxBytes: 256,
    loadEdges: async (node) => {
      if (node.canonicalUri === rootUri) {
        return [
          { uri: slowUri, trust: 'local' },
          { uri: hugeUri, trust: 'local' },
          { uri: healthyUri, trust: 'team' },
        ];
      }
      if (node.canonicalUri === slowUri) {
        // Never resolves within 25 ms
        return new Promise((resolve) => {
          const timer = setTimeout(() => resolve([]), 5000);
          timer.unref?.();
        });
      }
      if (node.canonicalUri === hugeUri) {
        // Raw JSONL exceeding 256 bytes
        const lines = Array.from({ length: 10 }, (_, idx) =>
          JSON.stringify({
            uri: `https://kb.example.invalid/limits/extra-${idx}.git`,
            trust: 'local',
          })
        );
        return `${lines.join('\n')}\n`;
      }
      if (node.canonicalUri === healthyUri) {
        return [{ uri: leafUri, trust: 'team' }];
      }
      return [];
    },
  });

  const discoveredUris = new Set(res.repos.map((r) => r.canonicalUri));
  assert.equal(discoveredUris.has(healthyUri), true);
  assert.equal(discoveredUris.has(leafUri), true);

  const timeoutSkip = res.skipped.find((s) => s.canonicalUri === slowUri && s.reason === 'timeout');
  assert.ok(timeoutSkip, 'Expected slow source to be recorded in skipped with reason=timeout');

  const bytesSkip = res.skipped.find(
    (s) => s.canonicalUri === hugeUri && s.reason === 'max_bytes_exceeded'
  );
  assert.ok(bytesSkip, 'Expected oversized source to be recorded in skipped with reason=max_bytes_exceeded');

  // With failFast: true, timeout and maxBytes reject immediately
  await assert.rejects(
    () =>
      discoverCatalog([{ uri: slowUri, trust: 'local' }], {
        timeoutMs: 15,
        failFast: true,
        loadEdges: () => new Promise(() => {}),
      }),
    (err) => err instanceof DiscoveryError && err.code === 'KB_DISCOVERY_TIMEOUT'
  );

  await assert.rejects(
    () =>
      discoverCatalog([{ uri: hugeUri, trust: 'local' }], {
        maxBytes: 32,
        failFast: true,
        loadEdges: () => [
          { uri: 'https://kb.example.invalid/limits/oversized-child.git', trust: 'local' },
        ],
      }),
    (err) => err instanceof DiscoveryError && err.code === 'KB_DISCOVERY_MAX_BYTES'
  );
});
