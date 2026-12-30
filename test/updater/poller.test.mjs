import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { describe, it, mock } from 'node:test';

import {
  CATALOG_HEADS_PATH,
  computeJitteredInterval,
  createCatalogPoller,
} from '../../src/updater/index.mjs';

const HEADS = Object.freeze([
  {
    sourceKey: 'pack-a',
    packId: 'pack-a',
    activeSha: 'a'.repeat(40),
    trust: 'team',
    etag: '"head-1"',
    updatedAt: '2026-01-01T00:00:00Z',
  },
  {
    sourceKey: 'pack-b',
    packId: 'pack-b',
    activeSha: 'b'.repeat(40),
    trust: 'official',
    etag: '"head-2"',
    updatedAt: '2026-01-02T00:00:00Z',
  },
]);

async function publicLookup() {
  return [{ address: '93.184.216.34', family: 4 }];
}

function jsonHeadsResponse(heads = HEADS, headers = {}) {
  return new Response(JSON.stringify({ heads }), {
    status: 200,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

// Drives macrotask rounds until `predicate` holds so loop ticks fully settle without real delays.
async function settleUntil(predicate, maxRounds = 50) {
  for (let round = 0; round < maxRounds; round += 1) {
    if (predicate()) return;
    await new Promise((resolve) => setImmediate(resolve));
  }
  assert.fail('background loop did not settle within the expected macrotask rounds');
}

async function settleUntilIdle(poller) {
  await settleUntil(() => !poller.inFlight);
  await new Promise((resolve) => setImmediate(resolve));
}

describe('PU-08 TC-P1-09 / SEC-P1-06: coalesced /v1/catalog/heads poller', () => {
  it('coalesces concurrent poll() calls into a single HTTP GET /v1/catalog/heads request', async () => {
    assert.equal(CATALOG_HEADS_PATH, '/v1/catalog/heads');
    const calls = [];
    const fetchImpl = async (url, init) => {
      calls.push({ url, init });
      await new Promise((resolve) => setTimeout(resolve, 25));
      return jsonHeadsResponse(HEADS, { ETag: '"etag-coalesce"' });
    };

    const poller = createCatalogPoller({
      url: 'https://kb.example.com',
      lookup: publicLookup,
      fetch: fetchImpl,
    });

    assert.equal(poller.url, 'https://kb.example.com/v1/catalog/heads');
    assert.equal(poller.origin, 'https://kb.example.com');

    const results = await Promise.all([
      poller.poll(),
      poller.poll(),
      poller.poll(),
      poller.poll(),
    ]);

    assert.equal(calls.length, 1);
    assert.equal(new URL(calls[0].url).pathname, '/v1/catalog/heads');
    assert.equal(calls[0].init.method, 'GET');

    for (const res of results) {
      assert.equal(res.status, 200);
      assert.equal(res.source, 'remote');
      assert.equal(res.fallbackUsed, false);
      assert.equal(res.breakerOpen, false);
      assert.equal(res.etag, '"etag-coalesce"');
      assert.deepEqual(res.heads, HEADS);
    }
    assert.equal(poller.inFlight, false);

    // Each caller receives an isolated clone of the heads snapshot
    assert.notEqual(results[0].heads, results[1].heads);
    results[0].heads[0].packId = 'mutated-by-caller';
    assert.equal(results[1].heads[0].packId, 'pack-a');
  });

  it('applies ETag / If-None-Match revalidation with 304 cache responses', async () => {
    const calls = [];
    let mode = '200';
    const fetchImpl = async (url, init) => {
      calls.push({ url, init });
      if (mode === '200') {
        return jsonHeadsResponse(HEADS, { ETag: '"etag-a"' });
      }
      return new Response(null, { status: 304, headers: { ETag: '"etag-b"' } });
    };

    const poller = createCatalogPoller({
      url: 'https://kb.example.com/v1/catalog/heads',
      lookup: publicLookup,
      fetch: fetchImpl,
    });

    const first = await poller.poll();
    assert.equal(calls.length, 1);
    assert.equal(calls[0].init.headers['If-None-Match'], undefined);
    assert.equal(first.status, 200);
    assert.equal(first.source, 'remote');
    assert.equal(first.etag, '"etag-a"');
    assert.equal(poller.etag, '"etag-a"');

    mode = '304';
    const second = await poller.poll();
    assert.equal(calls.length, 2);
    assert.equal(calls[1].init.headers['If-None-Match'], '"etag-a"');
    assert.equal(second.status, 304);
    assert.equal(second.source, 'cache');
    assert.equal(second.fallbackUsed, false);
    assert.equal(second.etag, '"etag-b"');
    assert.equal(poller.etag, '"etag-b"');
    assert.deepEqual(second.heads, HEADS);

    const third = await poller.poll();
    assert.equal(calls.length, 3);
    assert.equal(calls[2].init.headers['If-None-Match'], '"etag-b"');
    assert.equal(third.status, 304);
    assert.deepEqual(third.heads, HEADS);

    // Mutating a returned snapshot must not corrupt the serialized cache
    second.heads[0].packId = 'mutated-client-copy';
    const fourth = await poller.poll();
    assert.equal(fourth.heads[0].packId, 'pack-a');
  });

  it('enforces ±20% jitter bounds and applies jitter to scheduled poll intervals', () => {
    const baseMs = 60_000;
    assert.equal(computeJitteredInterval(baseMs, () => 0), 48_000);
    assert.equal(computeJitteredInterval(baseMs, () => 0.5), 60_000);
    assert.equal(computeJitteredInterval(baseMs, () => 1), 72_000);

    for (const r of [0, 0.1, 0.25, 0.5, 0.75, 0.999999, 1]) {
      const delay = computeJitteredInterval(baseMs, () => r);
      assert.ok(delay >= baseMs * 0.8, `jitter ${delay} below -20% bound`);
      assert.ok(delay <= baseMs * 1.2, `jitter ${delay} above +20% bound`);
    }

    assert.throws(() => computeJitteredInterval(0, () => 0.5), /positive finite/);
    assert.throws(() => computeJitteredInterval(baseMs, () => 1.5), /\[0, 1\]/);

    const delays = [];
    const originalSetTimeout = globalThis.setTimeout;
    const originalClearTimeout = globalThis.clearTimeout;
    let fakeId = 0;
    try {
      globalThis.setTimeout = (_fn, delay) => {
        delays.push(delay);
        fakeId += 1;
        return { fakeTimerId: fakeId };
      };
      globalThis.clearTimeout = () => {};

      const minPoller = createCatalogPoller({
        url: 'https://kb.example.com',
        lookup: publicLookup,
        fetch: async () => jsonHeadsResponse(),
        intervalMs: 1000,
        randomFn: () => 0,
      });
      minPoller.start();
      minPoller.stop();

      const maxPoller = createCatalogPoller({
        url: 'https://kb.example.com',
        lookup: publicLookup,
        fetch: async () => jsonHeadsResponse(),
        intervalMs: 1000,
        randomFn: () => 1,
      });
      maxPoller.start();
      maxPoller.stop();
    } finally {
      globalThis.setTimeout = originalSetTimeout;
      globalThis.clearTimeout = originalClearTimeout;
    }

    assert.deepEqual(delays, [800, 1200]);
  });

  it('trips the circuit breaker on the first 401 and halts network polls until resetAuthBreaker()', async () => {
    let calls = 0;
    let nextStatus = 401;
    const fetchImpl = async () => {
      calls += 1;
      if (nextStatus === 401) {
        return new Response('unauthorized', { status: 401 });
      }
      return jsonHeadsResponse(HEADS, { ETag: '"after-reset"' });
    };

    const poller = createCatalogPoller({
      url: 'https://kb.example.com',
      lookup: publicLookup,
      fetch: fetchImpl,
      initialCachedHeads: HEADS,
    });

    const first = await poller.poll();
    assert.equal(calls, 1);
    assert.equal(first.status, 401);
    assert.equal(first.source, 'cache');
    assert.equal(first.fallbackUsed, true);
    assert.equal(first.breakerOpen, true);
    assert.deepEqual(first.heads, HEADS);
    assert.equal(poller.breakerOpen, true);

    const second = await poller.poll();
    const third = await poller.poll();
    assert.equal(calls, 1, 'circuit breaker must halt subsequent network polls');
    assert.equal(second.status, 401);
    assert.equal(second.breakerOpen, true);
    assert.equal(second.fallbackUsed, true);
    assert.equal(third.status, 401);
    assert.equal(third.breakerOpen, true);
    assert.equal(calls, 1);

    poller.resetAuthBreaker();
    assert.equal(poller.breakerOpen, false);

    nextStatus = 200;
    const afterReset = await poller.poll();
    assert.equal(calls, 2);
    assert.equal(afterReset.status, 200);
    assert.equal(afterReset.source, 'remote');
    assert.equal(afterReset.breakerOpen, false);
    assert.equal(afterReset.fallbackUsed, false);
    assert.deepEqual(afterReset.heads, HEADS);

    // First-401 breaker also works when only local fallback data exists
    let localCalls = 0;
    const localPoller = createCatalogPoller({
      url: 'https://kb.example.com',
      lookup: publicLookup,
      fetch: async () => {
        localCalls += 1;
        return new Response('unauthorized', { status: 401 });
      },
      localHeads: HEADS,
    });
    const localFirst = await localPoller.poll();
    assert.equal(localCalls, 1);
    assert.equal(localFirst.status, 401);
    assert.equal(localFirst.source, 'local');
    assert.equal(localFirst.fallbackUsed, true);
    assert.equal(localFirst.breakerOpen, true);
    assert.deepEqual(localFirst.heads, HEADS);
    await localPoller.poll();
    assert.equal(localCalls, 1, 'local fallback breaker must remain open without reset');
  });

  it('falls back to cached/local heads within <= 2500 ms when offline, DNS fails, or the request hangs', async () => {
    // 1. Offline DNS failure falls back immediately without invoking fetch
    let dnsFetchCalls = 0;
    const dnsPoller = createCatalogPoller({
      url: 'https://offline.example.com',
      lookup: async () => {
        throw new Error('offline dns failure');
      },
      fetch: async () => {
        dnsFetchCalls += 1;
        return jsonHeadsResponse();
      },
      localHeads: HEADS,
      timeoutMs: 500,
    });
    const dnsResult = await dnsPoller.poll();
    assert.equal(dnsFetchCalls, 0);
    assert.equal(dnsResult.status, 0);
    assert.equal(dnsResult.source, 'local');
    assert.equal(dnsResult.fallbackUsed, true);
    assert.deepEqual(dnsResult.heads, HEADS);

    // 2. Network error falls back to cached snapshot
    const networkPoller = createCatalogPoller({
      url: 'https://kb.example.com',
      lookup: publicLookup,
      fetch: async () => {
        throw new TypeError('network down');
      },
      initialCachedHeads: HEADS,
      timeoutMs: 500,
    });
    const networkResult = await networkPoller.poll();
    assert.equal(networkResult.status, 0);
    assert.equal(networkResult.source, 'cache');
    assert.equal(networkResult.fallbackUsed, true);
    assert.deepEqual(networkResult.heads, HEADS);

    // 3. Hung request respects the hard offline deadline and completes within 2500 ms
    const hungPoller = createCatalogPoller({
      url: 'https://kb.example.com',
      lookup: publicLookup,
      fetch: () => new Promise(() => {}),
      localHeads: HEADS,
    });
    assert.equal(hungPoller.timeoutMs, 2500);

    const startedAt = performance.now();
    const hungResult = await hungPoller.poll();
    const elapsedMs = performance.now() - startedAt;
    assert.equal(hungResult.status, 0);
    assert.equal(hungResult.source, 'local');
    assert.equal(hungResult.fallbackUsed, true);
    assert.deepEqual(hungResult.heads, HEADS);
    assert.ok(
      elapsedMs <= 2500,
      `Expected offline fallback within 2500 ms, elapsed ${elapsedMs.toFixed(1)} ms`
    );

    // Requested timeout is always capped at the hard 2500 ms ceiling
    const cappedPoller = createCatalogPoller({
      url: 'https://kb.example.com',
      lookup: publicLookup,
      fetch: async () => jsonHeadsResponse(),
      timeoutMs: 60_000,
    });
    assert.equal(cappedPoller.timeoutMs, 2500);
  });

  it('uses injectable resolveAuth, honors tlsOptions, and fails closed on SSRF redirect/loopback', async () => {
    const calls = [];
    const seenAuthRefs = [];
    const poller = createCatalogPoller({
      url: 'https://kb.example.com',
      lookup: publicLookup,
      fetch: async (url, init) => {
        calls.push({ url, init });
        return jsonHeadsResponse();
      },
      authRef: 'keychain:kb/heads',
      resolveAuth: async (authRef) => {
        seenAuthRefs.push(authRef);
        return { ok: true, token: 'token-abc' };
      },
    });

    const res = await poller.poll();
    assert.equal(res.status, 200);
    assert.deepEqual(seenAuthRefs, ['keychain:kb/heads']);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].init.headers.Authorization, 'Bearer token-abc');
    assert.equal(
      calls[0].init.headers.Accept,
      'application/json, application/jsonl;q=0.9'
    );

    const badTokenPoller = createCatalogPoller({
      url: 'https://kb.example.com',
      lookup: publicLookup,
      fetch: async () => jsonHeadsResponse(),
      authRef: 'keychain:kb/bad',
      resolveAuth: async () => 'bad\ntoken',
    });
    await assert.rejects(() => badTokenPoller.poll(), {
      code: 'KB_POLLER_INVALID_AUTH_TOKEN',
    });

    const redirectPoller = createCatalogPoller({
      url: 'https://kb.example.com',
      lookup: publicLookup,
      fetch: async () =>
        new Response(null, {
          status: 302,
          headers: { location: 'https://evil.example.net/v1/catalog/heads' },
        }),
    });
    await assert.rejects(() => redirectPoller.poll(), {
      code: 'KB_SSRF_REDIRECT_BLOCKED',
    });

    const loopbackPoller = createCatalogPoller({
      url: 'https://127.0.0.1',
      lookup: publicLookup,
      fetch: async () => jsonHeadsResponse(),
    });
    await assert.rejects(() => loopbackPoller.poll(), {
      code: 'KB_SSRF_BLOCKED_IP',
    });
  });

  it('resumes the background loop after a first-401 breaker trip via resetAuthBreaker() + start() without double-polling', async () => {
    mock.timers.enable({ apis: ['setTimeout'] });
    try {
      // randomFn is consumed exactly once per loop timer that is actually armed, so it is a
      // precise count of live timer chains.
      let calls = 0;
      let nextStatus = 401;
      let scheduledTimers = 0;
      const statuses = [];
      const poller = createCatalogPoller({
        url: 'https://kb.example.com',
        lookup: publicLookup,
        intervalMs: 1000,
        randomFn: () => {
          scheduledTimers += 1;
          return 0.5;
        },
        initialCachedHeads: HEADS,
        fetch: async () => {
          calls += 1;
          return nextStatus === 401
            ? new Response('unauthorized', { status: 401 })
            : jsonHeadsResponse(HEADS, { ETag: '"resumed"' });
        },
      });

      const onResult = (res) => statuses.push(res.status);
      poller.start(onResult);
      assert.equal(scheduledTimers, 1);

      // First tick trips the breaker on the first 401
      mock.timers.tick(1000);
      await settleUntilIdle(poller);
      assert.equal(calls, 1);
      assert.equal(poller.breakerOpen, true);
      assert.deepEqual(statuses, [401]);

      // The breaker halts the loop: nothing is polled or scheduled until it is reset
      nextStatus = 200;
      mock.timers.tick(10_000);
      await settleUntilIdle(poller);
      assert.equal(calls, 1, 'an open breaker must halt the loop without a reset');
      assert.equal(scheduledTimers, 1, 'no timer may be armed while the breaker is open');
      assert.deepEqual(statuses, [401]);

      // resetAuthBreaker() + start() resumes polling as exactly one chain (no stop() needed)
      poller.resetAuthBreaker();
      assert.equal(poller.breakerOpen, false);
      assert.equal(scheduledTimers, 2, 'resetAuthBreaker() must re-arm the halted loop');
      poller.start(onResult); // idempotent re-start must not spawn a second chain
      assert.equal(scheduledTimers, 2, 'start() after resume must not arm a duplicate chain');

      for (let tick = 0; tick < 3; tick += 1) {
        mock.timers.tick(1000);
        await settleUntilIdle(poller);
      }
      assert.equal(calls, 4, 'exactly one network poll per tick after resume');
      assert.equal(scheduledTimers, 5, 'one timer armed per completed tick');
      assert.deepEqual(statuses, [401, 200, 200, 200]);
      assert.equal(poller.etag, '"resumed"');

      // resetAuthBreaker() alone also resumes a loop that was running when the breaker tripped
      nextStatus = 401;
      mock.timers.tick(1000);
      await settleUntilIdle(poller);
      assert.equal(calls, 5);
      assert.equal(poller.breakerOpen, true);
      nextStatus = 200;
      poller.resetAuthBreaker();
      assert.equal(scheduledTimers, 6);
      mock.timers.tick(1000);
      await settleUntilIdle(poller);
      assert.equal(calls, 6);
      assert.equal(scheduledTimers, 7);
      assert.deepEqual(statuses, [401, 200, 200, 200, 401, 200]);

      // stop() after a breaker halt cancels the pending resume: reset must not resurrect it
      nextStatus = 401;
      mock.timers.tick(1000);
      await settleUntilIdle(poller);
      assert.equal(calls, 7);
      assert.equal(poller.breakerOpen, true);
      assert.equal(scheduledTimers, 7);
      poller.stop();
      nextStatus = 200;
      poller.resetAuthBreaker();
      assert.equal(poller.breakerOpen, false);
      assert.equal(scheduledTimers, 7, 'reset must not resurrect a stopped loop');
      mock.timers.tick(10_000);
      await settleUntilIdle(poller);
      assert.equal(calls, 7, 'a stopped loop must stay stopped after reset');

      // start() while the breaker is already open arms the loop; it runs once the breaker resets
      nextStatus = 401;
      const direct = await poller.poll(); // a direct poll trips the breaker outside the loop
      assert.equal(direct.status, 401);
      assert.equal(direct.breakerOpen, true);
      assert.equal(calls, 8);
      poller.start(onResult);
      assert.equal(scheduledTimers, 7, 'no timer may be armed while the breaker is open');
      nextStatus = 200;
      poller.resetAuthBreaker();
      assert.equal(scheduledTimers, 8, 'reset must start the armed loop');
      mock.timers.tick(1000);
      await settleUntilIdle(poller);
      assert.equal(calls, 9);
      assert.equal(scheduledTimers, 9);
      assert.deepEqual(statuses.slice(-2), [401, 200]);
      poller.stop();
    } finally {
      mock.timers.reset();
    }
  });

  it('does not create duplicate timer chains when stop() + start() races an in-flight poll', async () => {
    mock.timers.enable({ apis: ['setTimeout'] });
    try {
      let calls = 0;
      let scheduledTimers = 0;
      const jitter = []; // consumed in scheduling order; empty -> 0.5 (1000 ms)
      let releaseFetch = null;
      let holdNextFetch = false;
      const staleStatuses = [];
      const liveStatuses = [];
      const poller = createCatalogPoller({
        url: 'https://kb.example.com',
        lookup: publicLookup,
        intervalMs: 1000,
        randomFn: () => {
          scheduledTimers += 1;
          return jitter.length > 0 ? jitter.shift() : 0.5;
        },
        fetch: async () => {
          calls += 1;
          if (holdNextFetch) {
            holdNextFetch = false;
            await new Promise((resolve) => {
              releaseFetch = resolve;
            });
          }
          return jsonHeadsResponse(HEADS, { ETag: `"race-${calls}"` });
        },
      });

      // Arm the loop, then fire its first tick and park it inside the in-flight fetch
      jitter.push(0.5);
      poller.start((res) => staleStatuses.push(res.status));
      holdNextFetch = true;
      mock.timers.tick(1000);
      await settleUntil(() => typeof releaseFetch === 'function');
      assert.equal(calls, 1);
      assert.equal(poller.inFlight, true);
      assert.equal(scheduledTimers, 1);

      // Restart the loop while the previous tick is still awaiting poll()
      jitter.push(0); // the new live chain is armed for 800 ms
      poller.stop();
      poller.start((res) => liveStatuses.push(res.status));
      assert.equal(scheduledTimers, 2);

      // A wrongly rescheduled stale chain would consume the next jitter (1 -> 1200 ms)
      jitter.push(1);
      releaseFetch();
      await settleUntilIdle(poller);
      assert.equal(scheduledTimers, 2, 'a superseded tick must not re-arm its chain');
      assert.deepEqual(staleStatuses, [], 'a superseded tick must not deliver into a stopped callback');
      jitter.length = 0;

      // Only the live chain fires; a duplicate would have been due 400 ms later
      mock.timers.tick(800);
      await settleUntilIdle(poller);
      assert.equal(calls, 2);
      assert.deepEqual(liveStatuses, [200]);
      mock.timers.tick(400);
      await settleUntilIdle(poller);
      assert.equal(calls, 2, 'no duplicate chain may poll in parallel');
      assert.deepEqual(liveStatuses, [200]);

      // The surviving chain keeps polling exactly once per interval
      mock.timers.tick(1000);
      await settleUntilIdle(poller);
      assert.equal(calls, 3);
      assert.deepEqual(liveStatuses, [200, 200]);
      assert.equal(scheduledTimers, 4);

      // stop() alone during an in-flight tick is final: the stale tick neither re-arms nor delivers
      releaseFetch = null;
      holdNextFetch = true;
      mock.timers.tick(1000);
      await settleUntil(() => typeof releaseFetch === 'function');
      assert.equal(calls, 4, 'the tick that was already firing entered fetch before stop()');
      assert.equal(poller.inFlight, true);
      poller.stop();
      releaseFetch();
      await settleUntilIdle(poller);
      assert.equal(scheduledTimers, 4, 'a stopped loop must not be re-armed by its last in-flight tick');
      assert.deepEqual(liveStatuses, [200, 200]);
      mock.timers.tick(10_000);
      await settleUntilIdle(poller);
      assert.equal(calls, 4, 'a stopped loop must not poll again');
    } finally {
      mock.timers.reset();
    }
  });
});
