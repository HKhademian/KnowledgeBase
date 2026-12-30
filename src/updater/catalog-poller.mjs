import { performance } from 'node:perf_hooks';
import {
  POLLER_OFFLINE_TIMEOUT_MS,
  resolveAuth,
  tlsOptions,
} from '../core/constants.mjs';
import {
  buildOriginPinnedHeaders,
  extractOrigin,
  KbSsrfGuard,
  SsrfError,
} from '../security/ssrf-guard.mjs';

export const CATALOG_HEADS_PATH = '/v1/catalog/heads';
const DEFAULT_POLL_INTERVAL_MS = 60_000;
const HARD_OFFLINE_DEADLINE_MS = 2500;
const DEADLINE_TIMER_CUSHION_MS = 50;

export class CatalogPollerError extends Error {
  constructor(message, { code = 'KB_CATALOG_POLLER_ERROR', cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'CatalogPollerError';
    this.code = code;
  }
}

function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function assertNoPrototypeKeys(value, pointer = '$') {
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertNoPrototypeKeys(value[i], `${pointer}[${i}]`);
    }
    return;
  }
  if (typeof value === 'object' && value !== null) {
    if (Object.prototype.hasOwnProperty.call(value, '__proto__')) {
      throw new CatalogPollerError(`Prohibited '__proto__' property at ${pointer}`, {
        code: 'KB_POLLER_PROTOTYPE_KEY',
      });
    }
    for (const key of Object.keys(value)) {
      assertNoPrototypeKeys(value[key], `${pointer}.${key}`);
    }
  }
}

export function computeJitteredInterval(baseMs, randomFn = Math.random) {
  if (typeof baseMs !== 'number' || !Number.isFinite(baseMs) || baseMs <= 0) {
    throw new RangeError('baseMs must be a positive finite number');
  }
  if (typeof randomFn !== 'function') {
    throw new TypeError('randomFn must be a function returning a number in [0, 1]');
  }

  const r = randomFn();
  if (typeof r !== 'number' || !Number.isFinite(r) || r < 0 || r > 1) {
    throw new RangeError('randomFn() must return a finite number in [0, 1]');
  }

  const minMs = baseMs * 0.8;
  const maxMs = baseMs * 1.2;
  const sampled = minMs + (maxMs - minMs) * r;
  return Math.min(maxMs, Math.max(minMs, sampled));
}

function resolveCatalogHeadsUrl(opts) {
  const raw = opts.url ?? opts.endpointUrl ?? opts.baseUrl;
  if (typeof raw !== 'string' || raw.trim().length === 0 || /[\0\r\n]/.test(raw)) {
    throw new CatalogPollerError(
      'Catalog poller requires a valid url, endpointUrl, or baseUrl string',
      { code: 'KB_POLLER_INVALID_URL' }
    );
  }

  // Validate scheme, userinfo prohibition, and concrete origin upfront
  extractOrigin(raw);
  const parsed = new URL(raw);

  if (parsed.pathname.endsWith(CATALOG_HEADS_PATH)) {
    return parsed.toString();
  }

  const basePath = parsed.pathname.replace(/\/+$/, '');
  parsed.pathname = `${basePath}${CATALOG_HEADS_PATH}`;
  return parsed.toString();
}

function parseHeadsResponseText(rawText) {
  const trimmed = rawText.trim();
  if (trimmed.length === 0) {
    return [];
  }

  const parseSafeJson = (str) =>
    JSON.parse(str, (key, val) => {
      if (key === '__proto__') {
        throw new CatalogPollerError("Prohibited '__proto__' key in catalog heads response", {
          code: 'KB_POLLER_PROTOTYPE_KEY',
        });
      }
      return val;
    });

  // Try single JSON payload ({ heads: [...] } or [...]) first
  try {
    const parsed = parseSafeJson(trimmed);
    assertNoPrototypeKeys(parsed);
    if (Array.isArray(parsed)) {
      for (let i = 0; i < parsed.length; i += 1) {
        if (!isPlainObject(parsed[i])) {
          throw new CatalogPollerError(`Catalog head at index ${i} must be a plain object`, {
            code: 'KB_POLLER_INVALID_PAYLOAD',
          });
        }
      }
      return parsed;
    }
    if (isPlainObject(parsed) && Array.isArray(parsed.heads)) {
      for (let i = 0; i < parsed.heads.length; i += 1) {
        if (!isPlainObject(parsed.heads[i])) {
          throw new CatalogPollerError(`Catalog head at index ${i} must be a plain object`, {
            code: 'KB_POLLER_INVALID_PAYLOAD',
          });
        }
      }
      return parsed.heads;
    }
    if (isPlainObject(parsed)) {
      // Single JSONL line object
      return [parsed];
    }
  } catch (err) {
    if (err instanceof CatalogPollerError) {
      throw err;
    }
    // Fall through to multi-line JSONL attempt
  }

  const lines = trimmed.split('\n');
  const records = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (!line) continue;
    const rec = parseSafeJson(line);
    if (!isPlainObject(rec)) {
      throw new CatalogPollerError(`JSONL catalog head at line ${i + 1} must be an object`, {
        code: 'KB_POLLER_INVALID_PAYLOAD',
      });
    }
    assertNoPrototypeKeys(rec);
    records.push(rec);
  }
  return records;
}

function readHeaderValue(headers, headerName) {
  if (!headers) return null;
  if (typeof headers.get === 'function') {
    return headers.get(headerName);
  }
  const lower = headerName.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower && v !== undefined && v !== null) {
      return String(v);
    }
  }
  return null;
}

function isOfflineDnsSsrfError(err) {
  return (
    err instanceof SsrfError &&
    (err.code === 'KB_SSRF_DNS_FAILED' || err.code === 'KB_SSRF_DNS_EMPTY')
  );
}

function serializeHeadsSnapshot(headsList) {
  if (!Array.isArray(headsList)) {
    throw new CatalogPollerError('Heads snapshot must be an array of plain objects', {
      code: 'KB_POLLER_INVALID_PAYLOAD',
    });
  }
  for (let i = 0; i < headsList.length; i += 1) {
    if (!isPlainObject(headsList[i])) {
      throw new CatalogPollerError(`Head entry at index ${i} must be a plain object`, {
        code: 'KB_POLLER_INVALID_PAYLOAD',
      });
    }
    assertNoPrototypeKeys(headsList[i], `$[${i}]`);
  }
  return JSON.stringify(headsList);
}

function runWithHardDeadline(workFn, budgetMs, controller) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timeoutErr = new CatalogPollerError(
      `Catalog heads poll timed out after ${budgetMs} ms`,
      { code: 'KB_POLLER_TIMEOUT' }
    );

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try {
        controller.abort(timeoutErr);
      } catch {
        // Ignore abort errors
      }
      reject(timeoutErr);
    }, budgetMs);

    Promise.resolve()
      .then(() => workFn())
      .then(
        (val) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve(val);
        },
        (err) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          reject(err);
        }
      );
  });
}

export function createCatalogPoller(opts = {}) {
  const headsUrl = resolveCatalogHeadsUrl(opts);
  const pinnedOrigin = extractOrigin(headsUrl);

  const maxAllowedTimeout = Math.min(POLLER_OFFLINE_TIMEOUT_MS, HARD_OFFLINE_DEADLINE_MS);
  const requestedTimeout =
    opts.timeoutMs !== undefined && opts.timeoutMs !== null
      ? opts.timeoutMs
      : maxAllowedTimeout;

  if (typeof requestedTimeout !== 'number' || !Number.isFinite(requestedTimeout) || requestedTimeout <= 0) {
    throw new RangeError('timeoutMs must be a positive finite number');
  }

  const effectiveTimeoutMs = Math.min(requestedTimeout, maxAllowedTimeout);
  const intervalMs = opts.intervalMs ?? DEFAULT_POLL_INTERVAL_MS;
  if (typeof intervalMs !== 'number' || !Number.isFinite(intervalMs) || intervalMs <= 0) {
    throw new RangeError('intervalMs must be a positive finite number');
  }

  const randomFn = opts.randomFn ?? Math.random;
  const resolvedTls = opts.tls
    ? tlsOptions(opts.tls)
    : opts.caFile
      ? tlsOptions({ caFile: opts.caFile, env: opts.env })
      : tlsOptions({ env: opts.env });

  const isOwnedGuard = !(opts.ssrfGuard instanceof KbSsrfGuard);
  let lastPinned304Response = null;
  const ssrfGuard = isOwnedGuard
    ? new KbSsrfGuard({
        allowHttp: opts.allowHttp === true,
        allowlist: opts.allowlist ?? [pinnedOrigin],
        maxRedirects: 0,
        lookup: opts.lookup,
        fetch: opts.fetch,
        tls: resolvedTls,
      })
    : opts.ssrfGuard;

  if (isOwnedGuard) {
    const basePinnedFetch = ssrfGuard._pinnedNodeFetch.bind(ssrfGuard);
    ssrfGuard._pinnedNodeFetch = async (...args) => {
      const resp = await basePinnedFetch(...args);
      if (resp && resp.status === 304) {
        lastPinned304Response = resp;
      }
      return resp;
    };
  }

  const staticLocalHeadsJson =
    opts.localHeads !== undefined ? serializeHeadsSnapshot(opts.localHeads) : '[]';
  const getLocalHeadsFn = typeof opts.getLocalHeads === 'function' ? opts.getLocalHeads : null;

  // Immutable serialized JSON cache per SPEC §2.2
  let cachedHeadsJson =
    opts.initialCachedHeads !== undefined
      ? serializeHeadsSnapshot(opts.initialCachedHeads)
      : null;
  let cachedEtag =
    typeof opts.initialEtag === 'string' && opts.initialEtag.length > 0
      ? opts.initialEtag
      : null;

  let breakerOpen = false;
  let inFlightPromise = null;
  let loopActive = false;
  let loopTimer = null;
  // Background-loop bookkeeping (see scheduleNextTick / start / stop / resetAuthBreaker):
  // - loopGeneration is bumped on every start(), stop(), and breaker-resume. A tick that was
  //   already awaiting an in-flight poll() when the loop was stopped/restarted belongs to a
  //   dead generation and must never reschedule, or two timer chains would poll in parallel.
  // - loopSuspendedByBreaker means the owner wants the loop running but a tripped 401 breaker
  //   halted it; resetAuthBreaker() resumes it with the persisted lastOnResult callback.
  let loopGeneration = 0;
  let loopSuspendedByBreaker = false;
  let lastOnResult = null;

  async function resolveLocalHeadsSnapshot(remainingBudgetMs, controller) {
    if (!getLocalHeadsFn) {
      return JSON.parse(staticLocalHeadsJson);
    }
    try {
      const loaded = await runWithHardDeadline(
        () => getLocalHeadsFn(),
        Math.max(1, remainingBudgetMs),
        controller
      );
      return JSON.parse(serializeHeadsSnapshot(loaded));
    } catch {
      return JSON.parse(staticLocalHeadsJson);
    }
  }

  async function buildFallbackResult({ status, startedAt, controller }) {
    if (cachedHeadsJson !== null) {
      return {
        heads: JSON.parse(cachedHeadsJson),
        source: 'cache',
        status,
        etag: cachedEtag,
        breakerOpen,
        fallbackUsed: true,
      };
    }

    const elapsed = performance.now() - startedAt;
    const remaining = Math.max(1, effectiveTimeoutMs - elapsed - 10);
    const localHeads = await resolveLocalHeadsSnapshot(remaining, controller);
    return {
      heads: localHeads,
      source: 'local',
      status,
      etag: null,
      breakerOpen,
      fallbackUsed: true,
    };
  }

  async function executeSinglePoll(pollOpts = {}) {
    const startedAt = performance.now();
    const controller = new AbortController();

    if (breakerOpen) {
      return buildFallbackResult({
        status: 401,
        startedAt,
        controller,
      });
    }

    const computeRemainingNetworkBudget = () => {
      const elapsed = performance.now() - startedAt;
      const safetyCushion =
        effectiveTimeoutMs >= HARD_OFFLINE_DEADLINE_MS ? DEADLINE_TIMER_CUSHION_MS : 0;
      return Math.max(1, Math.floor(effectiveTimeoutMs - elapsed - safetyCushion));
    };

    try {
      const rawHeaders = {
        Accept: 'application/json, application/jsonl;q=0.9',
      };

      if (cachedEtag !== null && cachedHeadsJson !== null) {
        rawHeaders['If-None-Match'] = cachedEtag;
      }

      const authRef = pollOpts.authRef ?? opts.authRef;
      if (authRef !== undefined && authRef !== null) {
        const authResult = await runWithHardDeadline(
          () =>
            resolveAuth(authRef, {
              resolveAuth: pollOpts.resolveAuth ?? opts.resolveAuth,
            }),
          computeRemainingNetworkBudget(),
          controller
        );
        if (authResult.ok && typeof authResult.token === 'string' && authResult.token.length > 0) {
          if (/[\0\r\n]/.test(authResult.token)) {
            throw new CatalogPollerError('Resolved auth token contains illegal control characters', {
              code: 'KB_POLLER_INVALID_AUTH_TOKEN',
            });
          }
          rawHeaders.Authorization = `Bearer ${authResult.token}`;
        }
      }

      const pinnedHeaders = buildOriginPinnedHeaders(pinnedOrigin, headsUrl, rawHeaders);
      const sentConditionalGet = Boolean(pinnedHeaders['If-None-Match']);
      const underlyingFetch = pollOpts.fetch ?? opts.fetch ?? ssrfGuard.fetchImpl ?? null;
      let captured304Response = null;
      lastPinned304Response = null;

      const fetchCtx = underlyingFetch
        ? {
            fetch: async (targetUrl, reqInit) => {
              const r = await underlyingFetch(targetUrl, reqInit);
              if (r && r.status === 304) {
                captured304Response = r;
              }
              return r;
            },
          }
        : {};

      const response = await runWithHardDeadline(
        async () => {
          let resp;
          try {
            resp = await ssrfGuard.safeFetch(
              headsUrl,
              {
                method: 'GET',
                headers: pinnedHeaders,
                redirect: 'manual',
                signal: controller.signal,
              },
              fetchCtx
            );
          } catch (err) {
            const candidate304 = captured304Response ?? lastPinned304Response;
            const is304Trap =
              sentConditionalGet &&
              err instanceof SsrfError &&
              err.code === 'KB_SSRF_REDIRECT_BLOCKED' &&
              (candidate304 !== null || /\(status 304\)/.test(err.message));

            if (!is304Trap) {
              throw err;
            }
            if (candidate304 && readHeaderValue(candidate304.headers, 'location') !== null) {
              throw err;
            }
            resp =
              candidate304 ??
              new Response(null, {
                status: 304,
                headers: cachedEtag ? { etag: cachedEtag } : {},
              });
          }

          const status = resp?.status ?? 0;
          if (status === 304 || status === 401 || status >= 500) {
            return { status, headers: resp?.headers, bodyText: '' };
          }
          const bodyText = typeof resp?.text === 'function' ? await resp.text() : '';
          return { status, headers: resp?.headers, bodyText };
        },
        computeRemainingNetworkBudget(),
        controller
      );

      const { status, headers: respHeaders, bodyText } = response;

      // First-401 circuit breaker trips immediately and halts subsequent network polls
      if (status === 401) {
        breakerOpen = true;
        return buildFallbackResult({
          status: 401,
          startedAt,
          controller,
        });
      }

      if (status === 304 && cachedHeadsJson !== null) {
        const updatedEtag = readHeaderValue(respHeaders, 'etag');
        if (updatedEtag) {
          cachedEtag = updatedEtag;
        }
        return {
          heads: JSON.parse(cachedHeadsJson),
          source: 'cache',
          status: 304,
          etag: cachedEtag,
          breakerOpen: false,
          fallbackUsed: false,
        };
      }

      if (status >= 200 && status < 300) {
        const parsedHeads = parseHeadsResponseText(bodyText);
        const serialized = serializeHeadsSnapshot(parsedHeads);
        cachedHeadsJson = serialized;
        const respEtag = readHeaderValue(respHeaders, 'etag');
        if (respEtag) {
          cachedEtag = respEtag;
        }
        return {
          heads: JSON.parse(serialized),
          source: 'remote',
          status,
          etag: cachedEtag,
          breakerOpen: false,
          fallbackUsed: false,
        };
      }

      // 5xx or unexpected non-2xx HTTP status falls back cleanly
      return buildFallbackResult({
        status,
        startedAt,
        controller,
      });
    } catch (err) {
      // Fail closed on genuine SSRF/redirect/origin/userinfo/prototype violations
      if (err instanceof SsrfError && !isOfflineDnsSsrfError(err)) {
        throw err;
      }
      if (
        err instanceof CatalogPollerError &&
        (err.code === 'KB_POLLER_PROTOTYPE_KEY' || err.code === 'KB_POLLER_INVALID_AUTH_TOKEN')
      ) {
        throw err;
      }

      // Offline, DNS unreachable, timeout, connection refused/reset, or malformed upstream body
      return buildFallbackResult({
        status: 0,
        startedAt,
        controller,
      });
    }
  }

  function clonePollResult(result) {
    return {
      ...result,
      heads: JSON.parse(JSON.stringify(result.heads)),
    };
  }

  function poll(pollOpts = {}) {
    if (inFlightPromise === null) {
      inFlightPromise = executeSinglePoll(pollOpts).finally(() => {
        inFlightPromise = null;
      });
    }
    return inFlightPromise.then(clonePollResult);
  }

  function resetAuthBreaker() {
    breakerOpen = false;
    if (loopSuspendedByBreaker) {
      // Resume the loop the breaker halted so callers do not need stop() + start() first
      loopSuspendedByBreaker = false;
      loopGeneration += 1;
      scheduleNextTick(lastOnResult);
    }
  }

  function scheduleNextTick(onResult) {
    if (!loopActive) return;
    if (breakerOpen) {
      // The breaker owns the network: park the loop until resetAuthBreaker()
      loopSuspendedByBreaker = true;
      return;
    }
    const delayMs = computeJitteredInterval(intervalMs, randomFn);
    const myGen = loopGeneration;
    loopTimer = setTimeout(async () => {
      loopTimer = null;
      // A stop()/start() that happened since this timer was armed owns the loop now
      if (!loopActive || myGen !== loopGeneration) return;
      try {
        const res = await poll();
        // Results from a superseded generation are not delivered to a stopped loop's callback
        if (myGen === loopGeneration && typeof onResult === 'function') {
          onResult(res);
        }
      } catch {
        // Keep background poller resilient across transient failures
      }
      // If stop()/start() ran while poll() was in flight this chain is stale; rescheduling it
      // here would leave two timer chains polling in parallel forever.
      if (myGen !== loopGeneration) return;
      scheduleNextTick(onResult);
    }, delayMs);
    loopTimer.unref?.();
  }

  function start(onResult) {
    if (loopActive) return;
    loopActive = true;
    loopGeneration += 1;
    lastOnResult = typeof onResult === 'function' ? onResult : null;
    scheduleNextTick(lastOnResult);
  }

  function stop() {
    loopActive = false;
    loopSuspendedByBreaker = false;
    loopGeneration += 1;
    if (loopTimer !== null) {
      clearTimeout(loopTimer);
      loopTimer = null;
    }
  }

  return Object.freeze({
    url: headsUrl,
    origin: pinnedOrigin,
    timeoutMs: effectiveTimeoutMs,
    intervalMs,
    poll,
    resetAuthBreaker,
    start,
    stop,
    get breakerOpen() {
      return breakerOpen;
    },
    get etag() {
      return cachedEtag;
    },
    get inFlight() {
      return inFlightPromise !== null;
    },
  });
}
