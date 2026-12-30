import { DISCOVERY_MAX_DEPTH, DISCOVERY_MAX_REPOS } from '../core/constants.mjs';
import { parseJsonl } from '../core/jsonl.mjs';
import { assertValidSchema } from '../core/schemas.mjs';
import { compareTrust, effectiveTrust, normalizeTrust, trustRank } from './trust.mjs';

const RANK_TO_TRUST = Object.freeze(['local', 'personal', 'project', 'team', 'official']);

const ALLOWED_PROTOCOLS = new Set(['https:', 'ssh:', 'file:']);
const ENCODED_TRAVERSAL_RE = /%00|%2f|%5c|(?:^|\/)(?:\.|%2e){1,2}(?:\/|$)/i;
const HOSTNAME_RE =
  /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*|\[[0-9a-f:]+\])$/i;

export class DiscoveryError extends Error {
  constructor(message, { code = 'KB_DISCOVERY_ERROR', reasonCode = 'discovery_error', cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'DiscoveryError';
    this.code = code;
    this.reasonCode = reasonCode;
  }
}

function compareCodeUnits(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function cleanRepoPathSegments(rawPath, rawUri) {
  if (typeof rawPath !== 'string' || rawPath.length === 0) {
    throw new DiscoveryError(`Repository URI is missing a repository path: '${rawUri}'`, {
      code: 'KB_INVALID_REPO_URI',
      reasonCode: 'invalid_uri',
    });
  }
  if (rawPath.includes('\\') || rawPath.includes('?') || rawPath.includes('#')) {
    throw new DiscoveryError(`Repository URI path contains prohibited characters: '${rawUri}'`, {
      code: 'KB_INVALID_REPO_URI',
      reasonCode: 'invalid_uri',
    });
  }
  if (ENCODED_TRAVERSAL_RE.test(rawPath)) {
    throw new DiscoveryError(`Repository URI contains path traversal segments: '${rawUri}'`, {
      code: 'KB_URI_PATH_TRAVERSAL',
      reasonCode: 'invalid_uri',
    });
  }

  let trimmed = rawPath.replace(/\/+$/, '');
  if (
    trimmed.length > 4 &&
    trimmed.toLowerCase().endsWith('.git') &&
    !trimmed.toLowerCase().endsWith('/.git')
  ) {
    trimmed = trimmed.slice(0, -4);
  }

  const withoutLeadingSlash = trimmed.startsWith('/') ? trimmed.slice(1) : trimmed;
  if (withoutLeadingSlash.length === 0) {
    throw new DiscoveryError(`Repository URI path resolves to empty root: '${rawUri}'`, {
      code: 'KB_INVALID_REPO_URI',
      reasonCode: 'invalid_uri',
    });
  }

  const segments = withoutLeadingSlash.split('/');
  for (const seg of segments) {
    if (seg.length === 0) {
      throw new DiscoveryError(`Repository URI contains empty '//' path segment: '${rawUri}'`, {
        code: 'KB_INVALID_REPO_URI',
        reasonCode: 'invalid_uri',
      });
    }
    if (seg === '.' || seg === '..' || seg.startsWith('-')) {
      throw new DiscoveryError(`Repository URI contains unsafe path segment '${seg}': '${rawUri}'`, {
        code: 'KB_URI_PATH_TRAVERSAL',
        reasonCode: 'invalid_uri',
      });
    }
    if (seg.toLowerCase() === '.git') {
      throw new DiscoveryError(`Repository URI contains prohibited '.git' path segment: '${rawUri}'`, {
        code: 'KB_INVALID_REPO_URI',
        reasonCode: 'invalid_uri',
      });
    }
  }

  return segments;
}

export function canonicalizeRepoUri(rawUri) {
  if (typeof rawUri !== 'string') {
    throw new DiscoveryError('Repository URI must be a string', {
      code: 'KB_INVALID_REPO_URI',
      reasonCode: 'invalid_uri',
    });
  }

  if (rawUri.includes('\0') || rawUri.includes('\r') || rawUri.includes('\n')) {
    throw new DiscoveryError('Repository URI must not contain control characters or null bytes', {
      code: 'KB_INVALID_REPO_URI',
      reasonCode: 'invalid_uri',
    });
  }

  const trimmed = rawUri.trim();
  if (trimmed.length === 0 || /\s/.test(trimmed)) {
    throw new DiscoveryError('Repository URI must be a non-empty string without whitespace', {
      code: 'KB_INVALID_REPO_URI',
      reasonCode: 'invalid_uri',
    });
  }

  if (trimmed.startsWith('-')) {
    throw new DiscoveryError(`Flag-like repository URI is prohibited: '${trimmed}'`, {
      code: 'KB_INVALID_REPO_URI',
      reasonCode: 'invalid_uri',
    });
  }

  if (/^ext::/i.test(trimmed)) {
    throw new DiscoveryError('Git ext:: transport scheme is strictly prohibited', {
      code: 'KB_URI_SCHEME_REJECTED',
      reasonCode: 'invalid_scheme',
    });
  }

  // Case 1: Explicit scheme:// URL
  const schemeMatch = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/(.*)$/.exec(trimmed);
  if (schemeMatch) {
    const schemeLower = `${schemeMatch[1].toLowerCase()}:`;
    const afterScheme = schemeMatch[2];

    if (!ALLOWED_PROTOCOLS.has(schemeLower)) {
      throw new DiscoveryError(`Unsupported or insecure repository URI scheme '${schemeLower}'`, {
        code: 'KB_URI_SCHEME_REJECTED',
        reasonCode: 'invalid_scheme',
      });
    }

    const slashIdx = afterScheme.search(/[/?#]/);
    const rawAuthority = slashIdx === -1 ? afterScheme : afterScheme.slice(0, slashIdx);
    const rawPathPart = slashIdx === -1 ? '' : afterScheme.slice(slashIdx);

    const atIdx = rawAuthority.indexOf('@');
    if (schemeLower === 'https:' || schemeLower === 'file:') {
      if (atIdx !== -1) {
        throw new DiscoveryError('URL userinfo credentials in repository URI are prohibited', {
          code: 'KB_URI_USERINFO_REJECTED',
          reasonCode: 'userinfo_rejected',
        });
      }
    } else if (schemeLower === 'ssh:' && atIdx !== -1) {
      const rawUserInfo = rawAuthority.slice(0, atIdx);
      if (rawUserInfo !== 'git' || rawAuthority.indexOf('@', atIdx + 1) !== -1) {
        throw new DiscoveryError(
          'SSH repository URI must not include password or non-git userinfo credentials',
          {
            code: 'KB_URI_USERINFO_REJECTED',
            reasonCode: 'userinfo_rejected',
          }
        );
      }
    }

    // Check raw path before WHATWG URL collapses ./.. segments
    if (rawPathPart.includes('?') || rawPathPart.includes('#')) {
      throw new DiscoveryError('Repository URI must not include query string or fragment', {
        code: 'KB_INVALID_REPO_URI',
        reasonCode: 'invalid_uri',
      });
    }

    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch (err) {
      throw new DiscoveryError(`Malformed repository URI '${trimmed}': ${err.message}`, {
        code: 'KB_INVALID_REPO_URI',
        reasonCode: 'invalid_uri',
        cause: err,
      });
    }

    if (parsed.search || parsed.hash) {
      throw new DiscoveryError('Repository URI must not include query string or fragment', {
        code: 'KB_INVALID_REPO_URI',
        reasonCode: 'invalid_uri',
      });
    }

    if (schemeLower === 'file:') {
      const fileHost = parsed.hostname.toLowerCase();
      if (fileHost !== '' && fileHost !== 'localhost') {
        throw new DiscoveryError(`Remote host '${fileHost}' in file:// URI is prohibited`, {
          code: 'KB_INVALID_REPO_URI',
          reasonCode: 'invalid_uri',
        });
      }
      if (!rawPathPart.startsWith('/')) {
        throw new DiscoveryError(`file:// URI must specify an absolute path: '${trimmed}'`, {
          code: 'KB_INVALID_REPO_URI',
          reasonCode: 'invalid_uri',
        });
      }
      const segments = cleanRepoPathSegments(rawPathPart, trimmed);
      return `file:///${segments.join('/')}`;
    }

    const host = parsed.hostname.toLowerCase();
    if (!host || !HOSTNAME_RE.test(host)) {
      throw new DiscoveryError(`Invalid repository host in URI '${trimmed}'`, {
        code: 'KB_INVALID_REPO_URI',
        reasonCode: 'invalid_uri',
      });
    }

    // Explicit port extraction from rawAuthority so default ports (:443, :22) are stripped
    const hostPort = atIdx === -1 ? rawAuthority : rawAuthority.slice(atIdx + 1);
    let explicitPort = '';
    if (hostPort.startsWith('[')) {
      const closeBracket = hostPort.indexOf(']');
      if (closeBracket === -1) {
        throw new DiscoveryError(`Malformed IPv6 host in URI '${trimmed}'`, {
          code: 'KB_INVALID_REPO_URI',
          reasonCode: 'invalid_uri',
        });
      }
      const portSuffix = hostPort.slice(closeBracket + 1);
      if (portSuffix.startsWith(':')) {
        explicitPort = portSuffix.slice(1);
      } else if (portSuffix.length > 0) {
        throw new DiscoveryError(`Invalid authority in URI '${trimmed}'`, {
          code: 'KB_INVALID_REPO_URI',
          reasonCode: 'invalid_uri',
        });
      }
    } else {
      const colonIdx = hostPort.indexOf(':');
      if (colonIdx !== -1) {
        explicitPort = hostPort.slice(colonIdx + 1);
      }
    }

    if (explicitPort !== '') {
      if (!/^\d+$/.test(explicitPort)) {
        throw new DiscoveryError(`Invalid port '${explicitPort}' in URI '${trimmed}'`, {
          code: 'KB_INVALID_REPO_URI',
          reasonCode: 'invalid_uri',
        });
      }
      const portNum = Number(explicitPort);
      if (portNum < 1 || portNum > 65535) {
        throw new DiscoveryError(`Out-of-range port '${explicitPort}' in URI '${trimmed}'`, {
          code: 'KB_INVALID_REPO_URI',
          reasonCode: 'invalid_uri',
        });
      }
      explicitPort = String(portNum);
    }

    const segments = cleanRepoPathSegments(rawPathPart, trimmed);
    const cleanPath = `/${segments.join('/')}`;

    if (schemeLower === 'https:') {
      const portPart = explicitPort === '' || explicitPort === '443' ? '' : `:${explicitPort}`;
      return `https://${host}${portPart}${cleanPath}`;
    }

    // schemeLower === 'ssh:'
    if (explicitPort === '' || explicitPort === '22') {
      return `https://${host}${cleanPath}`;
    }
    return `ssh://${host}:${explicitPort}${cleanPath}`;
  }

  // Case 2: SCP-style SSH syntax (git@host:org/repo.git) or invalid non-:// scheme
  const firstColon = trimmed.indexOf(':');
  const firstAt = trimmed.indexOf('@');

  if (firstColon === -1) {
    throw new DiscoveryError(`Repository URI must include a valid scheme or git@host:path: '${trimmed}'`, {
      code: 'KB_INVALID_REPO_URI',
      reasonCode: 'invalid_uri',
    });
  }

  if (firstAt === -1 || firstColon < firstAt) {
    // Check if user wrote user:pass@host:path (colon in userinfo before @!)
    if (firstAt !== -1 && firstColon < firstAt && !trimmed.slice(0, firstColon).includes('/')) {
      const beforeAt = trimmed.slice(0, firstAt);
      const afterAt = trimmed.slice(firstAt + 1);
      if (beforeAt.includes(':') && afterAt.includes(':')) {
        throw new DiscoveryError('Userinfo password in SCP repository URI is prohibited', {
          code: 'KB_URI_USERINFO_REJECTED',
          reasonCode: 'userinfo_rejected',
        });
      }
    }
    throw new DiscoveryError(`Unsupported repository URI scheme '${trimmed.slice(0, firstColon)}:'`, {
      code: 'KB_URI_SCHEME_REJECTED',
      reasonCode: 'invalid_scheme',
    });
  }

  const scpUser = trimmed.slice(0, firstAt);
  if (scpUser !== 'git') {
    throw new DiscoveryError(`SCP repository URI only permits 'git@' user, rejected '${scpUser}@'`, {
      code: 'KB_URI_USERINFO_REJECTED',
      reasonCode: 'userinfo_rejected',
    });
  }

  const afterAt = trimmed.slice(firstAt + 1);
  let rawHost;
  let rawScpPath;
  if (afterAt.startsWith('[')) {
    const bracketColon = afterAt.indexOf(']:');
    if (bracketColon === -1) {
      throw new DiscoveryError(`Malformed IPv6 SCP repository URI '${trimmed}'`, {
        code: 'KB_INVALID_REPO_URI',
        reasonCode: 'invalid_uri',
      });
    }
    rawHost = afterAt.slice(0, bracketColon + 1);
    rawScpPath = afterAt.slice(bracketColon + 2);
  } else {
    const hostColon = afterAt.indexOf(':');
    if (hostColon === -1) {
      throw new DiscoveryError(`Malformed SCP repository URI '${trimmed}'`, {
        code: 'KB_INVALID_REPO_URI',
        reasonCode: 'invalid_uri',
      });
    }
    rawHost = afterAt.slice(0, hostColon);
    rawScpPath = afterAt.slice(hostColon + 1);
  }

  const lowerHost = rawHost.toLowerCase();
  if (!lowerHost || !HOSTNAME_RE.test(lowerHost)) {
    throw new DiscoveryError(`Invalid host '${rawHost}' in SCP repository URI '${trimmed}'`, {
      code: 'KB_INVALID_REPO_URI',
      reasonCode: 'invalid_uri',
    });
  }
  if (rawScpPath.startsWith('/') || rawScpPath.startsWith('~')) {
    // Allow single leading slash in git@host:/org/repo.git only if not //, reject ~
    if (rawScpPath.startsWith('~') || rawScpPath.startsWith('//')) {
      throw new DiscoveryError(`Prohibited SCP path '${rawScpPath}' in URI '${trimmed}'`, {
        code: 'KB_INVALID_REPO_URI',
        reasonCode: 'invalid_uri',
      });
    }
  }

  const segments = cleanRepoPathSegments(rawScpPath, trimmed);
  return `https://${lowerHost}/${segments.join('/')}`;
}

function clampMaxDepth(requestedMaxDepth) {
  if (requestedMaxDepth === undefined || requestedMaxDepth === null) {
    return Math.min(DISCOVERY_MAX_DEPTH, 3);
  }
  if (typeof requestedMaxDepth !== 'number' || !Number.isInteger(requestedMaxDepth) || requestedMaxDepth < 0) {
    throw new RangeError(`maxDepth must be a non-negative integer (received ${String(requestedMaxDepth)})`);
  }
  return Math.min(requestedMaxDepth, DISCOVERY_MAX_DEPTH, 3);
}

function clampMaxRepos(requestedMaxRepos) {
  if (requestedMaxRepos === undefined || requestedMaxRepos === null) {
    return Math.min(DISCOVERY_MAX_REPOS, 32);
  }
  if (typeof requestedMaxRepos !== 'number' || !Number.isInteger(requestedMaxRepos) || requestedMaxRepos < 0) {
    throw new RangeError(`maxRepos must be a non-negative integer (received ${String(requestedMaxRepos)})`);
  }
  return Math.min(requestedMaxRepos, DISCOVERY_MAX_REPOS, 32);
}

function compareQueueStates(a, b) {
  if (a.depth !== b.depth) {
    return a.depth - b.depth;
  }
  if (a.trustRank !== b.trustRank) {
    return b.trustRank - a.trustRank;
  }
  return compareCodeUnits(a.canonicalUri, b.canonicalUri);
}

function enqueuePriority(queue, item) {
  queue.push(item);
  queue.sort(compareQueueStates);
}

function canImproveAtDepth(record, depth, candidateRank) {
  for (let d = 0; d <= depth; d += 1) {
    if (record.bestTrustByDepth[d] >= candidateRank) {
      return false;
    }
  }
  return true;
}

async function invokeLoadEdgesWithLimits(loadEdges, nodeView, { timeoutMs, maxBytes }) {
  if (typeof loadEdges !== 'function') {
    return [];
  }

  const controller = new AbortController();
  let timerId = null;

  let rawResult;
  try {
    const loadPromise = Promise.resolve().then(() => loadEdges(nodeView, { signal: controller.signal }));
    if (timeoutMs !== undefined && timeoutMs !== null) {
      if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
        throw new RangeError(`timeoutMs must be a positive number (received ${String(timeoutMs)})`);
      }
      const timeoutPromise = new Promise((_, reject) => {
        timerId = setTimeout(() => {
          controller.abort();
          reject(
            new DiscoveryError(
              `Per-source edge discovery timed out after ${timeoutMs} ms for '${nodeView.canonicalUri}'`,
              {
                code: 'KB_DISCOVERY_TIMEOUT',
                reasonCode: 'timeout',
              }
            )
          );
        }, timeoutMs);
      });
      rawResult = await Promise.race([loadPromise, timeoutPromise]);
    } else {
      rawResult = await loadPromise;
    }
  } finally {
    if (timerId !== null) {
      clearTimeout(timerId);
    }
  }

  if (rawResult === undefined || rawResult === null) {
    return [];
  }

  if (maxBytes !== undefined && maxBytes !== null) {
    if (typeof maxBytes !== 'number' || !Number.isInteger(maxBytes) || maxBytes < 0) {
      throw new RangeError(`maxBytes must be a non-negative integer (received ${String(maxBytes)})`);
    }
  }

  if (typeof rawResult === 'string' || rawResult instanceof Uint8Array) {
    const byteLength =
      typeof rawResult === 'string' ? Buffer.byteLength(rawResult, 'utf8') : rawResult.byteLength;
    if (maxBytes !== undefined && maxBytes !== null && byteLength > maxBytes) {
      throw new DiscoveryError(
        `Source '${nodeView.canonicalUri}' repos payload (${byteLength} bytes) exceeds maxBytes (${maxBytes})`,
        {
          code: 'KB_DISCOVERY_MAX_BYTES',
          reasonCode: 'max_bytes_exceeded',
        }
      );
    }
    return parseJsonl(rawResult, { schema: 'repoEdge' });
  }

  if (Array.isArray(rawResult)) {
    if (maxBytes !== undefined && maxBytes !== null) {
      const byteLength = Buffer.byteLength(JSON.stringify(rawResult), 'utf8');
      if (byteLength > maxBytes) {
        throw new DiscoveryError(
          `Source '${nodeView.canonicalUri}' edges payload (${byteLength} bytes) exceeds maxBytes (${maxBytes})`,
          {
            code: 'KB_DISCOVERY_MAX_BYTES',
            reasonCode: 'max_bytes_exceeded',
          }
        );
      }
    }
    return rawResult.map((edge) => assertValidSchema('repoEdge', edge));
  }

  if (isPlainObject(rawResult)) {
    if (typeof rawResult.jsonl === 'string' || rawResult.jsonl instanceof Uint8Array) {
      const payload = rawResult.jsonl;
      const byteLength =
        rawResult.byteLength ??
        (typeof payload === 'string' ? Buffer.byteLength(payload, 'utf8') : payload.byteLength);
      if (maxBytes !== undefined && maxBytes !== null && byteLength > maxBytes) {
        throw new DiscoveryError(
          `Source '${nodeView.canonicalUri}' repos payload (${byteLength} bytes) exceeds maxBytes (${maxBytes})`,
          {
            code: 'KB_DISCOVERY_MAX_BYTES',
            reasonCode: 'max_bytes_exceeded',
          }
        );
      }
      return parseJsonl(payload, { schema: 'repoEdge' });
    }

    if (Array.isArray(rawResult.edges)) {
      const byteLength =
        rawResult.byteLength ?? Buffer.byteLength(JSON.stringify(rawResult.edges), 'utf8');
      if (maxBytes !== undefined && maxBytes !== null && byteLength > maxBytes) {
        throw new DiscoveryError(
          `Source '${nodeView.canonicalUri}' edges payload (${byteLength} bytes) exceeds maxBytes (${maxBytes})`,
          {
            code: 'KB_DISCOVERY_MAX_BYTES',
            reasonCode: 'max_bytes_exceeded',
          }
        );
      }
      return rawResult.edges.map((edge) => assertValidSchema('repoEdge', edge));
    }
  }

  throw new DiscoveryError(`Unsupported loadEdges return value for '${nodeView.canonicalUri}'`, {
    code: 'KB_DISCOVERY_INVALID_EDGES',
    reasonCode: 'invalid_edges',
  });
}

function detectDirectedCycleEdges(adjacencyMap, rootOrder) {
  const WHITE = 0;
  const GRAY = 1;
  const BLACK = 2;
  const color = new Map();
  const cyclePairs = new Set();

  const allNodes = [...new Set([...rootOrder, ...adjacencyMap.keys()])];
  for (const node of allNodes) {
    color.set(node, WHITE);
  }

  function dfs(u) {
    color.set(u, GRAY);
    const targets = adjacencyMap.get(u);
    if (targets) {
      const sortedTargets = [...targets].sort(compareCodeUnits);
      for (const v of sortedTargets) {
        const vColor = color.get(v) ?? WHITE;
        if (vColor === GRAY) {
          cyclePairs.add(`${u}\0${v}`);
        } else if (vColor === WHITE) {
          dfs(v);
        }
      }
    }
    color.set(u, BLACK);
  }

  for (const start of allNodes) {
    if ((color.get(start) ?? WHITE) === WHITE) {
      dfs(start);
    }
  }

  return cyclePairs;
}

function applyOptionalEdgeMeta(record, sourceObj) {
  for (const field of ['packId', 'label', 'transport', 'pinnedRef', 'authRef']) {
    if (record[field] === undefined && sourceObj[field] !== undefined) {
      record[field] = sourceObj[field];
    }
  }
}

export async function discoverCatalog(roots, opts = {}) {
  if (!Array.isArray(roots)) {
    throw new DiscoveryError('discoverCatalog expects an array of root repositories', {
      code: 'KB_INVALID_ROOTS',
      reasonCode: 'invalid_roots',
    });
  }

  const maxDepth = clampMaxDepth(opts.maxDepth);
  const maxRepos = clampMaxRepos(opts.maxRepos);
  const defaultTrust = opts.defaultTrust !== undefined ? normalizeTrust(opts.defaultTrust) : 'local';
  const failFast = opts.failFast === true;

  const admitted = new Map();
  const edgeCache = new Map();
  const edgeMap = new Map();
  const adjacency = new Map();
  const cyclePairs = new Set();
  const skipped = [];
  const truncatedDepthKeys = new Set();
  const truncatedLimitKeys = new Set();
  const queue = [];

  // Normalize and sort initial roots by highest trust first, then canonical URI
  const normalizedRoots = [];
  for (const rawRoot of roots) {
    const rootObj =
      typeof rawRoot === 'string'
        ? { uri: rawRoot, trust: defaultTrust }
        : isPlainObject(rawRoot)
          ? rawRoot
          : null;

    if (!rootObj) {
      throw new DiscoveryError('Each root entry must be a URI string or repository descriptor object', {
        code: 'KB_INVALID_ROOTS',
        reasonCode: 'invalid_roots',
      });
    }

    const canonicalUri = canonicalizeRepoUri(rootObj.uri);
    const declaredTrust = normalizeTrust(rootObj.trust ?? defaultTrust);

    if (rootObj.enabled === false) {
      skipped.push({
        uri: rootObj.uri,
        canonicalUri,
        from: null,
        depth: 0,
        reason: 'disabled',
      });
      continue;
    }

    normalizedRoots.push({
      raw: rootObj,
      originalUri: rootObj.uri,
      canonicalUri,
      declaredTrust,
      rank: trustRank(declaredTrust),
    });
  }

  normalizedRoots.sort((a, b) => {
    if (b.rank !== a.rank) return b.rank - a.rank;
    return compareCodeUnits(a.canonicalUri, b.canonicalUri);
  });

  const rootOrder = [];
  for (const rootItem of normalizedRoots) {
    const { canonicalUri, originalUri, declaredTrust, rank, raw } = rootItem;
    const existing = admitted.get(canonicalUri);

    if (!existing) {
      if (admitted.size >= maxRepos) {
        const limitKey = `<root>\0${canonicalUri}`;
        if (!truncatedLimitKeys.has(limitKey)) {
          truncatedLimitKeys.add(limitKey);
          skipped.push({
            uri: originalUri,
            canonicalUri,
            from: null,
            depth: 0,
            reason: 'max_repos_exceeded',
          });
        }
        continue;
      }

      const bestTrustByDepth = new Array(maxDepth + 1).fill(-1);
      bestTrustByDepth[0] = rank;
      const record = {
        canonicalUri,
        originalUri,
        effectiveTrustRank: rank,
        effectiveTrust: declaredTrust,
        declaredTrust,
        depth: 0,
        minDepth: 0,
        bestTrustByDepth,
      };
      applyOptionalEdgeMeta(record, raw);
      admitted.set(canonicalUri, record);
      rootOrder.push(canonicalUri);

      enqueuePriority(queue, {
        canonicalUri,
        depth: 0,
        trustRank: rank,
        ancestors: new Set([canonicalUri]),
      });
    } else if (canImproveAtDepth(existing, 0, rank)) {
      existing.bestTrustByDepth[0] = rank;
      if (rank > existing.effectiveTrustRank) {
        existing.effectiveTrustRank = rank;
        existing.effectiveTrust = declaredTrust;
        existing.declaredTrust = declaredTrust;
        existing.depth = 0;
        existing.originalUri = originalUri;
      }
      applyOptionalEdgeMeta(existing, raw);
      enqueuePriority(queue, {
        canonicalUri,
        depth: 0,
        trustRank: rank,
        ancestors: new Set([canonicalUri]),
      });
    }
  }

  while (queue.length > 0) {
    const current = queue.shift();
    const parentRecord = admitted.get(current.canonicalUri);
    if (!parentRecord) continue;

    // Skip stale queue entry if already superseded at <= current.depth
    let dominated = false;
    for (let d = 0; d < current.depth; d += 1) {
      if (parentRecord.bestTrustByDepth[d] >= current.trustRank) {
        dominated = true;
        break;
      }
    }
    if (dominated || parentRecord.bestTrustByDepth[current.depth] > current.trustRank) {
      continue;
    }

    let childEdges = edgeCache.get(current.canonicalUri);
    if (childEdges === undefined) {
      const nodeView = Object.freeze({
        uri: parentRecord.canonicalUri,
        canonicalUri: parentRecord.canonicalUri,
        originalUri: parentRecord.originalUri,
        trust: RANK_TO_TRUST[current.trustRank],
        effectiveTrust: parentRecord.effectiveTrust,
        depth: current.depth,
        packId: parentRecord.packId,
        transport: parentRecord.transport,
      });

      try {
        childEdges = await invokeLoadEdgesWithLimits(opts.loadEdges, nodeView, {
          timeoutMs: opts.timeoutMs,
          maxBytes: opts.maxBytes,
        });
        edgeCache.set(current.canonicalUri, childEdges);
      } catch (err) {
        if (
          !failFast &&
          err instanceof DiscoveryError &&
          (err.code === 'KB_DISCOVERY_TIMEOUT' || err.code === 'KB_DISCOVERY_MAX_BYTES')
        ) {
          edgeCache.set(current.canonicalUri, []);
          skipped.push({
            uri: parentRecord.originalUri,
            canonicalUri: parentRecord.canonicalUri,
            from: current.canonicalUri,
            depth: current.depth,
            reason: err.reasonCode,
            code: err.code,
            message: err.message,
          });
          continue;
        }
        throw err;
      }
    }

    // Prepare and sort outgoing edges by highest potential trust then canonical URI
    const preparedEdges = [];
    for (const rawEdge of childEdges) {
      if (!isPlainObject(rawEdge)) {
        throw new DiscoveryError(`Edge from '${current.canonicalUri}' must be an object`, {
          code: 'KB_DISCOVERY_INVALID_EDGES',
          reasonCode: 'invalid_edges',
        });
      }
      const childCanonicalUri = canonicalizeRepoUri(rawEdge.uri);
      const childDeclaredTrust = normalizeTrust(rawEdge.trust);

      if (rawEdge.enabled === false) {
        skipped.push({
          uri: rawEdge.uri,
          canonicalUri: childCanonicalUri,
          from: current.canonicalUri,
          depth: current.depth + 1,
          reason: 'disabled',
        });
        continue;
      }

      const hopEffectiveTrust = effectiveTrust(RANK_TO_TRUST[current.trustRank], childDeclaredTrust);
      const hopRank = trustRank(hopEffectiveTrust);
      preparedEdges.push({
        rawEdge,
        childCanonicalUri,
        childDeclaredTrust,
        hopEffectiveTrust,
        hopRank,
      });
    }

    preparedEdges.sort((a, b) => {
      if (b.hopRank !== a.hopRank) return b.hopRank - a.hopRank;
      return compareCodeUnits(a.childCanonicalUri, b.childCanonicalUri);
    });

    const nextDepth = current.depth + 1;

    for (const item of preparedEdges) {
      const { rawEdge, childCanonicalUri, childDeclaredTrust, hopEffectiveTrust, hopRank } = item;
      const pairKey = `${current.canonicalUri}\0${childCanonicalUri}`;

      // Record directed adjacency among discovered nodes for cycle detection
      if (current.ancestors.has(childCanonicalUri)) {
        cyclePairs.add(pairKey);
        if (!adjacency.has(current.canonicalUri)) {
          adjacency.set(current.canonicalUri, new Set());
        }
        adjacency.get(current.canonicalUri).add(childCanonicalUri);

        const existingEdge = edgeMap.get(pairKey);
        if (!existingEdge || compareTrust(hopEffectiveTrust, existingEdge.effectiveTrust) > 0) {
          edgeMap.set(pairKey, {
            from: current.canonicalUri,
            to: childCanonicalUri,
            declaredTrust: childDeclaredTrust,
            effectiveTrust: hopEffectiveTrust,
            depth: nextDepth,
            cycle: true,
          });
        } else {
          existingEdge.cycle = true;
        }
        continue;
      }

      if (nextDepth > maxDepth) {
        // Still check if child is already admitted to record adjacency/cycles at boundary
        if (admitted.has(childCanonicalUri)) {
          if (!adjacency.has(current.canonicalUri)) {
            adjacency.set(current.canonicalUri, new Set());
          }
          adjacency.get(current.canonicalUri).add(childCanonicalUri);
        }
        if (!truncatedDepthKeys.has(pairKey)) {
          truncatedDepthKeys.add(pairKey);
          skipped.push({
            uri: rawEdge.uri,
            canonicalUri: childCanonicalUri,
            from: current.canonicalUri,
            depth: nextDepth,
            reason: 'max_depth_exceeded',
          });
        }
        continue;
      }

      const existingChild = admitted.get(childCanonicalUri);
      if (!existingChild) {
        if (admitted.size >= maxRepos) {
          if (!truncatedLimitKeys.has(pairKey)) {
            truncatedLimitKeys.add(pairKey);
            skipped.push({
              uri: rawEdge.uri,
              canonicalUri: childCanonicalUri,
              from: current.canonicalUri,
              depth: nextDepth,
              reason: 'max_repos_exceeded',
            });
          }
          continue;
        }

        const bestTrustByDepth = new Array(maxDepth + 1).fill(-1);
        bestTrustByDepth[nextDepth] = hopRank;
        const childRecord = {
          canonicalUri: childCanonicalUri,
          originalUri: rawEdge.uri,
          effectiveTrustRank: hopRank,
          effectiveTrust: hopEffectiveTrust,
          declaredTrust: childDeclaredTrust,
          depth: nextDepth,
          minDepth: nextDepth,
          bestTrustByDepth,
        };
        applyOptionalEdgeMeta(childRecord, rawEdge);
        admitted.set(childCanonicalUri, childRecord);

        if (!adjacency.has(current.canonicalUri)) {
          adjacency.set(current.canonicalUri, new Set());
        }
        adjacency.get(current.canonicalUri).add(childCanonicalUri);

        edgeMap.set(pairKey, {
          from: current.canonicalUri,
          to: childCanonicalUri,
          declaredTrust: childDeclaredTrust,
          effectiveTrust: hopEffectiveTrust,
          depth: nextDepth,
          cycle: false,
        });

        const nextAncestors = new Set(current.ancestors);
        nextAncestors.add(childCanonicalUri);
        enqueuePriority(queue, {
          canonicalUri: childCanonicalUri,
          depth: nextDepth,
          trustRank: hopRank,
          ancestors: nextAncestors,
        });
      } else {
        if (!adjacency.has(current.canonicalUri)) {
          adjacency.set(current.canonicalUri, new Set());
        }
        adjacency.get(current.canonicalUri).add(childCanonicalUri);

        const prevEdge = edgeMap.get(pairKey);
        if (
          !prevEdge ||
          compareTrust(hopEffectiveTrust, prevEdge.effectiveTrust) > 0 ||
          (compareTrust(hopEffectiveTrust, prevEdge.effectiveTrust) === 0 && nextDepth < prevEdge.depth)
        ) {
          edgeMap.set(pairKey, {
            from: current.canonicalUri,
            to: childCanonicalUri,
            declaredTrust: childDeclaredTrust,
            effectiveTrust: hopEffectiveTrust,
            depth: nextDepth,
            cycle: prevEdge?.cycle ?? false,
          });
        }

        if (nextDepth < existingChild.minDepth) {
          existingChild.minDepth = nextDepth;
        }
        applyOptionalEdgeMeta(existingChild, rawEdge);

        if (canImproveAtDepth(existingChild, nextDepth, hopRank)) {
          existingChild.bestTrustByDepth[nextDepth] = hopRank;
          if (
            hopRank > existingChild.effectiveTrustRank ||
            (hopRank === existingChild.effectiveTrustRank && nextDepth < existingChild.depth)
          ) {
            existingChild.effectiveTrustRank = hopRank;
            existingChild.effectiveTrust = hopEffectiveTrust;
            existingChild.declaredTrust = childDeclaredTrust;
            existingChild.depth = nextDepth;
          }

          const nextAncestors = new Set(current.ancestors);
          nextAncestors.add(childCanonicalUri);
          enqueuePriority(queue, {
            canonicalUri: childCanonicalUri,
            depth: nextDepth,
            trustRank: hopRank,
            ancestors: nextAncestors,
          });
        }
      }
    }
  }

  // Exact 3-color DFS cycle pass across all admitted directed edges
  const dfsCycles = detectDirectedCycleEdges(adjacency, rootOrder);
  for (const cycleKey of dfsCycles) {
    cyclePairs.add(cycleKey);
    const edgeRecord = edgeMap.get(cycleKey);
    if (edgeRecord) {
      edgeRecord.cycle = true;
    }
  }

  const repos = [...admitted.values()]
    .sort((a, b) => compareCodeUnits(a.canonicalUri, b.canonicalUri))
    .map((rec) => {
      const out = {
        uri: rec.canonicalUri,
        canonicalUri: rec.canonicalUri,
        originalUri: rec.originalUri,
        trust: rec.effectiveTrust,
        effectiveTrust: rec.effectiveTrust,
        declaredTrust: rec.declaredTrust,
        depth: rec.depth,
        minDepth: rec.minDepth,
      };
      for (const field of ['packId', 'label', 'transport', 'pinnedRef', 'authRef']) {
        if (rec[field] !== undefined) {
          out[field] = rec[field];
        }
      }
      return out;
    });

  const edges = [...edgeMap.values()].sort(
    (a, b) =>
      compareCodeUnits(a.from, b.from) ||
      compareCodeUnits(a.to, b.to) ||
      a.depth - b.depth
  );

  skipped.sort(
    (a, b) =>
      compareCodeUnits(a.canonicalUri ?? a.uri ?? '', b.canonicalUri ?? b.uri ?? '') ||
      compareCodeUnits(a.from ?? '', b.from ?? '') ||
      compareCodeUnits(a.reason ?? '', b.reason ?? '')
  );

  let maxDepthUsed = 0;
  for (const repo of repos) {
    if (repo.depth > maxDepthUsed) {
      maxDepthUsed = repo.depth;
    }
  }

  return {
    repos,
    edges,
    skipped,
    stats: {
      visited: repos.length,
      maxDepthUsed,
      truncatedByDepth: truncatedDepthKeys.size,
      truncatedByLimit: truncatedLimitKeys.size,
      cyclesDetected: cyclePairs.size,
    },
  };
}
