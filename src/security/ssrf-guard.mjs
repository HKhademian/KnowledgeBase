import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { tlsOptions } from '../core/constants.mjs';

export const LINK_LOCAL_METADATA_CIDR = '169.254.0.0/16';
const NULL_BODY_HTTP_STATUSES = new Set([101, 204, 205, 304]);

const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'x-api-key',
  'x-auth-token',
  'x-access-token',
  'x-kb-token',
  'private-token',
  'x-csrf-token',
  'token',
]);

const BLOCKED_EXACT_HOSTS = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'local',
  'metadata.google.internal',
]);

const BLOCKED_HOST_SUFFIXES = Object.freeze([
  '.localhost',
  '.local',
  '.svc',
  '.svc.cluster.local',
  '.internal',
]);

export class SsrfError extends Error {
  constructor(message, { code = 'KB_SSRF_BLOCKED', cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'SsrfError';
    this.code = code;
  }
}

function stripBrackets(host) {
  if (host.startsWith('[') && host.endsWith(']')) {
    return host.slice(1, -1);
  }
  return host;
}

function parseIpv4Bytes(ip) {
  if (typeof ip !== 'string' || !net.isIPv4(ip)) {
    return null;
  }
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const octets = new Uint8Array(4);
  for (let i = 0; i < 4; i += 1) {
    const n = Number(parts[i]);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    octets[i] = n;
  }
  return octets;
}

function isBlockedIpv4Octets(a, b) {
  // 0.0.0.0/8 (this network)
  if (a === 0) return true;
  // 10.0.0.0/8 (RFC 1918 private)
  if (a === 10) return true;
  // 100.64.0.0/10 (CGNAT RFC 6598)
  if (a === 100 && b >= 64 && b <= 127) return true;
  // 127.0.0.0/8 (loopback)
  if (a === 127) return true;
  // 169.254.0.0/16 (link-local & cloud metadata 169.254.169.254)
  if (a === 169 && b === 254) return true;
  // 172.16.0.0/12 (RFC 1918 private)
  if (a === 172 && b >= 16 && b <= 31) return true;
  // 192.168.0.0/16 (RFC 1918 private)
  if (a === 192 && b === 168) return true;
  // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved / broadcast)
  if (a >= 224) return true;
  return false;
}

function parseIpv6Bytes(rawIp) {
  if (typeof rawIp !== 'string') return null;
  let ip = rawIp.trim();
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx !== -1) {
    ip = ip.slice(0, zoneIdx);
  }
  if (!ip.includes(':')) return null;

  const doubleColonParts = ip.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSegmentList = (segmentStr) => {
    if (segmentStr === '') return [];
    const tokens = segmentStr.split(':');
    const groups = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const token = tokens[i];
      if (token.includes('.')) {
        // Embedded IPv4 must be the final token
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4Bytes(token);
        if (!v4) return null;
        groups.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(token)) return null;
        groups.push(parseInt(token, 16));
      }
    }
    return groups;
  };

  let groups;
  if (doubleColonParts.length === 1) {
    groups = parseSegmentList(doubleColonParts[0]);
    if (!groups || groups.length !== 8) return null;
  } else {
    const left = parseSegmentList(doubleColonParts[0]);
    const right = parseSegmentList(doubleColonParts[1]);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array(missing).fill(0), ...right];
  }

  const bytes = new Uint8Array(16);
  for (let i = 0; i < 8; i += 1) {
    bytes[i * 2] = (groups[i] >> 8) & 0xff;
    bytes[i * 2 + 1] = groups[i] & 0xff;
  }
  return bytes;
}

function isAllZero(bytes, start, endExclusive) {
  for (let i = start; i < endExclusive; i += 1) {
    if (bytes[i] !== 0) return false;
  }
  return true;
}

function isBlockedIpv6Bytes(b) {
  // Unspecified ::
  if (isAllZero(b, 0, 16)) return true;
  // Loopback ::1
  if (isAllZero(b, 0, 15) && b[15] === 1) return true;
  // ULA fc00::/7
  if ((b[0] & 0xfe) === 0xfc) return true;
  // Link-local fe80::/10
  if (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) return true;
  // Deprecated site-local fec0::/10
  if (b[0] === 0xfe && (b[1] & 0xc0) === 0xc0) return true;
  // Multicast ff00::/8
  if (b[0] === 0xff) return true;

  // IPv4-mapped IPv6 ::ffff:0:0/96 (both dotted and hex forms)
  if (isAllZero(b, 0, 10) && b[10] === 0xff && b[11] === 0xff) {
    return isBlockedIpv4Octets(b[12], b[13]);
  }
  // IPv4-translated ::ffff:0:0:0/96
  if (isAllZero(b, 0, 8) && b[8] === 0xff && b[9] === 0xff && b[10] === 0 && b[11] === 0) {
    return isBlockedIpv4Octets(b[12], b[13]);
  }
  // Deprecated IPv4-compatible IPv6 ::/96
  if (isAllZero(b, 0, 12)) {
    return isBlockedIpv4Octets(b[12], b[13]);
  }
  // NAT64 well-known prefix 64:ff9b::/96
  if (b[0] === 0x00 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b && isAllZero(b, 4, 12)) {
    return isBlockedIpv4Octets(b[12], b[13]);
  }
  // NAT64 local-use prefix 64:ff9b:1::/48 (RFC 8215)
  if (
    b[0] === 0x00 &&
    b[1] === 0x64 &&
    b[2] === 0xff &&
    b[3] === 0x9b &&
    b[4] === 0x00 &&
    b[5] === 0x01
  ) {
    return true;
  }
  // 6to4 2002::/16 carrying embedded IPv4 in bytes 2..5
  if (b[0] === 0x20 && b[1] === 0x02) {
    return isBlockedIpv4Octets(b[2], b[3]);
  }
  return false;
}

export function isBlockedIp(rawIp) {
  if (typeof rawIp !== 'string') return true;
  const trimmed = stripBrackets(rawIp.trim());
  if (trimmed.length === 0) return true;

  const v4 = parseIpv4Bytes(trimmed);
  if (v4) {
    return isBlockedIpv4Octets(v4[0], v4[1]);
  }

  const v6 = parseIpv6Bytes(trimmed);
  if (v6) {
    return isBlockedIpv6Bytes(v6);
  }

  // Fail closed on unparseable IP strings
  return true;
}

export function isBlockedHostname(hostname) {
  if (typeof hostname !== 'string') return true;
  let normalized = stripBrackets(hostname.trim()).toLowerCase();
  // Strip trailing DNS root dots (e.g. "localhost." -> "localhost")
  while (normalized.endsWith('.')) {
    normalized = normalized.slice(0, -1);
  }
  if (normalized.length === 0 || /[\s\0\r\n]/.test(normalized)) {
    return true;
  }

  if (BLOCKED_EXACT_HOSTS.has(normalized)) {
    return true;
  }
  for (const suffix of BLOCKED_HOST_SUFFIXES) {
    if (normalized.endsWith(suffix)) {
      return true;
    }
  }

  // If the hostname is an IP literal (IPv4 or IPv6), check IP denylist directly.
  const withoutZone = normalized.split('%')[0];
  if (net.isIP(withoutZone) !== 0 || parseIpv6Bytes(normalized) !== null) {
    return isBlockedIp(normalized);
  }

  // Canonicalize non-standard IPv4 notations (octal/hex/decimal/shortened e.g. 0177.0.0.1, 0x7f000001, 2130706433, 127.1, 0)
  try {
    const canonicalUrl = new URL(`http://${normalized}`);
    let canonicalHost = stripBrackets(canonicalUrl.hostname).toLowerCase();
    while (canonicalHost.endsWith('.')) {
      canonicalHost = canonicalHost.slice(0, -1);
    }
    if (net.isIP(canonicalHost) !== 0) {
      return isBlockedIp(canonicalHost);
    }
    if (BLOCKED_EXACT_HOSTS.has(canonicalHost)) {
      return true;
    }
    for (const suffix of BLOCKED_HOST_SUFFIXES) {
      if (canonicalHost.endsWith(suffix)) {
        return true;
      }
    }
  } catch {
    return true;
  }

  return false;
}

function assertNoRawUrlUserinfo(rawUrl) {
  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(rawUrl);
  if (!schemeMatch) return;
  const afterColon = rawUrl.slice(schemeMatch[0].length);
  let authorityCandidate = null;
  if (afterColon.startsWith('//') || afterColon.startsWith('\\\\')) {
    authorityCandidate = afterColon.slice(2);
  } else if (schemeMatch[1].toLowerCase() !== 'file') {
    authorityCandidate = afterColon.replace(/^[\\/]/, '');
  }
  if (authorityCandidate === null) return;
  const authorityEnd = authorityCandidate.search(/[/?#\\]/);
  const authority =
    authorityEnd === -1 ? authorityCandidate : authorityCandidate.slice(0, authorityEnd);
  if (authority.includes('@')) {
    throw new SsrfError('URL userinfo (user:pass@) is prohibited', {
      code: 'KB_SSRF_USERINFO',
    });
  }
}

export function extractOrigin(url) {
  if (typeof url !== 'string' || url.trim().length === 0 || /[\0\r\n]/.test(url)) {
    throw new SsrfError('URL must be a non-empty string without control characters', {
      code: 'KB_SSRF_INVALID_URL',
    });
  }

  assertNoRawUrlUserinfo(url);

  let parsed;
  try {
    parsed = new URL(url);
  } catch (err) {
    throw new SsrfError(`Invalid URL: ${err.message}`, {
      code: 'KB_SSRF_INVALID_URL',
      cause: err,
    });
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new SsrfError(`Disallowed URL scheme '${parsed.protocol}'`, {
      code: 'KB_SSRF_BLOCKED_SCHEME',
    });
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new SsrfError('URL userinfo (user:pass@) is prohibited', {
      code: 'KB_SSRF_USERINFO',
    });
  }
  if (!parsed.origin || parsed.origin === 'null') {
    throw new SsrfError('URL must have a valid concrete origin', {
      code: 'KB_SSRF_INVALID_URL',
    });
  }
  return parsed.origin;
}

function isSensitiveHeader(name) {
  const lower = String(name).toLowerCase();
  if (SENSITIVE_HEADER_NAMES.has(lower)) return true;
  if (lower.endsWith('-token') || lower.endsWith('-secret') || lower.endsWith('-api-key')) {
    return true;
  }
  return false;
}

function normalizeHeaderEntries(headers) {
  if (!headers) return [];
  if (typeof Headers !== 'undefined' && headers instanceof Headers) {
    return [...headers.entries()];
  }
  if (Array.isArray(headers)) {
    return headers.map(([k, v]) => [String(k), String(v)]);
  }
  if (typeof headers === 'object') {
    return Object.entries(headers)
      .filter(([, v]) => v !== undefined && v !== null)
      .map(([k, v]) => [String(k), String(v)]);
  }
  return [];
}

export function buildOriginPinnedHeaders(initialOrigin, currentUrl, headers = {}) {
  const pinnedOrigin = extractOrigin(initialOrigin);
  const targetOrigin = extractOrigin(currentUrl);
  const sameOrigin = pinnedOrigin === targetOrigin;

  const out = {};
  for (const [key, value] of normalizeHeaderEntries(headers)) {
    if (!sameOrigin && isSensitiveHeader(key)) {
      continue;
    }
    out[key] = value;
  }
  return out;
}

async function normalizeRequestBody(body) {
  if (body === undefined || body === null) return null;
  if (typeof body === 'string') return Buffer.from(body, 'utf8');
  if (Buffer.isBuffer(body)) return body;
  if (body instanceof Uint8Array) {
    return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  }
  if (body instanceof ArrayBuffer) return Buffer.from(body);
  if (ArrayBuffer.isView(body)) {
    return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  }
  if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) {
    return Buffer.from(body.toString(), 'utf8');
  }
  if (typeof Blob !== 'undefined' && body instanceof Blob) {
    return Buffer.from(await body.arrayBuffer());
  }
  if (typeof body[Symbol.asyncIterator] === 'function') {
    const chunks = [];
    for await (const chunk of body) {
      chunks.push(typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : Buffer.from(chunk));
    }
    return Buffer.concat(chunks);
  }
  return Buffer.from(String(body), 'utf8');
}

export class KbSsrfGuard {
  constructor(opts = {}) {
    this.allowHttp = opts.allowHttp === true;
    this.maxRedirects = Number.isInteger(opts.maxRedirects) && opts.maxRedirects >= 0
      ? opts.maxRedirects
      : 0;

    if (opts.allowlist !== undefined && opts.allowlist !== null) {
      const normalized = new Set();
      for (const entry of opts.allowlist) {
        normalized.add(extractOrigin(entry));
      }
      this.allowlist = normalized;
    } else {
      this.allowlist = null;
    }

    this.lookup =
      typeof opts.lookup === 'function'
        ? opts.lookup
        : (hostname, lookupOpts) =>
            dns.promises.lookup(hostname, { all: true, verbatim: true, ...lookupOpts });

    // Only use an explicit caller-supplied fetch override; default path uses pinned node:http/https
    this.fetchImpl = typeof opts.fetch === 'function' ? opts.fetch : null;

    // Validate and capture TLS config (rejectUnauthorized: true + optional custom CA bundle)
    this.tlsConfig = opts.tls
      ? tlsOptions(opts.tls)
      : opts.caFile
        ? tlsOptions({ caFile: opts.caFile, env: opts.env })
        : tlsOptions({ env: opts.env });
  }

  getTlsOptions() {
    return { ...this.tlsConfig };
  }

  async assertUrlAllowed(rawUrl) {
    if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0 || /[\0\r\n]/.test(rawUrl)) {
      throw new SsrfError('URL must be a non-empty string without control characters', {
        code: 'KB_SSRF_INVALID_URL',
      });
    }

    assertNoRawUrlUserinfo(rawUrl);

    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch (err) {
      throw new SsrfError(`Invalid URL: ${err.message}`, {
        code: 'KB_SSRF_INVALID_URL',
        cause: err,
      });
    }

    const allowedSchemes = this.allowHttp ? ['https:', 'http:'] : ['https:'];
    if (!allowedSchemes.includes(parsed.protocol)) {
      throw new SsrfError(
        `URL scheme '${parsed.protocol}' is blocked by KbSsrfGuard`,
        { code: 'KB_SSRF_BLOCKED_SCHEME' }
      );
    }

    if (parsed.username !== '' || parsed.password !== '') {
      throw new SsrfError('URL userinfo (user:pass@) is prohibited', {
        code: 'KB_SSRF_USERINFO',
      });
    }

    const hostname = stripBrackets(parsed.hostname);
    const withoutZone = hostname.split('%')[0];
    const isIpLiteral = net.isIP(withoutZone) !== 0 || parseIpv6Bytes(hostname) !== null;

    if (isIpLiteral) {
      if (isBlockedIp(hostname)) {
        throw new SsrfError(`IP literal '${hostname}' is blocked by KbSsrfGuard`, {
          code: 'KB_SSRF_BLOCKED_IP',
        });
      }
    } else if (isBlockedHostname(hostname)) {
      throw new SsrfError(`Hostname '${hostname}' is blocked by KbSsrfGuard`, {
        code: 'KB_SSRF_BLOCKED_HOST',
      });
    }

    if (this.allowlist !== null && !this.allowlist.has(parsed.origin)) {
      throw new SsrfError(`Origin '${parsed.origin}' is not in the configured allowlist`, {
        code: 'KB_SSRF_ORIGIN_DENIED',
      });
    }

    const resolvedIps = [];
    if (isIpLiteral) {
      resolvedIps.push(hostname);
    } else {
      let records;
      try {
        records = await this.lookup(hostname, { all: true, verbatim: true });
      } catch (err) {
        throw new SsrfError(`DNS resolution failed for '${hostname}': ${err.message}`, {
          code: 'KB_SSRF_DNS_FAILED',
          cause: err,
        });
      }

      const list = Array.isArray(records) ? records : records ? [records] : [];
      if (list.length === 0) {
        throw new SsrfError(`DNS lookup returned no addresses for '${hostname}'`, {
          code: 'KB_SSRF_DNS_EMPTY',
        });
      }

      for (const rec of list) {
        const ip = typeof rec === 'string' ? rec : rec?.address;
        if (isBlockedIp(ip)) {
          throw new SsrfError(
            `Resolved IP '${String(ip)}' for '${hostname}' is blocked by KbSsrfGuard`,
            { code: 'KB_SSRF_BLOCKED_IP' }
          );
        }
        resolvedIps.push(ip);
      }
    }

    return {
      url: parsed.toString(),
      origin: parsed.origin,
      hostname,
      resolvedIps,
    };
  }

  async _pinnedNodeFetch(targetUrl, init, checkResult) {
    const parsed = new URL(targetUrl);
    const isHttps = parsed.protocol === 'https:';
    const transport = isHttps ? https : http;
    const method =
      typeof init.method === 'string' && init.method.trim().length > 0
        ? init.method.trim().toUpperCase()
        : 'GET';

    const pinnedRecords = (checkResult?.resolvedIps ?? []).map((rawIp) => {
      const addr = stripBrackets(rawIp);
      const family = net.isIPv6(addr) ? 6 : 4;
      return { address: addr, family };
    });

    if (pinnedRecords.length === 0) {
      throw new SsrfError('No validated IP addresses available for pinned request', {
        code: 'KB_SSRF_DNS_EMPTY',
      });
    }

    const pinnedLookup = (_hostname, optionsOrCb, maybeCb) => {
      const options = typeof optionsOrCb === 'function' ? {} : (optionsOrCb ?? {});
      const cb = typeof optionsOrCb === 'function' ? optionsOrCb : maybeCb;

      let matching = pinnedRecords;
      if (options.family === 4 || options.family === 6) {
        matching = pinnedRecords.filter((rec) => rec.family === options.family);
      }
      if (matching.length === 0) {
        const err = new SsrfError(
          `No pinned IP matches requested address family ${String(options.family)}`,
          { code: 'KB_SSRF_DNS_FAILED' }
        );
        process.nextTick(() => cb(err));
        return;
      }

      if (options.all === true) {
        process.nextTick(() => cb(null, matching.map((rec) => ({ ...rec }))));
      } else {
        process.nextTick(() => cb(null, matching[0].address, matching[0].family));
      }
    };

    const bodyBuf = await normalizeRequestBody(init.body);
    const headers = { ...(init.headers ?? {}) };
    if (
      bodyBuf !== null &&
      !Object.keys(headers).some((k) => k.toLowerCase() === 'content-length')
    ) {
      headers['Content-Length'] = String(bodyBuf.byteLength);
    }

    const rawHostname = stripBrackets(parsed.hostname);
    const requestOptions = {
      protocol: parsed.protocol,
      hostname: rawHostname,
      port: parsed.port ? Number(parsed.port) : isHttps ? 443 : 80,
      path: `${parsed.pathname}${parsed.search}`,
      method,
      headers,
      agent: false,
      lookup: pinnedLookup,
      ...(init.signal ? { signal: init.signal } : {}),
    };

    if (isHttps) {
      requestOptions.rejectUnauthorized = true;
      if (this.tlsConfig.ca !== undefined) {
        requestOptions.ca = this.tlsConfig.ca;
      }
      if (net.isIP(rawHostname) === 0) {
        requestOptions.servername = rawHostname;
      }
    }

    return new Promise((resolve, reject) => {
      const req = transport.request(requestOptions, (res) => {
        const chunks = [];
        res.on('data', (chunk) => {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        });
        res.on('error', (err) => {
          reject(err);
        });
        res.on('end', () => {
          const status = res.statusCode ?? 500;
          const respHeaders = new Headers();
          if (Array.isArray(res.rawHeaders)) {
            for (let i = 0; i < res.rawHeaders.length; i += 2) {
              const name = res.rawHeaders[i];
              const val = res.rawHeaders[i + 1];
              if (name !== undefined && val !== undefined) {
                respHeaders.append(name, val);
              }
            }
          }
          const hasNullBody = method === 'HEAD' || NULL_BODY_HTTP_STATUSES.has(status);
          const responseBody = hasNullBody ? null : Buffer.concat(chunks);
          resolve(
            new Response(responseBody, {
              status,
              statusText: res.statusMessage ?? '',
              headers: respHeaders,
            })
          );
        });
      });

      req.on('error', (err) => {
        reject(err);
      });

      if (bodyBuf !== null) {
        req.end(bodyBuf);
      } else {
        req.end();
      }
    });
  }

  async safeFetch(rawUrl, init = {}, ctx = {}) {
    const customFetch = typeof ctx.fetch === 'function' ? ctx.fetch : this.fetchImpl;

    let currentCheck = await this.assertUrlAllowed(rawUrl);
    const initialOrigin = currentCheck.origin;
    let hops = 0;

    while (true) {
      const currentUrl = currentCheck.url;
      const pinnedHeaders = buildOriginPinnedHeaders(initialOrigin, currentUrl, init.headers);
      const reqInit = {
        ...init,
        headers: pinnedHeaders,
        redirect: 'manual',
      };

      const response = customFetch
        ? await customFetch(currentUrl, reqInit)
        : await this._pinnedNodeFetch(currentUrl, reqInit, currentCheck);
      const status = response?.status ?? 0;

      if (status >= 300 && status < 400) {
        if (hops >= this.maxRedirects) {
          throw new SsrfError(
            `HTTP redirect (status ${status}) blocked by KbSsrfGuard (maxRedirects=${this.maxRedirects})`,
            { code: 'KB_SSRF_REDIRECT_BLOCKED' }
          );
        }

        const location =
          typeof response.headers?.get === 'function'
            ? response.headers.get('location')
            : response.headers?.location ?? response.headers?.Location;

        if (!location) {
          throw new SsrfError(`Redirect response (status ${status}) missing Location header`, {
            code: 'KB_SSRF_REDIRECT_BLOCKED',
          });
        }

        let nextUrl;
        try {
          nextUrl = new URL(location, currentUrl).toString();
        } catch (err) {
          throw new SsrfError(`Invalid redirect Location URL: ${err.message}`, {
            code: 'KB_SSRF_REDIRECT_BLOCKED',
            cause: err,
          });
        }

        currentCheck = await this.assertUrlAllowed(nextUrl);
        hops += 1;
        continue;
      }

      return response;
    }
  }
}
