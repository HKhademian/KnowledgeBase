import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  buildOriginPinnedHeaders,
  extractOrigin,
  isBlockedHostname,
  isBlockedIp,
  KbSsrfGuard,
  LINK_LOCAL_METADATA_CIDR,
} from '../../src/security/ssrf-guard.mjs';

function encodeDerLength(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag, content) {
  return Buffer.concat([Buffer.from([tag]), encodeDerLength(content.length), content]);
}

function derOid(oidStr) {
  const parts = oidStr.split('.').map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i += 1) {
    const sub = [];
    let val = parts[i];
    sub.unshift(val & 0x7f);
    val >>= 7;
    while (val > 0) {
      sub.unshift((val & 0x7f) | 0x80);
      val >>= 7;
    }
    out.push(...sub);
  }
  return derTag(0x06, Buffer.from(out));
}

function derInt(numBuf) {
  const buf = Buffer.isBuffer(numBuf) ? numBuf : Buffer.from([numBuf]);
  const prefixed = buf[0] & 0x80 ? Buffer.concat([Buffer.from([0x00]), buf]) : buf;
  return derTag(0x02, prefixed);
}

function derBitString(buf) {
  return derTag(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
}

function createEphemeralSelfSignedCert(dnsName) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });
  const spki = publicKey.export({ type: 'spki', format: 'der' });

  const cnAttr = derTag(
    0x31,
    derTag(0x30, Buffer.concat([derOid('2.5.4.3'), derTag(0x0c, Buffer.from(dnsName, 'utf8'))]))
  );
  const nameSeq = derTag(0x30, cnAttr);
  const algId = derTag(0x30, derOid('1.2.840.10045.4.3.2')); // ecdsa-with-SHA256
  const validity = derTag(
    0x30,
    Buffer.concat([
      derTag(0x17, Buffer.from('240101000000Z', 'ascii')),
      derTag(0x17, Buffer.from('350101000000Z', 'ascii')),
    ])
  );
  // BasicConstraints CA:TRUE + SubjectAltName DNS:<dnsName>
  const bcExt = derTag(
    0x30,
    Buffer.concat([
      derOid('2.5.29.19'),
      derTag(0x01, Buffer.from([0xff])),
      derTag(0x04, derTag(0x30, derTag(0x01, Buffer.from([0xff])))),
    ])
  );
  const sanExt = derTag(
    0x30,
    Buffer.concat([
      derOid('2.5.29.17'),
      derTag(0x04, derTag(0x30, derTag(0x82, Buffer.from(dnsName, 'ascii')))),
    ])
  );
  const extensions = derTag(0xa3, derTag(0x30, Buffer.concat([bcExt, sanExt])));

  const tbs = derTag(
    0x30,
    Buffer.concat([
      derTag(0xa0, derInt(2)), // v3
      derInt(Buffer.from([0x01, 0x02, 0x03, 0x04])),
      algId,
      nameSeq,
      validity,
      nameSeq,
      spki,
      extensions,
    ])
  );

  const sig = crypto.sign('sha256', tbs, privateKey);
  const certDer = derTag(0x30, Buffer.concat([tbs, algId, derBitString(sig)]));
  const certB64 = certDer.toString('base64').replace(/(.{64})/g, '$1\n');
  const certPem = `-----BEGIN CERTIFICATE-----\n${certB64}\n-----END CERTIFICATE-----\n`;

  return {
    keyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    certPem,
  };
}

describe('SEC-P1-02: KbSsrfGuard IP/host denylist, DNS rebinding, allowlist, redirects, and origin-pinned auth', () => {
  it('blocks private, loopback, CGNAT, cloud metadata, multicast, reserved, and IPv4-mapped IPv6 addresses', () => {
    const blockedIps = [
      '0.0.0.0',
      '0.1.2.3',
      '10.0.0.1',
      '10.255.255.254',
      '100.64.0.1',
      '100.127.255.254',
      '127.0.0.1',
      '127.10.20.30',
      '169.254.169.254',
      '169.254.0.1',
      '172.16.0.1',
      '172.31.255.254',
      '192.168.0.1',
      '192.168.255.254',
      '224.0.0.1',
      '239.255.255.250',
      '240.0.0.1',
      '255.255.255.255',
      '::',
      '::1',
      '[::1]',
      'fc00::1',
      'fd12:3456:789a::1',
      'fe80::1',
      'fe80::1%en0',
      'ff02::1',
      '::ffff:127.0.0.1',
      '::ffff:7f00:1',
      '::ffff:169.254.169.254',
      '::ffff:a9fe:a9fe',
      '::ffff:10.0.0.5',
      '0:0:0:0:0:ffff:c0a8:0101',
      '64:ff9b::169.254.169.254',
      '2002:7f00:0001::1',
    ];

    for (const ip of blockedIps) {
      assert.equal(isBlockedIp(ip), true, `Expected IP ${ip} to be blocked`);
    }

    const allowedIps = [
      '1.1.1.1',
      '8.8.8.8',
      '93.184.216.34',
      '100.63.255.254',
      '100.128.0.1',
      '172.15.255.254',
      '172.32.0.1',
      '2606:4700:4700::1111',
      '::ffff:93.184.216.34',
    ];

    for (const ip of allowedIps) {
      assert.equal(isBlockedIp(ip), false, `Expected public IP ${ip} to be allowed`);
    }
  });

  it('blocks localhost, .local, .svc, .svc.cluster.local, and .internal hostnames', () => {
    const blockedHosts = [
      'localhost',
      'localhost.',
      'sub.localhost',
      'printer.local',
      'api.default.svc',
      'db.prod.svc.cluster.local',
      'metadata.google.internal',
      'service.internal',
      '127.0.0.1',
      '[::1]',
    ];
    for (const host of blockedHosts) {
      assert.equal(isBlockedHostname(host), true, `Expected hostname ${host} to be blocked`);
    }

    assert.equal(isBlockedHostname('kb.example.com'), false);
    assert.equal(isBlockedHostname('static.cdn.example.org'), false);
  });

  it('rejects disallowed schemes, HTTP by default, and URL userinfo', async () => {
    const guard = new KbSsrfGuard({
      lookup: async () => [{ address: '93.184.216.34', family: 4 }],
    });

    const badSchemeUrls = [
      'http://kb.example.com/pack.jsonl',
      'file:///etc/passwd',
      'ftp://kb.example.com/pack.jsonl',
      'gopher://kb.example.com/1',
      'javascript:alert(1)',
      'data:text/plain,hello',
    ];
    for (const url of badSchemeUrls) {
      await assert.rejects(() => guard.assertUrlAllowed(url), { code: 'KB_SSRF_BLOCKED_SCHEME' });
    }

    await assert.rejects(
      () => guard.assertUrlAllowed('https://user:pass@kb.example.com/pack.jsonl'),
      { code: 'KB_SSRF_USERINFO' }
    );
    await assert.rejects(
      () => guard.assertUrlAllowed('https://user@kb.example.com/pack.jsonl'),
      { code: 'KB_SSRF_USERINFO' }
    );

    // Explicit allowHttp enables http:
    const httpGuard = new KbSsrfGuard({
      allowHttp: true,
      lookup: async () => [{ address: '93.184.216.34', family: 4 }],
    });
    const ok = await httpGuard.assertUrlAllowed('http://kb.example.com/pack.jsonl');
    assert.equal(ok.origin, 'http://kb.example.com');
  });

  it('blocks DNS rebinding when any resolved IP falls in a denied range', async () => {
    const guard = new KbSsrfGuard({
      lookup: async (hostname) => {
        if (hostname === 'rebind-mixed.example.com') {
          return [
            { address: '93.184.216.34', family: 4 },
            { address: '169.254.169.254', family: 4 },
          ];
        }
        if (hostname === 'rebind-v6.example.com') {
          return [{ address: '::ffff:127.0.0.1', family: 6 }];
        }
        return [{ address: '93.184.216.34', family: 4 }];
      },
    });

    await assert.rejects(
      () => guard.assertUrlAllowed('https://rebind-mixed.example.com/v1/catalog/heads'),
      { code: 'KB_SSRF_BLOCKED_IP' }
    );
    await assert.rejects(
      () => guard.assertUrlAllowed('https://rebind-v6.example.com/v1/catalog/heads'),
      { code: 'KB_SSRF_BLOCKED_IP' }
    );

    const allowed = await guard.assertUrlAllowed('https://clean.example.com/v1/catalog/heads');
    assert.deepEqual(allowed.resolvedIps, ['93.184.216.34']);
  });

  it('enforces exact origin allowlists', async () => {
    const guard = new KbSsrfGuard({
      allowlist: ['https://kb.example.com/some/path'],
      lookup: async () => [{ address: '93.184.216.34', family: 4 }],
    });

    const ok = await guard.assertUrlAllowed('https://kb.example.com/v1/catalog/heads');
    assert.equal(ok.origin, 'https://kb.example.com');

    await assert.rejects(
      () => guard.assertUrlAllowed('https://kb.example.com:8443/v1/catalog/heads'),
      { code: 'KB_SSRF_ORIGIN_DENIED' }
    );
    await assert.rejects(
      () => guard.assertUrlAllowed('https://other.example.com/v1/catalog/heads'),
      { code: 'KB_SSRF_ORIGIN_DENIED' }
    );

    // Empty allowlist denies everything
    const denyAll = new KbSsrfGuard({
      allowlist: [],
      lookup: async () => [{ address: '93.184.216.34', family: 4 }],
    });
    await assert.rejects(
      () => denyAll.assertUrlAllowed('https://kb.example.com/v1/catalog/heads'),
      { code: 'KB_SSRF_ORIGIN_DENIED' }
    );
  });

  it('blocks automatic HTTP redirects by default and strips sensitive headers on cross-origin hops', async () => {
    const seenCalls = [];
    const mockFetch = async (url, init) => {
      seenCalls.push({ url, init });
      if (url === 'https://a.example.com/start') {
        return {
          status: 302,
          headers: new Headers({ location: 'https://b.example.com/final' }),
        };
      }
      return {
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        json: async () => ({ ok: true }),
      };
    };

    // Default maxRedirects=0 blocks 302
    const strictGuard = new KbSsrfGuard({
      allowlist: ['https://a.example.com', 'https://b.example.com'],
      lookup: async () => [{ address: '93.184.216.34', family: 4 }],
      fetch: mockFetch,
    });

    await assert.rejects(
      () =>
        strictGuard.safeFetch('https://a.example.com/start', {
          redirect: 'follow', // caller override must be ignored
          headers: { Authorization: 'Bearer secret-val', Accept: 'application/json' },
        }),
      { code: 'KB_SSRF_REDIRECT_BLOCKED' }
    );
    assert.equal(seenCalls[0].init.redirect, 'manual');

    // When maxRedirects > 0, cross-origin redirect strips Authorization/Cookie/tokens
    seenCalls.length = 0;
    const hopGuard = new KbSsrfGuard({
      allowlist: ['https://a.example.com', 'https://b.example.com'],
      maxRedirects: 2,
      lookup: async () => [{ address: '93.184.216.34', family: 4 }],
      fetch: mockFetch,
    });

    const resp = await hopGuard.safeFetch('https://a.example.com/start', {
      headers: {
        Authorization: 'Bearer secret-val',
        Cookie: 'sid=123',
        'X-Api-Key': 'k-999',
        Accept: 'application/json',
      },
    });
    assert.equal(resp.status, 200);
    assert.equal(seenCalls.length, 2);
    assert.equal(seenCalls[0].init.headers.Authorization, 'Bearer secret-val');
    assert.equal(seenCalls[1].init.headers.Authorization, undefined);
    assert.equal(seenCalls[1].init.headers.Cookie, undefined);
    assert.equal(seenCalls[1].init.headers['X-Api-Key'], undefined);
    assert.equal(seenCalls[1].init.headers.Accept, 'application/json');

    // Redirect targeting private IP / metadata is rejected even with maxRedirects > 0
    const evilRedirectGuard = new KbSsrfGuard({
      maxRedirects: 2,
      lookup: async () => [{ address: '93.184.216.34', family: 4 }],
      fetch: async () => ({
        status: 302,
        headers: new Headers({ location: 'https://169.254.169.254/latest/meta-data/' }),
      }),
    });
    await assert.rejects(
      () => evilRedirectGuard.safeFetch('https://a.example.com/start'),
      { code: 'KB_SSRF_BLOCKED_IP' }
    );
  });

  it('extractOrigin, buildOriginPinnedHeaders, and TLS verification enforcement behave deterministically', () => {
    assert.equal(extractOrigin('https://kb.example.com:8443/a/b'), 'https://kb.example.com:8443');

    const sameOriginHeaders = buildOriginPinnedHeaders(
      'https://kb.example.com',
      'https://kb.example.com/v1/packs',
      { Authorization: 'Bearer tok', 'X-Custom': 'yes' }
    );
    assert.equal(sameOriginHeaders.Authorization, 'Bearer tok');
    assert.equal(sameOriginHeaders['X-Custom'], 'yes');

    const crossOriginHeaders = buildOriginPinnedHeaders(
      'https://kb.example.com',
      'https://cdn.example.net/v1/packs',
      { Authorization: 'Bearer tok', 'X-Custom': 'yes', 'X-Auth-Token': 'abc' }
    );
    assert.equal(crossOriginHeaders.Authorization, undefined);
    assert.equal(crossOriginHeaders['X-Auth-Token'], undefined);
    assert.equal(crossOriginHeaders['X-Custom'], 'yes');

    assert.throws(
      () => new KbSsrfGuard({ tls: { rejectUnauthorized: false } }),
      /rejectUnauthorized/
    );
    const guard = new KbSsrfGuard();
    assert.equal(guard.getTlsOptions().rejectUnauthorized, true);
    assert.match(LINK_LOCAL_METADATA_CIDR, /169\.254/);
  });

  it('canonicalizes non-standard IPv4 literals in isBlockedHostname and blocks RFC 8215 64:ff9b:1::/48', () => {
    for (const trickyHost of [
      '0177.0.0.1',
      '0x7f000001',
      '2130706433',
      '127.1',
      '0x7f.0.0.1',
      '0',
      '2852039166',
      '0xa9fea9fe',
      '0177.0.0.1.',
    ]) {
      assert.equal(
        isBlockedHostname(trickyHost),
        true,
        `Expected non-canonical IPv4 host '${trickyHost}' to be blocked`
      );
    }

    for (const nat64Local of [
      '64:ff9b:1::1',
      '64:ff9b:1::93.184.216.34',
      '64:ff9b:1:abcd::1',
      '64:ff9b:1:ffff:ffff:ffff:ffff:ffff',
    ]) {
      assert.equal(
        isBlockedIp(nat64Local),
        true,
        `Expected RFC 8215 local-use NAT64 address '${nat64Local}' to be blocked`
      );
    }

    // Well-known NAT64 (64:ff9b::/96) with a public IPv4 target remains allowed
    assert.equal(isBlockedIp('64:ff9b::93.184.216.34'), false);
  });

  it('uses pinned node:http/https socket lookup (no DNS rebinding TOCTOU) and wires custom tlsConfig CA bundle', async () => {
    // 1. Verify safeFetch calls lookup exactly ONCE per hop and passes resolvedIps into _pinnedNodeFetch
    let lookupCalls = 0;
    const pinnedInvocations = [];
    const rebindGuard = new KbSsrfGuard({
      lookup: async () => {
        lookupCalls += 1;
        if (lookupCalls === 1) {
          return [{ address: '93.184.216.34', family: 4 }];
        }
        // Second DNS lookup would rebind to metadata IP — must NEVER be invoked for hop 1
        return [{ address: '169.254.169.254', family: 4 }];
      },
    });
    rebindGuard._pinnedNodeFetch = async (url, init, checkResult) => {
      pinnedInvocations.push({ url, init, resolvedIps: checkResult.resolvedIps });
      return new Response(JSON.stringify({ pinned: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };

    const rebindResp = await rebindGuard.safeFetch('https://rebind-target.invalid/v1/heads', {
      headers: { Accept: 'application/json' },
    });
    assert.equal(lookupCalls, 1);
    assert.equal(pinnedInvocations.length, 1);
    assert.deepEqual(pinnedInvocations[0].resolvedIps, ['93.184.216.34']);
    assert.equal(rebindResp instanceof Response, true);
    assert.deepEqual(await rebindResp.json(), { pinned: true });

    // 2. Verify real node:http pinned socket lookup connects unresolvable hostname strictly to pinned IP
    const httpServer = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        if (req.url === '/empty') {
          res.writeHead(204);
          res.end();
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json', 'X-Echo-Host': req.headers.host ?? '' });
        res.end(
          JSON.stringify({
            method: req.method,
            url: req.url,
            body: Buffer.concat(chunks).toString('utf8'),
          })
        );
      });
    });
    await new Promise((resolve) => httpServer.listen(0, '127.0.0.1', resolve));

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-ssrf-tls-'));
    let httpsServer = null;
    try {
      const httpPort = httpServer.address().port;
      const httpGuard = new KbSsrfGuard({ allowHttp: true });

      const postResp = await httpGuard._pinnedNodeFetch(
        `http://pinned-unresolvable.invalid:${httpPort}/submit`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ hello: 'pinned' }),
        },
        { resolvedIps: ['127.0.0.1'] }
      );
      assert.equal(postResp instanceof Response, true);
      assert.equal(postResp.status, 200);
      assert.equal(postResp.headers.get('x-echo-host'), `pinned-unresolvable.invalid:${httpPort}`);
      const postJson = await postResp.json();
      assert.equal(postJson.method, 'POST');
      assert.equal(postJson.body, '{"hello":"pinned"}');

      const emptyResp = await httpGuard._pinnedNodeFetch(
        `http://pinned-unresolvable.invalid:${httpPort}/empty`,
        { method: 'GET', headers: {} },
        { resolvedIps: ['127.0.0.1'] }
      );
      assert.equal(emptyResp.status, 204);

      // 3. Verify real node:https applies custom tlsConfig CA bundle + SNI servername + pinned lookup
      const { keyPem, certPem } = createEphemeralSelfSignedCert('pinned-tls.invalid');
      const caPath = path.join(tmpDir, 'custom-ca.pem');
      fs.writeFileSync(caPath, certPem, 'utf8');

      httpsServer = https.createServer({ key: keyPem, cert: certPem }, (_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ tlsVerified: true }));
      });
      await new Promise((resolve) => httpsServer.listen(0, '127.0.0.1', resolve));
      const httpsPort = httpsServer.address().port;

      // Without custom CA, rejectUnauthorized:true MUST fail TLS verification
      const defaultTlsGuard = new KbSsrfGuard();
      await assert.rejects(() =>
        defaultTlsGuard._pinnedNodeFetch(
          `https://pinned-tls.invalid:${httpsPort}/secure`,
          { method: 'GET', headers: {} },
          { resolvedIps: ['127.0.0.1'] }
        )
      );

      // With custom CA bundle, pinned HTTPS succeeds and returns a standard Web Response
      const customCaGuard = new KbSsrfGuard({ caFile: caPath });
      const tlsResp = await customCaGuard._pinnedNodeFetch(
        `https://pinned-tls.invalid:${httpsPort}/secure`,
        { method: 'GET', headers: {} },
        { resolvedIps: ['127.0.0.1'] }
      );
      assert.equal(tlsResp instanceof Response, true);
      assert.equal(tlsResp.status, 200);
      assert.deepEqual(await tlsResp.json(), { tlsVerified: true });
    } finally {
      await new Promise((resolve) => httpServer.close(resolve));
      if (httpsServer) {
        await new Promise((resolve) => httpsServer.close(resolve));
      }
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
