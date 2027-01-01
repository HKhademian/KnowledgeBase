import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { ENTRY_DENSITY_MAX_BYTES, lintPack } from '../../scripts/check-prose-in-json.mjs';
import { serializeLine1Header } from '../../src/core/header.mjs';
import { parseJsonl, serializeJsonl } from '../../src/core/jsonl.mjs';
import { HASH_ROW_SCHEMA, validateSchema } from '../../src/core/schemas.mjs';
import { createGitDriver, initLocalBareRepo } from '../../src/drivers/git-driver.mjs';
import { INDEX_KINDS, computePackIndexProjections } from '../../src/drivers/normalize.mjs';
import { createStaticDriver } from '../../src/drivers/static-driver.mjs';
import {
  ByteRangeError,
  computeSummaryRange,
  formatContentRange,
  parseHttpRangeHeader,
  readHeaderSlice,
  readSummarySlice,
  verifyEntryDigest,
} from '../../src/pack/byte-range.mjs';
import { buildPackIndexes, computeEntrySha256 } from '../../src/pack/indexer.mjs';
import { readEntryHeaderFromPack, readEntrySummaryFromPack } from '../../src/pack/query.mjs';
import { createRestApiServer } from '../../src/server/rest-api-router.mjs';
import { KbStorage_File } from '../../src/storage/file-adapter.mjs';

const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));
const KB_DOCS_FIXTURE_DIR = path.join(REPO_ROOT, 'test', 'fixtures', 'kb-docs-pack');
const ISO_TS = '2026-12-31T09:00:00Z';

async function withTempDir(prefix, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  try {
    return await fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function createLoopbackGuard(allowedOrigin) {
  return {
    async assertUrlAllowed(rawUrl) {
      const parsed = new URL(rawUrl);
      if (parsed.origin !== allowedOrigin) {
        const err = new Error(`Origin denied: ${parsed.origin}`);
        err.code = 'KB_SSRF_ORIGIN_DENIED';
        throw err;
      }
      return { url: parsed.toString(), origin: parsed.origin, hostname: parsed.hostname, resolvedIps: ['127.0.0.1'] };
    },
    async safeFetch(rawUrl, init = {}) {
      const check = await this.assertUrlAllowed(rawUrl);
      return fetch(check.url, { ...init, redirect: 'manual' });
    },
  };
}

test('PA-076: HASH_ROW_SCHEMA is strict, zero-prose, and validates ranges', () => {
  assert.equal(HASH_ROW_SCHEMA.additionalProperties, false);
  assert.ok(INDEX_KINDS.includes('hashes'));

  const valid = {
    id: 'kb-docs/sample-entry',
    sha256: 'a'.repeat(64),
    byteLength: 34000,
    headerBytes: 180,
    summaryRange: [180, 420],
  };
  assert.equal(validateSchema('hashRow', valid).ok, true);
  assert.equal(validateSchema('hashRow', { ...valid, summary: 'nope' }).ok, false);
  assert.equal(validateSchema('hashRow', { ...valid, headerBytes: 34001 }).ok, false);
  assert.equal(validateSchema('hashRow', { ...valid, summaryRange: [400, 400] }).ok, false);
  assert.equal(validateSchema('hashRow', { ...valid, summaryRange: [10, 34001] }).ok, false);

  const proj = computePackIndexProjections(
    'kb-docs',
    'official',
    [
      {
        entryId: 'kb-docs/sample-entry',
        meta: {
          id: 'kb-docs/sample-entry',
          title: 'Sample Entry',
          category: 'guide',
          tags: ['alpha'],
          phrases: ['sample entry'],
          updatedAt: ISO_TS,
          sha256: 'a'.repeat(64),
          byteLength: 240,
        },
        bodyMd: '## Summary\n\nShort summary line.\n\n## Details\n\nMore prose.\n',
        tombstoned: false,
      },
    ],
    [],
    []
  );
  assert.equal(typeof proj.serialized.hashes, 'string');
  const rows = parseJsonl(proj.serialized.hashes, { schema: 'hashRow' });
  assert.equal(rows.length, 1);
  assert.ok(Array.isArray(rows[0].summaryRange));
  assert.ok(rows[0].headerBytes > 0 && rows[0].headerBytes < rows[0].byteLength);
});

test('PA-076: readHeaderSlice and readSummarySlice eliminate full-file reads on 34 KB docs', async () => {
  await withTempDir('kb-byterange-', async (packDir) => {
    const bodyPadding = 'Detailed operational guidance paragraph for range read test.\n'.repeat(600);
    const bodyMd = `## Summary\n\nCompact summary for fast partial retrieval.\n\n## Details\n\n${bodyPadding}`;
    const docText = serializeLine1Header(
      {
        id: 'range-pack/large-doc',
        title: 'Large Document Range Test',
        category: 'guide',
        tags: ['range'],
        phrases: ['byte range read'],
        updatedAt: ISO_TS,
      },
      bodyMd,
      { packId: 'range-pack' }
    );
    assert.ok(Buffer.byteLength(docText, 'utf8') > 34_000, 'doc must exceed 34 KB');

    const noSummaryText = serializeLine1Header(
      {
        id: 'range-pack/no-summary',
        title: 'No Summary Section',
        category: 'guide',
        tags: ['fallback'],
        phrases: ['summary fallback'],
        updatedAt: ISO_TS,
      },
      '# Heading\n\nFirst paragraph fallback summary text.\n\nMore content.\n',
      { packId: 'range-pack' }
    );

    fs.writeFileSync(
      path.join(packDir, 'pack.jsonl'),
      serializeJsonl([
        {
          schemaVersion: 1,
          packId: 'range-pack',
          title: 'Range Pack',
          version: '1.0.0',
          trust: 'official',
          entryCount: 2,
          updatedAt: ISO_TS,
        },
      ]),
      'utf8'
    );
    const largePath = path.join(packDir, 'large-doc.md');
    fs.writeFileSync(largePath, docText, 'utf8');
    fs.writeFileSync(path.join(packDir, 'no-summary.md'), noSummaryText, 'utf8');

    const built = buildPackIndexes(packDir);
    assert.equal(fs.existsSync(path.join(packDir, 'index', 'hashes.jsonl')), true);
    const hashRows = parseJsonl(fs.readFileSync(path.join(packDir, 'index', 'hashes.jsonl')), {
      schema: 'hashRow',
    });
    const largeHash = hashRows.find((r) => r.id === 'range-pack/large-doc');
    const fallbackHash = hashRows.find((r) => r.id === 'range-pack/no-summary');

    assert.ok(largeHash);
    assert.ok(largeHash.headerBytes > 0);
    assert.equal(largeHash.byteLength, Buffer.byteLength(docText, 'utf8'));
    assert.ok(Array.isArray(largeHash.summaryRange));

    const headerRes = await readHeaderSlice(largePath, largeHash, { packId: 'range-pack' });
    assert.equal(headerRes.header.id, 'range-pack/large-doc');
    assert.equal(headerRes.bytesRead, largeHash.headerBytes);
    assert.ok(headerRes.bytesRead / largeHash.byteLength < 0.01, 'header read must be < 1% of 34 KB doc');

    const summaryRes = await readSummarySlice(largePath, largeHash);
    assert.equal(summaryRes.fallback, false);
    assert.match(summaryRes.summaryMd, /Compact summary for fast partial retrieval/);
    assert.ok(summaryRes.bytesRead < 200);

    // Query module helpers also use partial reads
    const queryHeader = await readEntryHeaderFromPack(packDir, 'range-pack/large-doc');
    assert.equal(queryHeader.header.id, 'range-pack/large-doc');
    assert.equal(queryHeader.bytesRead, largeHash.headerBytes);
    const querySummary = await readEntrySummaryFromPack(packDir, 'range-pack/large-doc');
    assert.equal(querySummary.fallback, false);
    assert.match(querySummary.summaryMd, /Compact summary for fast partial retrieval/);

    // Missing ## Summary omits summaryRange and falls back to deriveSummary
    assert.equal(fallbackHash.summaryRange, undefined);
    const fallbackSummary = await readSummarySlice(path.join(packDir, 'no-summary.md'), fallbackHash);
    assert.equal(fallbackSummary.fallback, true);
    assert.equal(fallbackSummary.summaryMd, 'First paragraph fallback summary text.');

    // No .hash files emitted anywhere
    const allFiles = fs.readdirSync(packDir, { recursive: true }).map(String);
    assert.equal(allFiles.some((f) => f.endsWith('.hash')), false);
  });
});

test('PA-076: 7-row kb-docs fixture preserves entry-density (D1) on entries.jsonl and validates hashes.jsonl', async () => {
  await withTempDir('kb-docs-7-', (packDir) => {
    for (const name of ['agent-instructions.md', 'locks.md', 'README.md', 'skill.md']) {
      fs.copyFileSync(path.join(KB_DOCS_FIXTURE_DIR, name), path.join(packDir, name));
    }

    const extraDocs = [
      {
        file: 'decisions/0001-catalog-naming.md',
        id: 'kb-docs/decisions/0001-catalog-naming',
        title: 'ADR 0001 Catalog Naming',
        category: 'decision',
        tags: ['adr', 'naming'],
        phrases: ['catalog naming'],
        body: '## Summary\n\nDefines catalog naming rules.\n\n## Decision\n\nUse lowercase slugs.\n',
      },
      {
        file: 'decisions/0002-storage-split.md',
        id: 'kb-docs/decisions/0002-storage-split',
        title: 'ADR 0002 Storage Split',
        category: 'decision',
        tags: ['adr', 'storage'],
        phrases: ['storage split'],
        body: '## Summary\n\nSeparates derived indexes from source Markdown.\n',
      },
      {
        file: 'decisions/0003-byte-ranges.md',
        id: 'kb-docs/decisions/0003-byte-ranges',
        title: 'ADR 0003 Byte Ranges',
        category: 'decision',
        tags: ['adr', 'perf'],
        phrases: ['byte ranges'],
        body: '## Summary\n\nRecords byte ranges in derived hashes.jsonl.\n',
      },
    ];
    fs.mkdirSync(path.join(packDir, 'decisions'), { recursive: true });
    for (const doc of extraDocs) {
      fs.writeFileSync(
        path.join(packDir, ...doc.file.split('/')),
        serializeLine1Header(
          {
            id: doc.id,
            title: doc.title,
            category: doc.category,
            tags: doc.tags,
            phrases: doc.phrases,
            updatedAt: ISO_TS,
          },
          doc.body,
          { packId: 'kb-docs' }
        ),
        'utf8'
      );
    }

    fs.writeFileSync(
      path.join(packDir, 'pack.jsonl'),
      serializeJsonl([
        {
          schemaVersion: 1,
          packId: 'kb-docs',
          title: 'KnowledgeBase Docs Pack',
          version: '1.0.0',
          trust: 'official',
          entryCount: 7,
          updatedAt: ISO_TS,
        },
      ]),
      'utf8'
    );

    const built = buildPackIndexes(packDir);
    assert.equal(built.entries.length, 7);
    assert.equal(built.hashes.length, 7);

    // entries.jsonl must NOT contain headerBytes or summaryRange
    for (const row of built.entries) {
      assert.equal('headerBytes' in row, false);
      assert.equal('summaryRange' in row, false);
    }

    // Check D1 entry-density via lintPack (entries.jsonl <= 250 B/row)
    const lintRes = lintPack(packDir);
    const densityFindings = lintRes.findings.filter((f) => f.rule === 'entry-density');
    assert.equal(densityFindings.length, 0, JSON.stringify(densityFindings));

    // Confirm raw entry-density average explicitly
    let total = 0;
    for (const row of built.entries) {
      const copy = { ...row };
      delete copy.sha256;
      delete copy.byteLength;
      total += Buffer.byteLength(JSON.stringify(copy), 'utf8');
    }
    const avg = total / built.entries.length;
    assert.ok(avg <= ENTRY_DENSITY_MAX_BYTES, `entry-density ${avg} > ${ENTRY_DENSITY_MAX_BYTES}`);

    // Validate hashes.jsonl against HASH_ROW_SCHEMA
    const hashRows = parseJsonl(fs.readFileSync(path.join(packDir, 'index', 'hashes.jsonl')), {
      schema: 'hashRow',
    });
    assert.equal(hashRows.length, 7);
    for (const h of hashRows) {
      assert.equal(validateSchema('hashRow', h).ok, true);
    }
  });
});

test('PA-076 / SEC-ROM-11: tampered body throws KB_ENTRY_DIGEST_MISMATCH across static, git, and verifyEntryDigest', async () => {
  await withTempDir('kb-sec-rom-11-', async (root) => {
    const packDir = path.join(root, 'pack');
    const bareDir = path.join(root, 'bare.git');
    fs.mkdirSync(packDir, { recursive: true });

    const header = {
      id: 'tamper-pack/policy',
      title: 'Security Policy',
      category: 'security',
      tags: ['sec'],
      phrases: ['security policy'],
      updatedAt: ISO_TS,
    };
    const originalBody = '## Summary\n\nOriginal immutable content.\n';
    const originalDoc = serializeLine1Header(header, originalBody, { packId: 'tamper-pack' });
    fs.writeFileSync(
      path.join(packDir, 'pack.jsonl'),
      serializeJsonl([
        {
          schemaVersion: 1,
          packId: 'tamper-pack',
          title: 'Tamper Pack',
          version: '1.0.0',
          trust: 'official',
          entryCount: 1,
          updatedAt: ISO_TS,
        },
      ]),
      'utf8'
    );
    fs.writeFileSync(path.join(packDir, 'policy.md'), originalDoc, 'utf8');
    const built = buildPackIndexes(packDir);
    const expectedSha = built.entries[0].sha256;

    // Direct helper check
    assert.throws(
      () => verifyEntryDigest(Buffer.from('tampered', 'utf8'), expectedSha, 'policy.md'),
      (err) => err instanceof ByteRangeError && err.code === 'KB_ENTRY_DIGEST_MISMATCH'
    );

    // Tamper body on disk without rebuilding index
    const tamperedDoc = serializeLine1Header(header, '## Summary\n\nTampered body content!\n', {
      packId: 'tamper-pack',
    });
    fs.writeFileSync(path.join(packDir, 'policy.md'), tamperedDoc, 'utf8');

    const staticFs = createStaticDriver({
      id: 'tamper-fs',
      backend: 'static',
      transport: 'static-fs',
      uri: packDir,
      trust: 'official',
      mode: 'ro',
    });
    await assert.rejects(
      () => staticFs.readEntry('tamper-pack/policy', { includeBody: true }),
      (err) => err.code === 'KB_ENTRY_DIGEST_MISMATCH'
    );

    // Git-local with tampered blob and stale index/entries.jsonl
    await initLocalBareRepo(bareDir);
    const workDir = path.join(root, 'work');
    fs.cpSync(packDir, workDir, { recursive: true });
    execFileSync('git', ['init', '-b', 'main'], { cwd: workDir, stdio: 'ignore' });
    execFileSync('git', ['add', '--all'], { cwd: workDir, stdio: 'ignore' });
    execFileSync(
      'git',
      ['-c', 'user.name=KB', '-c', 'user.email=kb@local.invalid', 'commit', '-m', 'tampered'],
      { cwd: workDir, stdio: 'ignore' }
    );
    execFileSync('git', ['push', bareDir, 'HEAD:refs/heads/main'], { cwd: workDir, stdio: 'ignore' });
    execFileSync('git', ['symbolic-ref', 'HEAD', 'refs/heads/main'], { cwd: bareDir, stdio: 'ignore' });

    const gitDriver = createGitDriver({
      id: 'tamper-git',
      backend: 'git',
      transport: 'git-local',
      uri: bareDir,
      trust: 'official',
      mode: 'ro',
    });
    await assert.rejects(
      () => gitDriver.readEntry('tamper-pack/policy', { includeBody: true }),
      (err) => err.code === 'KB_ENTRY_DIGEST_MISMATCH'
    );
  });
});

test('PA-076: rest-api-router serves HTTP 206 Content-Range and Accept-Ranges, consumed by static-http', async () => {
  await withTempDir('kb-http-range-', async (root) => {
    const storageDir = path.join(root, 'storage');
    fs.mkdirSync(storageDir, { recursive: true });
    const storage = new KbStorage_File(storageDir);
    const header = {
      id: 'net-pack/doc',
      title: 'Network Range Doc',
      category: 'guide',
      tags: ['http'],
      phrases: ['http range'],
      updatedAt: ISO_TS,
    };
    const bodyMd = '## Summary\n\nRange over HTTP works cleanly.\n\n## More\n\nExtra text.\n';
    const docText = serializeLine1Header(header, bodyMd, { packId: 'net-pack' });
    const docBytes = Buffer.from(docText, 'utf8');
    const sha = 'b'.repeat(40);
    await storage.writeEntryShard('net-pack', sha, [
      {
        entryId: 'net-pack/doc',
        meta: {
          ...header,
          path: 'doc.md',
          sha256: computeEntrySha256(docBytes),
          byteLength: docBytes.byteLength,
        },
        bodyMd,
        tombstoned: false,
      },
    ]);
    await storage.putRepoHead(
      {
        sourceKey: 'net-pack',
        activeSha: sha,
        trust: 'official',
        packJson: {
          schemaVersion: 1,
          packId: 'net-pack',
          title: 'Net Pack',
          version: '1.0.0',
          trust: 'official',
          entryCount: 1,
          updatedAt: ISO_TS,
        },
        updatedAt: ISO_TS,
      },
      null
    );

    const restServer = createRestApiServer({
      storage,
      authenticate: async () => ({ principalId: 'tester', trust: 'official' }),
      authorize: async () => true,
      sourceKeys: ['net-pack'],
    });
    await new Promise((resolve) => restServer.listen(0, '127.0.0.1', resolve));
    const port = restServer.address().port;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      const rangeHeader = 'bytes=0-19';
      const partialRes = await fetch(`${baseUrl}/v1/packs/net-pack/entries/net-pack%2Fdoc`, {
        headers: { Range: rangeHeader },
      });
      assert.equal(partialRes.status, 206);
      assert.equal(partialRes.headers.get('accept-ranges'), 'bytes');
      assert.equal(partialRes.headers.get('content-range'), formatContentRange(0, 19, docBytes.byteLength));
      const slice = Buffer.from(await partialRes.arrayBuffer());
      assert.equal(slice.byteLength, 20);
      assert.equal(slice.equals(docBytes.subarray(0, 20)), true);

      const badRangeRes = await fetch(`${baseUrl}/v1/packs/net-pack/entries/net-pack%2Fdoc`, {
        headers: { Range: `bytes=${docBytes.byteLength + 10}-${docBytes.byteLength + 20}` },
      });
      assert.equal(badRangeRes.status, 416);

      assert.deepEqual(parseHttpRangeHeader('bytes=0-9', 100), { start: 0, end: 9 });
      assert.deepEqual(parseHttpRangeHeader('bytes=-10', 100), { start: 90, end: 99 });

      // static-http partial range read test
      const packDir = path.join(root, 'static-pack');
      fs.mkdirSync(packDir, { recursive: true });
      fs.writeFileSync(
        path.join(packDir, 'pack.jsonl'),
        serializeJsonl([
          {
            schemaVersion: 1,
            packId: 'net-pack',
            title: 'Net Pack',
            version: '1.0.0',
            trust: 'official',
            entryCount: 1,
            updatedAt: ISO_TS,
          },
        ]),
        'utf8'
      );
      fs.writeFileSync(path.join(packDir, 'doc.md'), docText, 'utf8');
      buildPackIndexes(packDir);

      const staticServer = http.createServer((req, res) => {
        const rel = decodeURIComponent((req.url ?? '/').replace(/^\/+/, ''));
        const abs = path.join(packDir, ...rel.split('/'));
        if (!fs.existsSync(abs)) {
          res.writeHead(404);
          res.end();
          return;
        }
        const buf = fs.readFileSync(abs);
        const parsed = parseHttpRangeHeader(req.headers.range, buf.byteLength);
        if (parsed && !parsed.unsatisfiable) {
          const part = buf.subarray(parsed.start, parsed.end + 1);
          res.writeHead(206, {
            'Accept-Ranges': 'bytes',
            'Content-Range': formatContentRange(parsed.start, parsed.end, buf.byteLength),
            'Content-Length': String(part.byteLength),
          });
          res.end(part);
          return;
        }
        res.writeHead(200, { 'Accept-Ranges': 'bytes', 'Content-Length': String(buf.byteLength) });
        res.end(buf);
      });
      await new Promise((resolve) => staticServer.listen(0, '127.0.0.1', resolve));
      const staticUrl = `http://127.0.0.1:${staticServer.address().port}`;
      try {
        const driver = createStaticDriver(
          {
            id: 'net-static',
            backend: 'static',
            transport: 'static-http',
            uri: staticUrl,
            trust: 'official',
            mode: 'ro',
          },
          { allowHttp: true, ssrfGuard: createLoopbackGuard(staticUrl) }
        );
        const hdr = await driver.readEntryHeader('net-pack/doc');
        assert.equal(hdr.status, 206);
        assert.equal(hdr.header.id, 'net-pack/doc');
        const sum = await driver.readEntrySummary('net-pack/doc');
        assert.equal(sum.status, 206);
        assert.match(sum.summaryMd, /Range over HTTP works cleanly/);
        assert.equal(computeSummaryRange(docBytes) !== null, true);
      } finally {
        await new Promise((resolve) => staticServer.close(resolve));
      }
    } finally {
      await new Promise((resolve) => restServer.close(resolve));
    }
  });
});
