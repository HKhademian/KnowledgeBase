#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { createRequestHandler } from '../src/mcp/stdio-server.mjs';
import { CORE_MCP_TOOLS, createCoreToolDispatcher } from '../src/mcp/tools.mjs';
import { buildScaleFixture, createScaleKbHome } from './lib/cost-fixture.mjs';

export const TOOLS_LIST_MAX_BYTES = 8_192;
export const ENTRY_DENSITY_MAX_BYTES = 250;
export const P50_MAX_BYTES = 4_096;
export const P95_MAX_BYTES = 8_192;
export const COLD_START_P95_MAX_MS = process.platform === 'win32' ? 500 : 200;
export const RSS_START_MAX_MB = 70;
export const RSS_AFTER_QUERIES_MAX_MB = 100;
export const RSS_10K_MAX_MB = 128;
export const REGRESSION_MAX_RATIO = 0.1;
export const KB_READ_MAX_BYTES_LIMIT = 16_384;
export const STRUCTURED_JSON_MODE_FLAG = 'structured-json';
export const DETERMINISTIC_RATCHET_METRICS = Object.freeze([
  'toolsListBytes',
  'entryDensityBytes',
  'warmP50',
  'warmP95',
  'explicitReadP95',
]);
// Host timing and process RSS fluctuate with scheduler load and allocator state;
// they are enforced by their hard ceilings and reported as deltas against the
// real stored baseline instead of a strict 1.10x regression ratio.
export const HOST_JITTER_METRICS = Object.freeze([
  'coldP50',
  'coldP95',
  'rssStartMb',
  'rssAfterQueriesMb',
  'rss10kMb',
]);
export const EXPLICIT_READ_P95_MAX_BYTES = KB_READ_MAX_BYTES_LIMIT;

const REPO_ROOT = fileURLToPath(new URL('../', import.meta.url));
const BASELINE_PATH = path.join(REPO_ROOT, 'scripts', 'lib', 'cost-baseline.json');

function percentile(values, p) {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(p * sorted.length) - 1));
  return sorted[idx];
}

function mb(bytes) {
  return bytes / (1024 * 1024);
}

function measureEntryDensity(fixture) {
  let total = 0;
  let rows = 0;
  for (const pack of fixture.packs) {
    const file = path.join(pack.dir, 'index', 'entries.jsonl');
    const text = fs.readFileSync(file, 'utf8');
    for (const line of text.split('\n')) {
      if (!line.trim()) continue;
      const row = JSON.parse(line);
      delete row.sha256;
      delete row.byteLength;
      total += Buffer.byteLength(JSON.stringify(row), 'utf8');
      rows += 1;
    }
  }
  return total / Math.max(rows, 1);
}

function measureColdStart(samples = 8) {
  const bin = path.join(REPO_ROOT, 'bin', 'kb.mjs');
  const times = [];
  for (let i = 0; i < samples; i += 1) {
    const start = process.hrtime.bigint();
    const res = spawnSync(process.execPath, [bin, '--version'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 5000,
    });
    if (res.status !== 0) {
      throw new Error(`Cold CLI start failed: ${res.stderr ?? res.error}`);
    }
    times.push(Number(process.hrtime.bigint() - start) / 1e6);
  }
  return {
    coldP50: percentile(times, 0.5),
    coldP95: percentile(times, 0.95),
  };
}

function measureDaemonRss(pack0Dir) {
  const serverUrl = pathToFileURL(path.join(REPO_ROOT, 'src', 'daemon', 'server.mjs')).href;
  const clientUrl = pathToFileURL(path.join(REPO_ROOT, 'src', 'daemon', 'client.mjs')).href;
  const script = `
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createDaemonServer } from ${JSON.stringify(serverUrl)};
import { createDaemonClient } from ${JSON.stringify(clientUrl)};
const base = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-rss-'));
const kbHome = path.join(base, 'home');
const tmpRoot = path.join(base, 'tmp');
fs.mkdirSync(kbHome, { mode: 0o700 });
fs.mkdirSync(tmpRoot, { mode: 0o700 });
const server = createDaemonServer({ kbHome, tmpRoot });
try {
  await server.start();
  const client = createDaemonClient({ kbHome, tmpRoot, timeoutMs: 5_000 });
  const rssStart = process.memoryUsage().rss;
  await client.reloadIndex('scale-00', { packDir: ${JSON.stringify(pack0Dir)} });
  await client.queryIndex('scale-00', { text: 'scale', limit: 20 });
  const rssAfterQueries = process.memoryUsage().rss;
  const makeEntries = (prefix, count) => Array.from({ length: count }, (_, i) => ({
    id: 't/' + prefix + i,
    packId: 't',
    sourceId: 't',
    trust: 'local',
    effectiveTrust: 'local',
    title: 'T' + i,
    category: 'c',
    tags: [],
    phrases: [],
    updatedAt: '2026-12-30T10:00:00Z',
    byteLength: 100,
  }));
  await client.reloadIndex('tenk-a', { entries: makeEntries('a', 5000) });
  await client.reloadIndex('tenk-b', { entries: makeEntries('b', 5000) });
  await client.queryIndex('tenk-a', { limit: 20 });
  await client.queryIndex('tenk-b', { limit: 20 });
  const rss10k = process.memoryUsage().rss;
  await client.shutdown();
  await server.waitForExit();
  console.log(JSON.stringify({ rssStart, rssAfterQueries, rss10k }));
} catch (err) {
  console.error(String(err && err.stack ? err.stack : err));
  process.exitCode = 1;
} finally {
  try { await server.stop(); } catch {}
  try { fs.rmSync(base, { recursive: true, force: true }); } catch {}
}
`;
  const res = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
    encoding: 'utf8',
    timeout: 30000,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: process.env,
  });
  if (res.status !== 0) {
    throw new Error(`Daemon RSS probe failed: ${res.stderr || res.error}`);
  }
  const line = String(res.stdout ?? '')
    .split('\n')
    .map((entry) => entry.trim())
    .filter(Boolean)
    .pop();
  const parsed = JSON.parse(line);
  return {
    rssStartMb: mb(parsed.rssStart),
    rssAfterQueriesMb: mb(parsed.rssAfterQueries),
    rss10kMb: mb(parsed.rss10k),
  };
}

async function measureBenchmark(fixture, kbHome) {
  const dispatcher = createCoreToolDispatcher({
    home: kbHome,
    env: process.env,
    useDaemon: false,
  });
  const handler = createRequestHandler({
    dispatcher,
    version: '0.1.0',
    env: {},
    log: () => {},
  });
  const bytesList = [];
  let toolsListBytes = 0;
  let nextId = 1;
  const callRpc = async (method, params = undefined) => {
    const response = await handler({
      jsonrpc: '2.0',
      id: nextId++,
      method,
      ...(params !== undefined ? { params } : {}),
    });
    if (response.error) throw new Error(`${method} failed: ${JSON.stringify(response.error)}`);
    return response.result;
  };
  const wireBytesOf = (result) => {
    let bytes = Buffer.byteLength(result.content?.[0]?.text ?? '', 'utf8');
    if (result._meta && result._meta.kb) {
      bytes += Buffer.byteLength(JSON.stringify(result._meta.kb), 'utf8');
    }
    for (const part of result.content?.slice(1) ?? []) {
      bytes += Buffer.byteLength(part.text ?? '', 'utf8');
    }
    return bytes;
  };
  const callTool = async (name, args = {}) => {
    const result = await callRpc('tools/call', { name, arguments: args });
    if (result.isError) throw new Error(`${name} failed: ${result.content?.[0]?.text}`);
    bytesList.push(wireBytesOf(result));
    return result;
  };

  const initResult = await callRpc('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'cost', version: '1' } });
  bytesList.push(Buffer.byteLength(JSON.stringify(initResult), 'utf8'));
  const toolsListResult = await callRpc('tools/list');
  toolsListBytes = Buffer.byteLength(JSON.stringify({ tools: toolsListResult.tools ?? CORE_MCP_TOOLS }), 'utf8');
  bytesList.push(toolsListBytes);
  await callTool('kb_sources_list', {});

  const packIds = fixture.packs.map((p) => p.packId);
  for (const packId of packIds) {
    await callTool('kb_search', { sourceId: packId });
  }
  for (const packId of packIds) {
    await callTool('kb_search', { sourceId: packId, text: 'scale entry', limit: 20 });
  }
  for (let i = 0; i < 5; i += 1) {
    await callTool('kb_search', { sourceId: packIds[i], phrase: `scale phrase ${i} 1` });
  }
  for (const packId of packIds) {
    await callTool('kb_read', { sourceId: packId, entryId: `${packId}/entry-000`, outline: true });
  }
  for (const packId of packIds) {
    await callTool('kb_read', { sourceId: packId, entryId: `${packId}/entry-001`, section: 'overview' });
  }
  for (const packId of packIds) {
    await callTool('kb_read', { sourceId: packId, entryId: `${packId}/entry-001`, lineRange: '3:8' });
  }
  for (let i = 0; i < 5; i += 1) {
    await callTool('kb_context', { budget: 2000, sourceId: packIds[i] });
  }

  const structuredHandler = createRequestHandler({
    dispatcher,
    version: '0.1.0',
    env: {},
    structuredJson: true,
    log: () => {},
  });
  await structuredHandler({
    jsonrpc: '2.0',
    id: nextId++,
    method: 'initialize',
    params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'cost', version: '1' } },
  });
  const structuredRes = await structuredHandler({
    jsonrpc: '2.0',
    id: nextId++,
    method: 'tools/call',
    params: { name: 'kb_search', arguments: { sourceId: packIds[0], text: 'scale entry', limit: 20 } },
  });
  const structuredJsonPayloadBytes = Buffer.byteLength(
    JSON.stringify(structuredRes.result.structuredContent ?? {}),
    'utf8'
  );

  const explicitBytes = [];
  for (let i = 0; i < 3; i += 1) {
    const res = await callRpc('tools/call', {
      name: 'kb_read',
      arguments: { sourceId: packIds[0], entryId: `${packIds[0]}/entry-000`, maxBytes: KB_READ_MAX_BYTES_LIMIT },
    });
    if (res.isError) throw new Error(`explicit kb_read failed: ${res.content?.[0]?.text}`);
    explicitBytes.push(Buffer.byteLength(res.content?.[0]?.text ?? '', 'utf8'));
  }
  return {
    bytesList,
    toolsListBytes,
    structuredJsonPayloadBytes,
    explicitReadBytes: explicitBytes,
  };
}

export async function runCostBudgetAsync(options = {}) {
  const fixture = buildScaleFixture();
  try {
    const kbHome = createScaleKbHome(fixture);
    const entryDensityBytes = measureEntryDensity(fixture);
    const bench = await measureBenchmark(fixture, kbHome);
    const cold = measureColdStart();
    const rss = measureDaemonRss(fixture.packs[0].dir);
    const warmP50 = percentile(bench.bytesList, 0.5);
    const warmP95 = percentile(bench.bytesList, 0.95);
    const explicitReadP95 = percentile(bench.explicitReadBytes, 0.95);
    const metrics = {
      toolsListBytes: bench.toolsListBytes,
      entryDensityBytes: Math.round(entryDensityBytes * 10) / 10,
      warmP50,
      warmP95,
      callCount: bench.bytesList.length,
      structuredJsonPayloadBytes: bench.structuredJsonPayloadBytes,
      explicitReadP95,
      coldP50: Math.round(cold.coldP50 * 10) / 10,
      coldP95: Math.round(cold.coldP95 * 10) / 10,
      rssStartMb: Math.round(rss.rssStartMb * 10) / 10,
      rssAfterQueriesMb: Math.round(rss.rssAfterQueriesMb * 10) / 10,
      rss10kMb: Math.round(rss.rss10kMb * 10) / 10,
    };
    const failures = [];
    const check = (name, actual, ceiling, unit = 'B') => {
      if (actual > ceiling) failures.push(`${name}=${actual}${unit} exceeds ${ceiling}${unit}`);
    };
    check('tools/list', metrics.toolsListBytes, TOOLS_LIST_MAX_BYTES);
    check('D1 entry density', metrics.entryDensityBytes, ENTRY_DENSITY_MAX_BYTES);
    check('warm P50', metrics.warmP50, P50_MAX_BYTES);
    check('warm P95', metrics.warmP95, P95_MAX_BYTES);
    check('explicit read P95', metrics.explicitReadP95, EXPLICIT_READ_P95_MAX_BYTES);
    check('cold start P95', metrics.coldP95, COLD_START_P95_MAX_MS, 'ms');
    check('daemon RSS start', metrics.rssStartMb, RSS_START_MAX_MB, 'MB');
    check('daemon RSS after queries', metrics.rssAfterQueriesMb, RSS_AFTER_QUERIES_MAX_MB, 'MB');
    check('daemon RSS 10k', metrics.rss10kMb, RSS_10K_MAX_MB, 'MB');
    if (bench.bytesList.length !== 63) {
      failures.push(`benchmark call mix must contain 63 calls (got ${bench.bytesList.length})`);
    }
    let baseline = null;
    const baselineDeltas = {};
    if (fs.existsSync(BASELINE_PATH) && !options.writeBaseline) {
      baseline = JSON.parse(fs.readFileSync(BASELINE_PATH, 'utf8'));
      for (const key of DETERMINISTIC_RATCHET_METRICS) {
        const baseValue = baseline.metrics?.[key];
        if (typeof baseValue !== 'number' || typeof metrics[key] !== 'number') continue;
        if (metrics[key] > baseValue * (1 + REGRESSION_MAX_RATIO)) {
          failures.push(`${key}=${metrics[key]} regressed over baseline ${baseValue} by more than 10%`);
        }
      }
      for (const [key, baseValue] of Object.entries(baseline.metrics ?? {})) {
        if (typeof baseValue !== 'number' || typeof metrics[key] !== 'number') continue;
        baselineDeltas[key] = {
          baseline: baseValue,
          current: metrics[key],
          delta: Math.round((metrics[key] - baseValue) * 10) / 10,
        };
      }
    }
    const report = {
      ok: failures.length === 0,
      metrics,
      ceilings: {
        toolsListBytes: TOOLS_LIST_MAX_BYTES,
        entryDensityBytes: ENTRY_DENSITY_MAX_BYTES,
        warmP50: P50_MAX_BYTES,
        warmP95: P95_MAX_BYTES,
        explicitReadP95: EXPLICIT_READ_P95_MAX_BYTES,
        coldP95: COLD_START_P95_MAX_MS,
        rssStartMb: RSS_START_MAX_MB,
        rssAfterQueriesMb: RSS_AFTER_QUERIES_MAX_MB,
        rss10kMb: RSS_10K_MAX_MB,
        regressionMaxRatio: REGRESSION_MAX_RATIO,
      },
      deterministicMetrics: [...DETERMINISTIC_RATCHET_METRICS],
      hostJitterMetrics: [...HOST_JITTER_METRICS],
      baselineDeltas,
      failures,
    };
    if (options.writeBaseline) {
      fs.writeFileSync(BASELINE_PATH, `${JSON.stringify({ schemaVersion: 1, metrics }, null, 2)}\n`, 'utf8');
    }
    return report;
  } finally {
    fixture.cleanup();
  }
}

export async function runCostBudgetReport(options = {}) {
  const report = await runCostBudgetAsync(options);
  return report;
}

export { runCostBudgetAsync as runCostBudget };

const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  try {
    const writeBaseline = process.argv.includes('--write-baseline');
    const json = process.argv.includes('--json');
    const report = await runCostBudgetAsync({ writeBaseline });
    if (json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      const m = report.metrics;
      console.log(
        `check-cost-budget: ${report.ok ? 'OK' : 'FAILED'} tools/list=${m.toolsListBytes} B D1=${m.entryDensityBytes} B warmP50=${m.warmP50} B warmP95=${m.warmP95} B explicitReadP95=${m.explicitReadP95} B structured=${m.structuredJsonPayloadBytes} B`
      );
      console.log(
        `  coldP50=${m.coldP50} ms coldP95=${m.coldP95} ms rssStart=${m.rssStartMb} MB rssAfterQueries=${m.rssAfterQueriesMb} MB rss10k=${m.rss10kMb} MB calls=${m.callCount}`
      );
      for (const key of HOST_JITTER_METRICS) {
        const delta = report.baselineDeltas?.[key];
        if (delta) {
          console.log(`  delta ${key}=${delta.current} vs baseline ${delta.baseline} (delta ${delta.delta})`);
        }
      }
      for (const failure of report.failures) console.error(`  FAIL ${failure}`);
    }
    process.exit(report.ok ? 0 : 1);
  } catch (err) {
    console.error(`check-cost-budget: ERROR ${err.stack ?? err.message}`);
    process.exit(1);
  }
}
