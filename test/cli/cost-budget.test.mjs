import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  CORE_MCP_TOOLS,
  CORE_TOOL_COUNT,
  CORE_TOOL_NAMES,
} from '../../src/mcp/tools.mjs';
import {
  COLD_START_P95_MAX_MS,
  ENTRY_DENSITY_MAX_BYTES,
  P50_MAX_BYTES,
  P95_MAX_BYTES,
  REGRESSION_MAX_RATIO,
  RSS_10K_MAX_MB,
  RSS_AFTER_QUERIES_MAX_MB,
  RSS_START_MAX_MB,
  TOOLS_LIST_MAX_BYTES,
} from '../../scripts/check-cost-budget.mjs';
import { SCALE_TOTAL_ENTRIES, buildScaleFixture } from '../../scripts/lib/cost-fixture.mjs';

const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));

test('PA-048: tools/list carries the 14 core tools within the 8,192 B compact ceiling', () => {
  assert.equal(CORE_TOOL_COUNT, 14);
  assert.equal(CORE_TOOL_NAMES.length, 14);
  for (const name of ['kb_context', 'kb_source_update', 'kb_source_doctor']) {
    assert.equal(CORE_TOOL_NAMES.includes(name), true, `missing ${name}`);
  }
  const bytes = Buffer.byteLength(JSON.stringify({ tools: CORE_MCP_TOOLS }), 'utf8');
  assert.ok(bytes <= TOOLS_LIST_MAX_BYTES, `tools/list ${bytes} B exceeds ${TOOLS_LIST_MAX_BYTES} B`);
  assert.equal(TOOLS_LIST_MAX_BYTES, 8192);
  assert.equal(ENTRY_DENSITY_MAX_BYTES, 250);
  assert.equal(P50_MAX_BYTES, 4096);
  assert.equal(P95_MAX_BYTES, 8192);
  assert.equal(COLD_START_P95_MAX_MS, process.platform === 'win32' ? 500 : 200);
  assert.equal(RSS_START_MAX_MB, 70);
  assert.equal(RSS_AFTER_QUERIES_MAX_MB, 100);
  assert.equal(RSS_10K_MAX_MB, 128);
  assert.equal(REGRESSION_MAX_RATIO, 0.1);
});

test('PA-048: cost fixture builds 1,000 entries and the budget script passes every ceiling', () => {
  assert.equal(SCALE_TOTAL_ENTRIES, 1000);
  const fixture = buildScaleFixture();
  try {
    assert.equal(fixture.entryCount, 1000);
    assert.equal(fixture.packs.length, 10);
  } finally {
    fixture.cleanup();
  }

  const res = spawnSync(process.execPath, [path.join(REPO_ROOT, 'scripts', 'check-cost-budget.mjs'), '--json'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout: 90000,
  });
  assert.equal(res.status, 0, res.stderr || res.stdout);
  const report = JSON.parse(res.stdout);
  assert.equal(report.ok, true, JSON.stringify(report.failures));
  assert.equal(report.metrics.callCount, 63);
  assert.ok(report.metrics.toolsListBytes <= TOOLS_LIST_MAX_BYTES);
  assert.ok(report.metrics.entryDensityBytes <= ENTRY_DENSITY_MAX_BYTES);
  assert.ok(report.metrics.warmP50 <= P50_MAX_BYTES);
  assert.ok(report.metrics.warmP95 <= P95_MAX_BYTES);
  assert.ok(report.metrics.coldP95 <= COLD_START_P95_MAX_MS);
  assert.ok(report.metrics.rssStartMb <= RSS_START_MAX_MB);
  assert.ok(report.metrics.rssAfterQueriesMb <= RSS_AFTER_QUERIES_MAX_MB);
  assert.ok(report.metrics.rss10kMb <= RSS_10K_MAX_MB);
  assert.equal(typeof report.metrics.explicitReadP95, 'number');
  assert.equal(typeof report.metrics.structuredJsonPayloadBytes, 'number');
  assert.equal(Array.isArray(report.deterministicMetrics), true);
  assert.equal(report.deterministicMetrics.includes('coldP95'), false);
  assert.equal(report.deterministicMetrics.includes('rssStartMb'), false);
  assert.equal(report.hostJitterMetrics.includes('coldP95'), true);
  assert.equal(typeof report.baselineDeltas.coldP95.delta, 'number');
  const baseline = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'scripts', 'lib', 'cost-baseline.json'), 'utf8'));
  for (const key of ['coldP50', 'coldP95', 'rssStartMb', 'rssAfterQueriesMb', 'rss10kMb']) {
    assert.equal(typeof baseline.metrics[key], 'number');
  }
  assert.ok(baseline.metrics.rssStartMb < RSS_START_MAX_MB);
  assert.ok(baseline.metrics.coldP95 < COLD_START_P95_MAX_MS);
});
