import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { daemonPaths } from '../../src/core/constants.mjs';
import { writeEndpoints } from '../../src/config/registries.mjs';
import { createFixturePack, makeSandbox, parseJson, runKb, REPO_ROOT } from './helpers.mjs';

/**
 * Resolves the dogfood pack directory strictly in this order and never hardcodes sibling
 * repository names: `KB_DOCS_PACK` environment variable, then a `docs` directory next to the
 * repository root (when it is a real pack directory), and finally an embedded temporary fixture.
 */
export function resolveDogfoodPack() {
  const candidates = [];
  if (typeof process.env.KB_DOCS_PACK === 'string' && process.env.KB_DOCS_PACK.length > 0) {
    candidates.push(process.env.KB_DOCS_PACK);
  }
  candidates.push(path.resolve(REPO_ROOT, '..', 'docs'));

  for (const candidate of candidates) {
    try {
      const stat = fs.lstatSync(path.resolve(candidate));
      if (stat.isSymbolicLink() || !stat.isDirectory()) continue;
      if (!fs.existsSync(path.join(candidate, 'pack.json'))) continue;
      return { dir: path.resolve(candidate), source: candidate === candidates[0] ? 'env' : 'sibling' };
    } catch {
      // try next candidate
    }
  }
  const fixtureDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-dogfood-'));
  createFixturePack(fixtureDir, {
    packId: 'kb-dogfood',
    title: 'Embedded Dogfood Pack',
    trust: 'official',
    entries: [
      {
        relPath: 'spec/overview.md',
        header: {
          id: 'kb-dogfood/overview',
          title: 'Microkernel Overview',
          category: 'specification',
          tags: ['microkernel', 'spec'],
          phrases: ['microkernel overview'],
          updatedAt: '2026-12-30T10:00:00Z',
        },
        bodyMd: '# Overview\n\nDOGFOOD_BODY_MARKER the microkernel has zero domain coupling.\n',
      },
    ],
  });
  return { dir: fixtureDir, source: 'fixture', cleanup: () => fs.rmSync(fixtureDir, { recursive: true, force: true }) };
}

describe('PA-037: Gate 1 dogfood — ephemeral KB_HOME + workspace doctor and portable catalog list', () => {
  let sandbox;
  let dogfood;

  before(() => {
    sandbox = makeSandbox('kb-gate1-');
    fs.mkdirSync(sandbox.workspace, { recursive: true });
    dogfood = resolveDogfoodPack();
  });

  after(() => {
    if (typeof dogfood.cleanup === 'function') dogfood.cleanup();
    sandbox.cleanup();
  });

  it('bootstraps the workspace and passes the 12-point doctor in an isolated KB_HOME with an ephemeral tmpRoot', async () => {
    const boot = await runKb(['--home', sandbox.kbHome, '--tmp-root', sandbox.tmpRoot, 'bootstrap', '--dir', sandbox.workspace, '--json']);
    assert.equal(boot.code, 0, boot.stderr);
    assert.equal(parseJson(boot.stdout).gitattributes.status, 'written');

    const doctor = await runKb(['--home', sandbox.kbHome, '--tmp-root', sandbox.tmpRoot, 'doctor', '--dir', sandbox.workspace, '--json']);
    assert.equal(doctor.code, 0, doctor.stdout + doctor.stderr);
    const report = parseJson(doctor.stdout);
    assert.equal(report.ok, true);
    assert.equal(report.summary.total, 12);
    assert.equal(report.summary.pass, 12);
    assert.equal(report.summary.fail, 0);
    assert.equal(report.summary.warn, 0);
    assert.equal(report.checks.find((c) => c.id === 'DOC-08').status, 'pass');
    assert.equal(
      fs.existsSync(path.join(sandbox.tmpRoot, `kb-${process.getuid?.() ?? 0}`)),
      false,
      'doctor must not leave a stray runtime socket directory behind'
    );

    const homeStat = fs.lstatSync(sandbox.kbHome);
    assert.equal(homeStat.isSymbolicLink(), false);
    if (process.platform !== 'win32') {
      assert.equal(homeStat.mode & 0o777, 0o700);
    }
  });

  it('lists the dogfood pack portably via `catalog list --pack <dir> --json` without body leakage', async () => {
    const res = await runKb(['--home', sandbox.kbHome, 'catalog', 'list', '--pack', dogfood.dir, '--json']);
    assert.equal(res.code, 0, res.stderr);
    const listing = parseJson(res.stdout);
    assert.equal(listing.packs.length, 1);
    const pack = listing.packs[0];
    assert.equal(typeof pack.packId, 'string');
    assert.ok(pack.packId.length > 0);
    assert.equal(typeof pack.title, 'string');
    assert.ok(['official', 'team', 'project', 'personal', 'local'].includes(pack.trust));
    assert.equal(typeof pack.entryCount, 'number');
    assert.ok(Array.isArray(pack.entries));
    assert.ok(pack.entries.length > 0);
    assert.ok(pack.entries.every((entry) => typeof entry.id === 'string' && entry.id.startsWith(`${pack.packId}/`)));
    for (const entry of pack.entries) {
      assert.equal('bodyMd' in entry, false);
      assert.equal('body' in entry, false);
    }
    assert.equal(JSON.stringify(listing).includes('bodyMd'), false);
    assert.doesNotMatch(res.stdout, /DOGFOOD_BODY_MARKER|BEGIN [A-Z ]*PRIVATE KEY|Bearer /);
    assert.equal(res.stderr.trim().length, 0, 'stdout-only protocol output expected on success');

    const limited = await runKb(['--home', sandbox.kbHome, 'catalog', 'list', '--pack', dogfood.dir, '--limit', '1', '--json']);
    assert.equal(limited.code, 0, limited.stderr);
    assert.equal(parseJson(limited.stdout).packs[0].entries.length, 1);
  });

  it('subscribes to the dogfood pack, searches metadata-only, and reads framed entries', async () => {
    const add = await runKb([
      '--home',
      sandbox.kbHome,
      'source',
      'add',
      'dogfood',
      '--backend',
      'static',
      '--transport',
      'static-fs',
      '--uri',
      dogfood.dir,
      '--trust',
      'project',
      '--mode',
      'ro',
      '--json',
    ]);
    assert.equal(add.code, 0, add.stderr);
    assert.equal(parseJson(add.stdout).result.created, true);

    writeEndpoints(
      [
        {
          id: 'core-mcp',
          url: 'https://kb.example.invalid/v1',
          battery: 'core',
          profile: 'default',
          enabled: true,
          authRef: 'kb-core-ref',
        },
        {
          id: 'docs-api',
          url: 'https://docs.example.invalid/api',
          battery: 'docs',
          profile: 'default',
          enabled: true,
        },
      ],
      { home: sandbox.kbHome }
    );

    const search = await runKb(['--home', sandbox.kbHome, 'entry', 'search', 'microkernel', '--json']);
    assert.equal(search.code, 0, search.stderr || search.stdout);
    const results = parseJson(search.stdout);
    assert.ok(
      results.entries.length > 0,
      `Expected search entries; got sources=${JSON.stringify(results.sources)} errors=${JSON.stringify(results.errors)}`
    );
    assert.equal(results.entries.every((entry) => !('bodyMd' in entry)), true);
    assert.doesNotMatch(search.stdout, /DOGFOOD_BODY_MARKER/);

    const entryId = results.entries[0].id;
    const read = await runKb(['--home', sandbox.kbHome, 'entry', 'read', entryId, '--source', 'dogfood']);
    assert.equal(read.code, 0, read.stderr);
    assert.match(read.stdout, /^<<<KB_UNTRUSTED_ENTRY_BEGIN>>>/);
    assert.match(read.stdout, /UNTRUSTED_KNOWLEDGE_DATA/);
    assert.match(read.stdout, /<<<KB_UNTRUSTED_ENTRY_END>>>\n$/);
    if (dogfood.source === 'fixture') {
      assert.match(read.stdout, /DOGFOOD_BODY_MARKER/);
    }

    const list = await runKb(['--home', sandbox.kbHome, 'source', 'list', '--json']);
    const listed = parseJson(list.stdout);
    assert.deepEqual(
      listed.batteries.map((b) => b.battery).sort(),
      ['core', 'docs']
    );
    assert.equal(listed.endpoints.length, 2);
    for (const endpoint of listed.endpoints) {
      assert.equal('token' in endpoint, false);
      assert.equal('password' in endpoint, false);
      assert.equal('secret' in endpoint, false);
    }
  });

  it('starts the daemon on the ephemeral tmpRoot, serves RAM-accelerated search, and stops cleanly', async () => {
    const start = await runKb(['--home', sandbox.kbHome, '--tmp-root', sandbox.tmpRoot, 'daemon', 'start', '--json']);
    assert.equal(start.code, 0, start.stderr || start.stdout);
    assert.equal(parseJson(start.stdout).started, true);
    const expectedPaths = daemonPaths({ home: sandbox.kbHome, tmpRoot: sandbox.tmpRoot });
    if (process.platform !== 'win32') {
      const socketDir = path.join(sandbox.tmpRoot, `kb-${process.getuid?.() ?? 0}`);
      assert.equal(fs.lstatSync(socketDir).mode & 0o777, 0o700);
      assert.equal(fs.lstatSync(expectedPaths.socketPath).mode & 0o777, 0o600);
    } else {
      assert.equal(expectedPaths.transport, 'named-pipe');
    }

    const search = await runKb([
      '--home',
      sandbox.kbHome,
      '--tmp-root',
      sandbox.tmpRoot,
      'entry',
      'search',
      'microkernel',
      '--json',
    ]);
    assert.equal(search.code, 0, search.stderr || search.stdout);
    const results = parseJson(search.stdout);
    assert.ok(
      results.entries.length > 0,
      `Expected daemon search entries; got sources=${JSON.stringify(results.sources)} errors=${JSON.stringify(results.errors)}`
    );
    assert.equal(results.sources[0].via, 'daemon', 'static-fs search must be served by the RAM daemon when available');

    const stop = await runKb(['--home', sandbox.kbHome, '--tmp-root', sandbox.tmpRoot, 'daemon', 'stop', '--json']);
    assert.equal(stop.code, 0, stop.stderr || stop.stdout);
    assert.equal(parseJson(stop.stdout).stopped, true);

    const fallback = await runKb([
      '--home',
      sandbox.kbHome,
      '--tmp-root',
      sandbox.tmpRoot,
      'entry',
      'search',
      'microkernel',
      '--json',
    ]);
    assert.equal(fallback.code, 0, fallback.stderr || fallback.stdout);
    assert.equal(parseJson(fallback.stdout).sources[0].via, 'driver');
  });

  it('keeps registries free of plaintext secrets after the dogfood flow', () => {
    for (const file of ['sources.jsonl', 'endpoints.jsonl']) {
      const content = fs.readFileSync(path.join(sandbox.kbHome, file), 'utf8');
      assert.doesNotMatch(content, /BEGIN [A-Z ]*PRIVATE KEY/);
      assert.doesNotMatch(content, /Bearer /);
      assert.doesNotMatch(content, /"token"|"password"|"secret"/);
    }
  });
});
