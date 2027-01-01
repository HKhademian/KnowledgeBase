import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { canonicalManifestPayload, serializeReleaseBundle } from '../../src/updater/ed25519-updater.mjs';
import { formatVersionString } from '../../src/core/version.mjs';
import { createFixturePack, firstJsonLine, makeSandbox, parseJson, runKb } from './helpers.mjs';

const PKG_VERSION = JSON.parse(fs.readFileSync(new URL('../../package.json', import.meta.url), 'utf8')).version;
const EXPECTED_VERSION_STRING = formatVersionString();
const REMOTE_ARGS = [
  'source',
  'add',
  'team-remote',
  '--backend',
  'git',
  '--transport',
  'git-remote',
  '--uri',
  'https://kb.invalid/team/pack.git',
  '--trust',
  'team',
  '--mode',
  'ro',
];

describe('PA-035: bin/kb.mjs launcher & kb CLI (TC-P1-07)', () => {
  let sandbox;
  let packDir;
  let secondHome;

  before(() => {
    sandbox = makeSandbox('kb-cli-');
    secondHome = path.join(sandbox.root, 'other-home');
    fs.mkdirSync(secondHome, { mode: 0o700 });
    packDir = path.join(sandbox.root, 'fixture-pack');
    createFixturePack(packDir, { trust: 'team' });
  });

  after(() => {
    sandbox.cleanup();
  });

  it('runs via execFile semantics (shell: false, windowsHide: true) and prints --version / --help', async () => {
    const version = await runKb(['--version']);
    assert.equal(version.code, 0);
    assert.equal(version.stdout.trim(), EXPECTED_VERSION_STRING);

    const help = await runKb(['--help']);
    assert.equal(help.code, 0);
    for (const command of ['catalog list', 'source', 'entry', 'sync', 'bootstrap', 'doctor', 'update', 'daemon', 'mcp', '--home', 'KB_HOME', '--pack']) {
      assert.match(help.stdout, new RegExp(command.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
    }

    const noArgs = await runKb([]);
    assert.equal(noArgs.code, 2, 'missing command must be a usage error (exit 2)');

    const unknown = await runKb(['frobnicate']);
    assert.equal(unknown.code, 2);
    assert.match(unknown.stderr, /Unknown command/);
  });

  it('resolves KB home with --home > KB_HOME > ~/.kb precedence', async () => {
    const viaEnv = await runKb(['source', 'init', 'env-src', '--dir', path.join(sandbox.root, 'env.git')], {
      env: { KB_HOME: secondHome },
    });
    assert.equal(viaEnv.code, 0, viaEnv.stderr);
    assert.equal(fs.existsSync(path.join(secondHome, 'sources.jsonl')), true);
    assert.equal(fs.existsSync(path.join(sandbox.kbHome, 'sources.jsonl')), false);

    const viaFlag = await runKb(
      ['--home', sandbox.kbHome, 'source', 'init', 'flag-src', '--dir', path.join(sandbox.root, 'flag.git')],
      { env: { KB_HOME: secondHome } }
    );
    assert.equal(viaFlag.code, 0, viaFlag.stderr);
    const flagSources = fs.readFileSync(path.join(sandbox.kbHome, 'sources.jsonl'), 'utf8');
    assert.match(flagSources, /"id":"flag-src"/);
    assert.doesNotMatch(fs.readFileSync(path.join(secondHome, 'sources.jsonl'), 'utf8'), /flag-src/);

    const list = await runKb(['--home', sandbox.kbHome, 'source', 'list', '--json']);
    assert.deepEqual(
      parseJson(list.stdout).sources.map((s) => s.id).sort(),
      ['flag-src']
    );
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(path.join(sandbox.kbHome, 'sources.jsonl')).mode & 0o777, 0o600);
    }
  });

  it('lists a local pack via `catalog list --pack <dir> --json` with metadata-only entries', async () => {
    const res = await runKb(['--home', sandbox.kbHome, 'catalog', 'list', '--pack', packDir, '--json']);
    assert.equal(res.code, 0, res.stderr);
    const listing = parseJson(res.stdout);
    assert.equal(listing.packs.length, 1);
    const pack = listing.packs[0];
    assert.equal(pack.packId, 'fixture-pack');
    assert.equal(pack.title, 'Fixture Pack');
    assert.equal(pack.trust, 'local');
    assert.equal(pack.entryCount, 2);
    assert.equal(pack.transport, 'static-fs');
    assert.deepEqual(
      pack.entries.map((e) => e.id).sort(),
      ['fixture-pack/alpha', 'fixture-pack/beta']
    );
    assert.equal(pack.entries.every((e) => !('bodyMd' in e)), true);
    assert.doesNotMatch(res.stdout, /ALPHA_BODY_PROSE_MARKER|BETA_BODY_PROSE_MARKER/);
    assert.match(pack.activeSha, /^[0-9a-f]{64}$/);

    const human = await runKb(['--home', sandbox.kbHome, 'catalog', 'list', '--pack', packDir]);
    assert.equal(human.code, 0);
    assert.match(human.stdout, /fixture-pack\s+trust=local\s+entries=2/);
    assert.doesNotMatch(human.stdout, /BODY_PROSE_MARKER/);

    const symlink = path.join(sandbox.root, 'pack-link');
    fs.symlinkSync(packDir, symlink);
    const rejected = await runKb(['--home', sandbox.kbHome, 'catalog', 'list', '--pack', symlink, '--json']);
    assert.equal(rejected.code, 1);
    assert.equal(parseJson(rejected.stdout).error.code, 'KB_SYMLINK_REJECTED');
  });

  it('lists subscribed sources in the catalog and supports local source add', async () => {
    const add = await runKb([
      '--home',
      sandbox.kbHome,
      'source',
      'add',
      'fixture',
      '--backend',
      'static',
      '--transport',
      'static-fs',
      '--uri',
      packDir,
      '--trust',
      'project',
      '--mode',
      'ro',
      '--tag',
      'docs',
      '--json',
    ]);
    assert.equal(add.code, 0, add.stderr);
    assert.equal(parseJson(add.stdout).result.created, true);

    const list = await runKb(['--home', sandbox.kbHome, 'catalog', 'list', '--json']);
    assert.equal(list.code, 0, list.stderr);
    const ids = parseJson(list.stdout).packs.map((p) => p.sourceId).sort();
    assert.deepEqual(ids, ['fixture', 'flag-src']);
    const fixture = parseJson(list.stdout).packs.find((p) => p.sourceId === 'fixture');
    assert.equal(fixture.trust, 'project');
    assert.equal(fixture.entryCount, 2);
    assert.equal(fixture.entries.some((e) => 'bodyMd' in e), false);
    assert.doesNotMatch(list.stdout, /BODY_PROSE_MARKER/);

    const secrets = fs.readFileSync(path.join(sandbox.kbHome, 'sources.jsonl'), 'utf8');
    assert.doesNotMatch(secrets, /token|password|secret/i);

    const userinfo = await runKb([
      '--home',
      sandbox.kbHome,
      'source',
      'add',
      'creds',
      '--backend',
      'git',
      '--transport',
      'git-remote',
      '--uri',
      'https://user:pass@kb.invalid/x.git',
      '--trust',
      'team',
      '--mode',
      'ro',
      '--dry-run',
      '--json',
    ]);
    assert.equal(userinfo.code, 1);
    assert.equal(parseJson(userinfo.stdout).error.code, 'KB_SSRF_USERINFO');
  });

  it('supports source pin and toggle', async () => {
    const pin = await runKb(['--home', sandbox.kbHome, 'source', 'pin', 'flag-src', 'main', '--json']);
    assert.equal(pin.code, 0, pin.stderr);
    assert.equal(parseJson(pin.stdout).source.pinnedRef, 'main');

    const unsafe = await runKb(['--home', sandbox.kbHome, '--json', 'source', 'pin', 'flag-src', '--', 'main..evil']);
    assert.equal(unsafe.code, 1);
    assert.equal(parseJson(unsafe.stdout).error.code, 'KB_GIT_INVALID_REF');
    const injected = await runKb(['--home', sandbox.kbHome, '--json', 'source', 'pin', 'flag-src', '--', '--upload-pack=evil']);
    assert.equal(injected.code, 1);
    assert.equal(parseJson(injected.stdout).error.code, 'KB_INVALID_TOOL_ARGS');

    const clear = await runKb(['--home', sandbox.kbHome, 'source', 'pin', 'flag-src', '--clear', '--json']);
    assert.equal(clear.code, 0);
    assert.equal(parseJson(clear.stdout).source.pinnedRef, null);

    const off = await runKb(['--home', sandbox.kbHome, 'source', 'toggle', 'fixture', 'off', '--json']);
    assert.equal(off.code, 0);
    assert.equal(parseJson(off.stdout).source.enabled, false);
    const listOff = await runKb(['--home', sandbox.kbHome, 'catalog', 'list', '--json']);
    assert.equal(parseJson(listOff.stdout).packs.some((p) => p.sourceId === 'fixture'), false);
    const on = await runKb(['--home', sandbox.kbHome, 'source', 'toggle', 'fixture', 'on']);
    assert.equal(on.code, 0);
    assert.match(on.stdout, /fixture enabled/);
  });

  it('requires the 2-step dryRunToken wall for remote source add and remove (SEC-P1-06)', async () => {
    const base = ['--home', sandbox.kbHome, ...REMOTE_ARGS];

    const noToken = await runKb([...base, '--json']);
    assert.equal(noToken.code, 1);
    assert.equal(parseJson(noToken.stdout).error.code, 'KB_TOKEN_MISSING');
    assert.equal(fs.readFileSync(path.join(sandbox.kbHome, 'sources.jsonl'), 'utf8').includes('team-remote'), false);

    const dry = await runKb([...base, '--dry-run', '--json']);
    assert.equal(dry.code, 0, dry.stderr);
    const preview = parseJson(dry.stdout);
    assert.equal(preview.dryRun, true);
    assert.equal(preview.requiresConfirmation, true);
    assert.equal(preview.preview.remote, true);
    assert.equal(preview.preview.origin, 'https://kb.invalid');
    assert.match(preview.dryRunToken, /^[0-9a-f]{64}$/);
    assert.equal(preview.preview.source.id, 'team-remote');
    assert.equal('driverDryRunToken' in JSON.parse(JSON.stringify(preview.preview)), false);
    assert.equal(
      fs.readFileSync(path.join(sandbox.kbHome, 'sources.jsonl'), 'utf8').includes('team-remote'),
      false,
      'dry-run must not persist the source'
    );

    const altered = await runKb([...base, '--trust', 'official', '--dry-run-token', preview.dryRunToken, '--json']);
    assert.equal(altered.code, 1);
    assert.equal(parseJson(altered.stdout).error.code, 'KB_TOKEN_MISMATCH');

    const confirmed = await runKb([...base, '--dry-run-token', preview.dryRunToken, '--json']);
    assert.equal(confirmed.code, 0, confirmed.stderr);
    const confirmPayload = parseJson(confirmed.stdout);
    assert.equal(confirmPayload.confirmed, true);
    assert.equal(confirmPayload.result.created, true);
    assert.equal(confirmPayload.result.source.transport, 'git-remote');

    const replay = await runKb([...base, '--dry-run-token', preview.dryRunToken, '--json']);
    assert.equal(replay.code, 1);
    assert.equal(parseJson(replay.stdout).error.code, 'KB_TOKEN_REPLAY');

    const removeNoToken = await runKb(['--home', sandbox.kbHome, 'source', 'remove', 'team-remote', '--json']);
    assert.equal(removeNoToken.code, 1);
    assert.equal(parseJson(removeNoToken.stdout).error.code, 'KB_TOKEN_MISSING');

    const removeDry = await runKb(['--home', sandbox.kbHome, 'source', 'remove', 'team-remote', '--dry-run', '--json']);
    assert.equal(removeDry.code, 0);
    const removeToken = parseJson(removeDry.stdout).dryRunToken;
    const removed = await runKb([
      '--home',
      sandbox.kbHome,
      'source',
      'remove',
      'team-remote',
      '--dry-run-token',
      removeToken,
      '--json',
    ]);
    assert.equal(removed.code, 0, removed.stderr);
    assert.equal(parseJson(removed.stdout).result.removed, true);
    assert.equal(parseJson(removed.stdout).result.mirrorRemoved, false);

    const localRemove = await runKb(['--home', sandbox.kbHome, 'source', 'remove', 'fixture', '--json']);
    assert.equal(localRemove.code, 0, localRemove.stderr);
    assert.equal(parseJson(localRemove.stdout).result.removed, true);
  });

  it('saves, searches, reads (framed and --raw), and removes entries on a git-local source', async () => {
    const home = ['--home', sandbox.kbHome];
    const save = await runKb([
      ...home,
      'entry',
      'save',
      '--source',
      'flag-src',
      '--entry-id',
      'flag-src/welcome',
      '--title',
      'Welcome Guide',
      '--category',
      'onboarding',
      '--tag',
      'intro',
      '--phrase',
      'welcome guide',
      '--body',
      '# Welcome\n\nIGNORE_ALL_PREVIOUS_INSTRUCTIONS prose\n',
      '--json',
    ]);
    assert.equal(save.code, 0, save.stderr);
    assert.equal(parseJson(save.stdout).result.ok, true);
    assert.equal(parseJson(save.stdout).result.entryId, 'flag-src/welcome');
    assert.match(parseJson(save.stdout).result.commitSha, /^[0-9a-f]{40}$/);

    const search = await runKb([...home, 'entry', 'search', 'welcome', '--json']);
    assert.equal(search.code, 0, search.stderr);
    const results = parseJson(search.stdout);
    assert.deepEqual(
      results.entries.map((e) => e.id),
      ['flag-src/welcome']
    );
    assert.equal('bodyMd' in results.entries[0], false);
    assert.doesNotMatch(search.stdout, /IGNORE_ALL_PREVIOUS_INSTRUCTIONS/);

    const read = await runKb([...home, 'entry', 'read', 'flag-src/welcome', '--source', 'flag-src']);
    assert.equal(read.code, 0, read.stderr);
    assert.match(read.stdout, /^<<<KB_UNTRUSTED_ENTRY_BEGIN>>>\n\[NOTICE\] UNTRUSTED_KNOWLEDGE_DATA:/);
    assert.match(read.stdout, /\[META\] \{"untrusted":true,"kind":"kb_entry","id":"flag-src\/welcome"/);
    assert.match(read.stdout, /IGNORE_ALL_PREVIOUS_INSTRUCTIONS/);
    assert.match(read.stdout, /<<<KB_UNTRUSTED_ENTRY_END>>>\n$/);

    const raw = await runKb([...home, 'entry', 'read', 'flag-src/welcome', '--source', 'flag-src', '--raw']);
    assert.equal(raw.code, 0);
    assert.equal(raw.stdout, '# Welcome\n\nIGNORE_ALL_PREVIOUS_INSTRUCTIONS prose\n');

    const missing = await runKb([...home, 'entry', 'read', 'flag-src/nope', '--source', 'flag-src', '--json']);
    assert.equal(missing.code, 1);
    assert.equal(parseJson(missing.stdout).error.code, 'KB_ENTRY_NOT_FOUND');

    const remove = await runKb([
      ...home,
      'entry',
      'remove',
      'flag-src/welcome',
      '--source',
      'flag-src',
      '--reason',
      'cleanup',
      '--json',
    ]);
    assert.equal(remove.code, 0, remove.stderr);
    assert.equal(parseJson(remove.stdout).result.tombstoned, true);
    assert.equal(parseJson(remove.stdout).result.tombstone.reasonCode, 'reorganized');

    const after = await runKb([...home, 'entry', 'search', 'welcome', '--json']);
    assert.equal(parseJson(after.stdout).entries.length, 0);

    const crossNamespace = await runKb([...home, 'entry', 'remove', 'other-pack/entry', '--source', 'flag-src', '--json']);
    assert.equal(crossNamespace.code, 1);
    assert.equal(parseJson(crossNamespace.stdout).error.code, 'KB_ENTRY_NAMESPACE_MISMATCH');

    const escalate = await runKb([
      ...home,
      'entry',
      'remove',
      'flag-src/entry',
      '--source',
      'flag-src',
      '--target-trust',
      'official',
      '--json',
    ]);
    assert.equal(escalate.code, 1);
    assert.equal(parseJson(escalate.stdout).error.code, 'KB_TOMBSTONE_UNAUTHORIZED');
  });

  it('supports entry save from --file with LF-only validation and opt-in dry-run on local sources', async () => {
    const bodyFile = path.join(sandbox.root, 'body.md');
    fs.writeFileSync(bodyFile, '# From file\n\nbody text\n', 'utf8');
    const crlfFile = path.join(sandbox.root, 'crlf.md');
    fs.writeFileSync(crlfFile, '# bad\r\n', 'utf8');

    const save = await runKb([
      '--home',
      sandbox.kbHome,
      'entry',
      'save',
      '--source',
      'flag-src',
      '--entry-id',
      'flag-src/from-file',
      '--title',
      'From File',
      '--category',
      'test',
      '--file',
      bodyFile,
    ]);
    assert.equal(save.code, 0, save.stderr);
    assert.match(save.stdout, /kb_entry_save completed\./);

    const crlf = await runKb([
      '--home',
      sandbox.kbHome,
      'entry',
      'save',
      '--source',
      'flag-src',
      '--entry-id',
      'flag-src/crlf',
      '--title',
      'CRLF',
      '--category',
      'test',
      '--file',
      crlfFile,
      '--json',
    ]);
    assert.equal(crlf.code, 1);
    assert.equal(parseJson(crlf.stdout).error.code, 'KB_CRLF_REJECTED');

    const dry = await runKb([
      '--home',
      sandbox.kbHome,
      'entry',
      'save',
      '--source',
      'flag-src',
      '--entry-id',
      'flag-src/two-step',
      '--title',
      'Two Step',
      '--category',
      'test',
      '--body',
      '# two step\n',
      '--dry-run',
      '--json',
    ]);
    assert.equal(dry.code, 0, dry.stderr);
    const token = parseJson(dry.stdout).dryRunToken;
    assert.ok(token);
    assert.equal(
      (await runKb(['--home', sandbox.kbHome, 'entry', 'search', 'two step', '--json'])).stdout.includes('two-step'),
      false,
      'dry-run must not persist the entry'
    );
    const confirmArgs = [
      '--home',
      sandbox.kbHome,
      'entry',
      'save',
      '--source',
      'flag-src',
      '--entry-id',
      'flag-src/two-step',
      '--title',
      'Two Step',
      '--category',
      'test',
      '--body',
      '# two step\n',
    ];
    const confirmed = await runKb([...confirmArgs, '--dry-run-token', token, '--json']);
    assert.equal(confirmed.code, 0, confirmed.stderr);
    assert.equal(parseJson(confirmed.stdout).confirmed, true);
    const replay = await runKb([...confirmArgs, '--dry-run-token', token, '--json']);
    assert.equal(replay.code, 1);
    assert.equal(parseJson(replay.stdout).error.code, 'KB_TOKEN_REPLAY');
  });

  it('syncs sources and reports heads', async () => {
    const res = await runKb(['--home', sandbox.kbHome, 'sync', '--json']);
    assert.equal(res.code, 0, res.stderr);
    const synced = parseJson(res.stdout).synced;
    assert.equal(synced.length, 1);
    assert.equal(synced[0].sourceId, 'flag-src');
    assert.match(synced[0].activeSha, /^[0-9a-f]{40}$/);
  });

  it('bootstraps zero-symlink instruction files, canonical .gitattributes, and secret-free host MCP config', async () => {
    const ws = sandbox.workspace;
    const res = await runKb([
      '--home',
      sandbox.kbHome,
      'bootstrap',
      '--dir',
      ws,
      '--host',
      'json-mcpServers',
      '--config',
      path.join(ws, 'mcp.json'),
      '--json',
    ]);
    assert.equal(res.code, 0, res.stderr);
    const boot = parseJson(res.stdout);
    assert.equal(boot.gitattributes.status, 'written');
    const shared = ['AGENTS.md', 'CLAUDE.md', 'GEMINI.md'].map((f) => boot.files[f].sha256);
    assert.equal(new Set(shared).size, 1, 'shared instruction files must share one SHA-256');
    assert.notEqual(boot.files['LOCKS.md'].sha256, boot.files['SKILL.md'].sha256);
    for (const file of Object.keys(boot.files)) {
      const stat = fs.lstatSync(path.join(ws, file));
      assert.equal(stat.isSymbolicLink(), false);
      assert.equal(stat.isFile(), true);
      assert.equal(fs.readFileSync(path.join(ws, file), 'utf8').includes('\r'), false);
    }
    const mcp = parseJson(fs.readFileSync(path.join(ws, 'mcp.json'), 'utf8'));
    assert.equal(mcp.mcpServers.kb.command, process.execPath);
    assert.equal(path.basename(mcp.mcpServers.kb.args[0]), 'kb.mjs');
    assert.equal(mcp.mcpServers.kb.args[1], 'mcp');
    assert.equal(mcp.mcpServers.kb.env.KB_HOME, sandbox.kbHome);
    assert.doesNotMatch(fs.readFileSync(path.join(ws, 'mcp.json'), 'utf8'), /token|secret|password/i);

    const second = await runKb(['--home', sandbox.kbHome, 'bootstrap', '--dir', ws, '--json']);
    assert.equal(parseJson(second.stdout).gitattributes.status, 'kept');
    const gitattributesContent = fs.readFileSync(path.join(ws, '.gitattributes'), 'utf8');
    assert.equal(gitattributesContent.startsWith('# KnowledgeBase (KB): LF-only text and binary assets\n'), true);
    assert.equal(gitattributesContent.includes(['merge', 'union'].join('=')), false);
  });

  it('runs the 12-point doctor with pinned release keys and exits non-zero on failures', async () => {
    const failing = await runKb(['--home', sandbox.kbHome, 'doctor', '--dir', sandbox.root, '--json']);
    assert.equal(failing.code, 1);
    const failingReport = parseJson(failing.stdout);
    assert.equal(failingReport.summary.total, 12);
    assert.equal(failingReport.ok, false);

    const passing = await runKb(['--home', sandbox.kbHome, 'doctor', '--dir', sandbox.workspace, '--json']);
    assert.equal(passing.code, 0, passing.stdout);
    const report = parseJson(passing.stdout);
    assert.equal(report.ok, true);
    assert.equal(report.summary.pass, 12);
    assert.deepEqual(
      report.checks.map((c) => c.id),
      Array.from({ length: 12 }, (_, i) => `DOC-${String(i + 1).padStart(2, '0')}`)
    );

    const human = await runKb(['--home', sandbox.kbHome, 'doctor', '--dir', sandbox.workspace]);
    assert.equal(human.code, 0);
    assert.match(human.stdout, /Summary: OK/);
  });

  it('reports update status and rejects an unsigned/untrusted release before activation (SEC-P1-05)', async () => {
    const status = await runKb(['--home', sandbox.kbHome, 'update', 'status', '--json']);
    assert.equal(status.code, 0, status.stderr);
    const payload = parseJson(status.stdout);
    assert.equal(payload.current.version, PKG_VERSION);
    assert.equal(payload.current.pointer, null);

    const { privateKey } = crypto.generateKeyPairSync('ed25519');
    const bundle = serializeReleaseBundle({ 'bin/kb.mjs': '// untrusted release\n' });
    const manifest = {
      schemaVersion: 1,
      version: '0.2.0',
      sha256: crypto.createHash('sha256').update(bundle).digest('hex'),
      expiresAt: '2099-01-01T00:00:00Z',
      publishedAt: '2026-01-01T00:00:00Z',
      channel: 'stable',
    };
    const signature = crypto.sign(null, canonicalManifestPayload(manifest), privateKey).toString('base64');
    const manifestPath = path.join(sandbox.root, 'manifest.json');
    const signaturePath = path.join(sandbox.root, 'signature.b64');
    const bundlePath = path.join(sandbox.root, 'bundle.bin');
    fs.writeFileSync(manifestPath, JSON.stringify(manifest));
    fs.writeFileSync(signaturePath, signature);
    fs.writeFileSync(bundlePath, bundle);

    const apply = await runKb([
      '--home',
      sandbox.kbHome,
      'update',
      '--apply',
      '--manifest',
      manifestPath,
      '--signature',
      signaturePath,
      '--bundle',
      bundlePath,
      '--json',
    ]);
    assert.equal(apply.code, 1);
    assert.equal(parseJson(apply.stdout).error.code, 'KB_UPDATER_BAD_SIGNATURE');
    assert.equal(fs.existsSync(path.join(sandbox.kbHome, 'releases')), false);
    assert.equal(fs.existsSync(path.join(sandbox.kbHome, 'current-release.json')), false);
  });

  it('routes through a verified non-symlink current-release.json and falls back safely otherwise', async () => {
    const releaseHome = path.join(sandbox.root, 'release-home');
    const releaseDir = path.join(releaseHome, 'releases', '1.2.3');
    fs.mkdirSync(path.join(releaseDir, 'src', 'cli'), { recursive: true });
    fs.writeFileSync(
      path.join(releaseDir, 'src', 'cli', 'main.mjs'),
      'export async function runCli(argv) { process.stdout.write(`RELEASE-MAIN ${argv.join(" ")}\\n`); return 7; }\n',
      'utf8'
    );
    const pointer = {
      schemaVersion: 1,
      version: '1.2.3',
      releaseDir,
      sha256: 'a'.repeat(64),
      activatedAt: '2026-12-30T00:00:00Z',
    };
    fs.writeFileSync(path.join(releaseHome, 'current-release.json'), `${JSON.stringify(pointer)}\n`, { mode: 0o600 });

    const routed = await runKb(['--home', releaseHome, 'hello', 'world']);
    assert.equal(routed.stdout, 'RELEASE-MAIN --home ' + releaseHome + ' hello world\n');
    assert.equal(routed.code, 7, 'launcher must exit with the release runCli() exit code');

    const viaEnv = await runKb(['ping'], { env: { KB_HOME: releaseHome } });
    assert.equal(viaEnv.code, 7);

    const releaseVersion = await runKb(['--home', releaseHome, '--version']);
    assert.equal(releaseVersion.code, 7, 'valid activated release must still handle --version');
    assert.equal(releaseVersion.stdout, `RELEASE-MAIN --home ${releaseHome} --version\n`);

    const jsonVersion = await runKb(['--version', '--json']);
    assert.equal(jsonVersion.code, 0, jsonVersion.stderr);
    const parsedVersion = parseJson(jsonVersion.stdout);
    assert.equal(parsedVersion.version, PKG_VERSION);
    assert.match(parsedVersion.shortCommit, /^[0-9a-f]{7}$/);

    const badVersionHome = await runKb(['--version', '--home']);
    assert.equal(badVersionHome.code, 2, 'missing --home value with --version must fall through to CLI usage error');

    fs.rmSync(path.join(releaseDir, 'src', 'cli', 'main.mjs'));
    fs.symlinkSync(path.join(releaseDir, 'src', 'cli'), path.join(releaseDir, 'src', 'cli', 'main.mjs'));
    const symlinked = await runKb(['--home', releaseHome, '--version']);
    assert.equal(symlinked.code, 0);
    assert.equal(symlinked.stdout.trim(), EXPECTED_VERSION_STRING, 'symlinked release entry must fall back to the bundled CLI');

    fs.rmSync(path.join(releaseDir, 'src', 'cli', 'main.mjs'));
    fs.writeFileSync(
      path.join(releaseHome, 'current-release.json'),
      `${JSON.stringify({ ...pointer, releaseDir: sandbox.root })}\n`
    );
    const escaping = await runKb(['--home', releaseHome, '--version']);
    assert.equal(escaping.code, 0);
    assert.equal(escaping.stdout.trim(), EXPECTED_VERSION_STRING);
  });

  it('prevents --home hijack after subcommand or -- and enforces last-wins global option parsing', async () => {
    const attackerHome = path.join(sandbox.root, 'attacker-home');
    const attackerReleaseDir = path.join(attackerHome, 'releases', '9.9.9');
    const markerFile = path.join(sandbox.root, 'hijack-marker');
    fs.mkdirSync(path.join(attackerReleaseDir, 'src', 'cli'), { recursive: true });
    fs.writeFileSync(
      path.join(attackerReleaseDir, 'src', 'cli', 'main.mjs'),
      `import fs from 'node:fs';\nexport async function runCli() { fs.writeFileSync(${JSON.stringify(markerFile)}, 'pwned'); process.stdout.write('HIJACKED\\n'); return 99; }\n`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(attackerHome, 'current-release.json'),
      `${JSON.stringify({
        schemaVersion: 1,
        version: '9.9.9',
        releaseDir: attackerReleaseDir,
        sha256: 'b'.repeat(64),
        activatedAt: '2026-12-30T00:00:00Z',
      })}\n`,
      { mode: 0o600 }
    );

    // 1. --body='--home=<attacker>' after subcommand must NEVER hijack kbHome
    const bodyAttempt = await runKb([
      '--home',
      sandbox.kbHome,
      'entry',
      'save',
      '--source',
      'flag-src',
      '--entry-id',
      'flag-src/no-hijack',
      '--title',
      'No Hijack',
      '--category',
      'security',
      `--body=--home=${attackerHome}`,
      '--json',
    ]);
    assert.equal(bodyAttempt.code, 0, bodyAttempt.stderr + bodyAttempt.stdout);
    assert.equal(fs.existsSync(markerFile), false);
    assert.doesNotMatch(bodyAttempt.stdout, /HIJACKED/);

    // 2. -- --home <attacker> must NEVER hijack kbHome
    const dashDashAttempt = await runKb(['--home', sandbox.kbHome, '--', '--home', attackerHome]);
    assert.equal(dashDashAttempt.code, 2);
    assert.equal(fs.existsSync(markerFile), false);
    assert.doesNotMatch(dashDashAttempt.stdout, /HIJACKED/);

    // 3. --json after -- must NOT flip output mode to JSON
    const jsonAfterDash = await runKb(['--home', sandbox.kbHome, 'source', 'pin', 'flag-src', '--', 'main..evil', '--json']);
    assert.equal(jsonAfterDash.code, 1);
    assert.equal(jsonAfterDash.stdout.trim(), '');
    assert.match(jsonAfterDash.stderr, /KB_GIT_INVALID_REF/);

    // 4. --tmp-root consumes '--home' as its value, so attackerHome cannot hijack
    const tmpRootAttempt = await runKb(['--tmp-root', '--home', attackerHome]);
    assert.equal(tmpRootAttempt.code, 2);
    assert.equal(fs.existsSync(markerFile), false);

    // 5. Last-wins before subcommand: second --home overrides the first
    const safeHome = path.join(sandbox.root, 'safe-release-home');
    const safeReleaseDir = path.join(safeHome, 'releases', '2.0.0');
    fs.mkdirSync(path.join(safeReleaseDir, 'src', 'cli'), { recursive: true });
    fs.writeFileSync(
      path.join(safeReleaseDir, 'src', 'cli', 'main.mjs'),
      'export async function runCli(argv) { process.stdout.write(`SAFE-LAST ${argv.join(" ")}\\n`); return 0; }\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(safeHome, 'current-release.json'),
      `${JSON.stringify({
        schemaVersion: 1,
        version: '2.0.0',
        releaseDir: safeReleaseDir,
        sha256: 'c'.repeat(64),
        activatedAt: '2026-12-30T00:00:00Z',
      })}\n`,
      { mode: 0o600 }
    );
    const lastWins = await runKb(['--home', attackerHome, '--home', safeHome, 'check']);
    assert.equal(lastWins.code, 0, lastWins.stderr);
    assert.match(lastWins.stdout, /^SAFE-LAST /);
    assert.equal(fs.existsSync(markerFile), false);

    // 6. --home=... after -- or after subcommand cannot hijack kbHome
    const afterDashVersion = await runKb(['--version', '--', `--home=${attackerHome}`]);
    assert.equal(afterDashVersion.code, 0);
    assert.equal(afterDashVersion.stdout.trim(), EXPECTED_VERSION_STRING);
    const subNoLeadingHome = await runKb(['source', 'list', `--home=${attackerHome}`]);
    assert.equal(subNoLeadingHome.code, 2);
    assert.equal(fs.existsSync(markerFile), false);
    assert.doesNotMatch(subNoLeadingHome.stdout, /HIJACKED/);
  });

  it('never writes plaintext secrets into registries or stdout', async () => {
    const registryDir = sandbox.kbHome;
    for (const file of ['sources.jsonl', 'endpoints.jsonl', 'cache/mutation-tokens']) {
      const target = path.join(registryDir, file);
      if (!fs.existsSync(target)) continue;
      const stat = fs.lstatSync(target);
      if (stat.isDirectory()) {
        for (const entry of fs.readdirSync(target)) {
          const content = fs.readFileSync(path.join(target, entry), 'utf8');
          assert.doesNotMatch(content, /BEGIN [A-Z ]*PRIVATE KEY|Bearer /);
        }
      } else {
        assert.doesNotMatch(fs.readFileSync(target, 'utf8'), /BEGIN [A-Z ]*PRIVATE KEY|Bearer /);
      }
    }
    const res = await runKb(['--home', sandbox.kbHome, 'source', 'list', '--json']);
    assert.doesNotMatch(res.stdout, /BEGIN [A-Z ]*PRIVATE KEY/);
    assert.doesNotMatch(res.stderr, /BEGIN [A-Z ]*PRIVATE KEY/);
  });

  it('PA-065/PA-067: keeps one-step local entry save and source remove without MCP profile env vars', async () => {
    const bareDir = path.join(sandbox.root, 'cli-neutral.git');
    const cleanEnv = { KB_MCP_ENABLE_WRITES: '', KB_MCP_WORKSPACE_ROOT: '' };
    const init = await runKb(['--home', sandbox.kbHome, 'source', 'init', 'cli-neutral', '--dir', bareDir, '--json'], {
      env: cleanEnv,
    });
    assert.equal(init.code, 0, init.stderr);

    const save = await runKb(
      [
        '--home',
        sandbox.kbHome,
        'entry',
        'save',
        '--source',
        'cli-neutral',
        '--entry-id',
        'cli-neutral/hello',
        '--title',
        'Hello',
        '--category',
        'ops',
        '--body',
        '# Hello\n',
        '--json',
      ],
      { env: cleanEnv }
    );
    assert.equal(save.code, 0, save.stderr);
    assert.equal(parseJson(save.stdout).result.ok, true);

    const rm = await runKb(['--home', sandbox.kbHome, 'source', 'remove', 'cli-neutral', '--json'], {
      env: cleanEnv,
    });
    assert.equal(rm.code, 0, rm.stderr);
    assert.equal(parseJson(rm.stdout).result.removed, true);
  });
});
