import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  RELEASE_POINTER_FILE,
  daemonPaths,
} from '../../src/core/constants.mjs';
import { writeEndpoints, writeSources } from '../../src/config/registries.mjs';
import { encryptScryptVault, writeScryptVaultFile } from '../../src/bootstrap/keychain.mjs';
import { writeMcpConfig } from '../../src/bootstrap/mcp-writers.mjs';
import {
  ALL_INSTRUCTION_FILES,
  DEFAULT_DOCS_PACK_FIXTURE,
  SHARED_INSTRUCTION_FILES,
  materializeInstructionFiles,
  verifyInstructionParity,
} from '../../src/bootstrap/templates.mjs';
import {
  checkDoc01NodeRuntime,
  checkDoc02InstructionParity,
  checkDoc03GitattributesHygiene,
  checkDoc04GitHardening,
  checkDoc05KeychainHygiene,
  checkDoc06CaTrust,
  checkDoc07RegistrySchemas,
  checkDoc08DaemonIpc,
  checkDoc09MirrorContainment,
  checkDoc10ReleaseIntegrity,
  checkDoc11McpWiring,
  checkDoc12OfflineAndCanary,
} from '../../src/doctor/checks.mjs';
import { formatDoctorReport, runDoctor } from '../../src/doctor/runner.mjs';

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function derLen(len) {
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
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}

function derSeq(parts) {
  return derTag(0x30, Buffer.concat(parts));
}

function derSet(parts) {
  return derTag(0x31, Buffer.concat(parts));
}

function derUtcTime(date) {
  const yy = String(date.getUTCFullYear() % 100).padStart(2, '0');
  const mm = String(date.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(date.getUTCDate()).padStart(2, '0');
  const hh = String(date.getUTCHours()).padStart(2, '0');
  const mi = String(date.getUTCMinutes()).padStart(2, '0');
  const ss = String(date.getUTCSeconds()).padStart(2, '0');
  return derTag(0x17, Buffer.from(`${yy}${mm}${dd}${hh}${mi}${ss}Z`, 'ascii'));
}

function createEphemeralCaPem() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const ed25519AlgId = derSeq([Buffer.from([0x06, 0x03, 0x2b, 0x65, 0x70])]);
  const name = derSeq([
    derSet([derSeq([Buffer.from([0x06, 0x03, 0x55, 0x04, 0x03]), derTag(0x0c, Buffer.from('KB Doctor Test CA'))])]),
  ]);
  const validity = derSeq([
    derUtcTime(new Date(Date.now() - 60_000)),
    derUtcTime(new Date(Date.now() + 86_400_000)),
  ]);
  const tbsCert = derSeq([
    derTag(0xa0, derTag(0x02, Buffer.from([0x02]))),
    derTag(0x02, Buffer.from([0x07])),
    ed25519AlgId,
    name,
    validity,
    name,
    spkiDer,
  ]);
  const sig = crypto.sign(null, tbsCert, privateKey);
  const certDer = derSeq([tbsCert, ed25519AlgId, derTag(0x03, Buffer.concat([Buffer.from([0x00]), sig]))]);
  const b64 = certDer.toString('base64').match(/.{1,64}/g).join('\n');
  return `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
}

async function setupHealthyEnv() {
  const root = makeTempDir('kb-doc-');
  const kbHome = path.join(root, 'kbhome');
  const repoRoot = path.join(root, 'repo');
  // Keep tmpRoot short so POSIX sun_path <= 104 bytes
  const tmpRoot = makeTempDir('kbd-');

  fs.mkdirSync(kbHome, { recursive: true, mode: 0o700 });
  fs.mkdirSync(repoRoot, { recursive: true, mode: 0o755 });

  // DOC-02: Materialize zero-symlink instruction templates
  materializeInstructionFiles(repoRoot);

  // DOC-03: Valid LF-only .gitattributes
  fs.writeFileSync(
    path.join(repoRoot, '.gitattributes'),
    '* text=auto eol=lf\n*.jsonl text eol=lf\n*.mjs text eol=lf\n',
    'utf8'
  );

  // DOC-06: Custom CA bundle
  const caFile = path.join(kbHome, 'corp-ca.pem');
  fs.writeFileSync(caFile, createEphemeralCaPem(), 'utf8');

  // DOC-07: Valid sources.jsonl & endpoints.jsonl
  writeSources(
    [
      {
        id: 'local-pack',
        backend: 'git',
        transport: 'git-local',
        uri: '/tmp/local-bare.git',
        trust: 'local',
        mode: 'rw',
        enabled: true,
        authRef: null,
      },
    ],
    { home: kbHome }
  );
  writeEndpoints(
    [
      {
        id: 'core-mcp',
        url: 'https://kb.example.invalid/v1',
        battery: 'core',
        profile: 'default',
        enabled: true,
        authRef: 'core-api-ref',
      },
    ],
    { home: kbHome }
  );

  // DOC-05: 0600 AES-256-GCM scrypt vault required for declared authRefs on headless Linux
  const vaultObj = encryptScryptVault(
    { 'core-api-ref': crypto.randomBytes(16).toString('hex') },
    crypto.randomBytes(16).toString('hex'),
    { N: 16384 }
  );
  writeScryptVaultFile(path.join(kbHome, 'vault.scrypt.json'), vaultObj);

  // DOC-08: Daemon IPC directory (0700) & daemonToken (0600)
  const paths = daemonPaths({ home: kbHome, tmpRoot });
  if (paths.transport === 'unix-socket') {
    fs.mkdirSync(paths.dir, { recursive: true, mode: 0o700 });
    fs.chmodSync(paths.dir, 0o700);
  }
  const token = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(paths.tokenFile, `${token}\n`, { encoding: 'utf8', mode: 0o600 });
  if (process.platform !== 'win32') {
    fs.chmodSync(paths.tokenFile, 0o600);
  }

  // DOC-09: Valid SHA-256 mirror cache directory
  const mirrorHash = crypto.createHash('sha256').update('https://kb.example.invalid/pack.git').digest('hex');
  const mirrorsRoot = path.join(kbHome, 'cache', 'mirrors');
  fs.mkdirSync(path.join(mirrorsRoot, mirrorHash), { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    fs.chmodSync(mirrorsRoot, 0o700);
  }

  // DOC-10: Ed25519-signed non-symlink current-release.json
  const relDir = path.join(kbHome, 'releases', '1.0.0');
  fs.mkdirSync(relDir, { recursive: true, mode: 0o755 });
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pointerBody = {
    schemaVersion: 1,
    version: '1.0.0',
    releaseDir: path.join('releases', '1.0.0'),
    sha256: crypto.createHash('sha256').update('release-bundle-1.0.0').digest('hex'),
    activatedAt: '2026-12-30T12:00:00Z',
  };
  const signature = crypto
    .sign(null, Buffer.from(JSON.stringify(pointerBody), 'utf8'), privateKey)
    .toString('base64');
  fs.writeFileSync(
    path.join(kbHome, RELEASE_POINTER_FILE),
    `${JSON.stringify({ ...pointerBody, signature }, null, 2)}\n`,
    'utf8'
  );

  // DOC-11: Host-exact MCP configs (vscode + json-mcpServers + toml)
  const mcpSpec = {
    name: 'kb',
    command: process.execPath,
    args: ['bin/kb.mjs', 'mcp', 'serve'],
    authRef: 'kb-vault-ref',
  };
  const vscodeFile = path.join(root, 'vscode-mcp.json');
  const jsonFile = path.join(root, 'claude-mcp.json');
  const tomlFile = path.join(root, 'codex.toml');
  await writeMcpConfig('vscode', mcpSpec, { filePath: vscodeFile });
  await writeMcpConfig('json-mcpServers', mcpSpec, { filePath: jsonFile });
  await writeMcpConfig('toml', mcpSpec, { filePath: tomlFile });

  const opts = {
    home: kbHome,
    repoRoot,
    instructionDir: repoRoot,
    tmpRoot,
    caFile,
    pinnedPubKeys: [publicKey],
    mcpTargets: [
      { format: 'vscode', spec: mcpSpec, filePath: vscodeFile },
      { format: 'json-mcpServers', spec: mcpSpec, filePath: jsonFile },
      { format: 'toml', spec: mcpSpec, filePath: tomlFile },
    ],
  };

  return {
    root,
    kbHome,
    repoRoot,
    tmpRoot,
    caFile,
    publicKey,
    privateKey,
    vscodeFile,
    mcpSpec,
    opts,
    cleanup() {
      fs.rmSync(root, { recursive: true, force: true });
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    },
  };
}

describe('PA-029 & PA-030: Templates parity and 12-point kb doctor (TC-P1-08)', () => {
  it('materializes zero-symlink instruction files with identical AGENTS/CLAUDE/GEMINI SHA-256 and canonical LOCKS/SKILL', () => {
    const tmpDir = makeTempDir('kb-tpl-');
    try {
      const mat = materializeInstructionFiles(tmpDir);
      assert.equal(Object.keys(mat.files).length, ALL_INSTRUCTION_FILES.length);

      const hashes = SHARED_INSTRUCTION_FILES.map((f) => mat.files[f].sha256);
      assert.equal(new Set(hashes).size, 1, 'AGENTS.md, CLAUDE.md, GEMINI.md must share identical SHA-256');
      assert.notEqual(mat.files['LOCKS.md'].sha256, mat.sharedSha256);
      assert.notEqual(mat.files['SKILL.md'].sha256, mat.sharedSha256);

      const parity = verifyInstructionParity(tmpDir);
      assert.equal(parity.ok, true);
      assert.equal(parity.symlinks.length, 0);
      assert.equal(parity.sharedParityOk, true);

      // Replacing CLAUDE.md with a symlink fails parity
      fs.unlinkSync(path.join(tmpDir, 'CLAUDE.md'));
      fs.symlinkSync(path.join(tmpDir, 'AGENTS.md'), path.join(tmpDir, 'CLAUDE.md'));
      const symlinkParity = verifyInstructionParity(tmpDir);
      assert.equal(symlinkParity.ok, false);
      assert.deepEqual(symlinkParity.symlinks, ['CLAUDE.md']);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('passes all 12 checks (DOC-01..DOC-12) in a clean isolated environment and formats JSON + human output', async () => {
    const env = await setupHealthyEnv();
    try {
      const report = await runDoctor(env.opts);
      assert.equal(report.ok, true, JSON.stringify(report.checks.filter((c) => c.status !== 'pass'), null, 2));
      assert.equal(report.summary.total, 12);
      assert.equal(report.summary.pass, 12);
      assert.equal(report.summary.warn, 0);
      assert.equal(report.summary.fail, 0);

      const ids = report.checks.map((c) => c.id);
      assert.deepEqual(ids, [
        'DOC-01',
        'DOC-02',
        'DOC-03',
        'DOC-04',
        'DOC-05',
        'DOC-06',
        'DOC-07',
        'DOC-08',
        'DOC-09',
        'DOC-10',
        'DOC-11',
        'DOC-12',
      ]);

      // Verify --json output
      const jsonText = formatDoctorReport(report, { json: true });
      assert.equal(jsonText.includes('\r'), false);
      const parsed = JSON.parse(jsonText);
      assert.equal(parsed.ok, true);
      assert.equal(parsed.checks.length, 12);

      // Verify human-readable output
      const human = formatDoctorReport(report, { json: false });
      assert.ok(human.includes('[PASS] DOC-01'));
      assert.ok(human.includes('[PASS] DOC-12'));
      assert.ok(human.includes('Summary: OK (pass=12, warn=0, fail=0, total=12)'));
    } finally {
      env.cleanup();
    }
  });

  it('reports actionable fail + remediation across targeted failure modes for DOC-01..DOC-12', async () => {
    const env = await setupHealthyEnv();
    try {
      // DOC-01: Old Node version & native addon detection
      const f01a = await checkDoc01NodeRuntime({ nodeVersion: '18.20.0' });
      assert.equal(f01a.status, 'fail');
      assert.ok(f01a.remediation.length > 0);
      const f01b = await checkDoc01NodeRuntime({ nativeAddonPaths: ['build/Release/addon.node'] });
      assert.equal(f01b.status, 'fail');

      // DOC-02: Drifted GEMINI.md
      fs.appendFileSync(path.join(env.repoRoot, 'GEMINI.md'), '\n# drift\n', 'utf8');
      const f02 = await checkDoc02InstructionParity(env.opts);
      assert.equal(f02.status, 'fail');
      assert.ok(f02.detail.includes('GEMINI.md'));
      assert.ok(f02.remediation.length > 0);

      // DOC-03: Case-insensitive collision & prohibited merge=union on jsonl
      const f03a = await checkDoc03GitattributesHygiene({
        repoRoot: env.repoRoot,
        collisionPaths: ['packs/Guide.md', 'packs/guide.md'],
      });
      assert.equal(f03a.status, 'fail');
      assert.ok(f03a.detail.includes('collision'));

      fs.writeFileSync(
        path.join(env.repoRoot, '.gitattributes'),
        '* text=auto eol=lf\npack.json merge=union\n',
        'utf8'
      );
      const f03b = await checkDoc03GitattributesHygiene({ repoRoot: env.repoRoot });
      assert.equal(f03b.status, 'fail');
      assert.ok(f03b.detail.includes('merge=union'));

      // DOC-04: Missing git binary
      const f04 = await checkDoc04GitHardening({
        gitBinary: 'nonexistent-git-bin',
        execFile(_bin, _args, _opts, cb) {
          cb(new Error('ENOENT'));
        },
      });
      assert.equal(f04.status, 'fail');
      assert.ok(f04.remediation.length > 0);

      // DOC-05: Plaintext secret file in kbHome
      fs.writeFileSync(path.join(env.kbHome, 'secrets.json'), '{"raw":"bad"}\n', 'utf8');
      const f05 = await checkDoc05KeychainHygiene(env.opts);
      assert.equal(f05.status, 'fail');
      assert.ok(f05.detail.includes('secrets.json'));

      // DOC-06: Disabling rejectUnauthorized fails closed
      const f06 = await checkDoc06CaTrust({ caFile: env.caFile, rejectUnauthorized: false });
      assert.equal(f06.status, 'fail');
      assert.ok(f06.remediation.length > 0);

      // DOC-07: CRLF / additionalProperties violation in sources.jsonl
      fs.writeFileSync(
        path.join(env.kbHome, 'sources.jsonl'),
        '{"id":"bad","extra":true}\r\n',
        'utf8'
      );
      const f07 = await checkDoc07RegistrySchemas(env.opts);
      assert.equal(f07.status, 'fail');
      assert.ok(f07.remediation.length > 0);

      // DOC-08: Socket path > 104 bytes & wrong directory permissions (0755)
      const f08a = await checkDoc08DaemonIpc({
        home: env.kbHome,
        platform: 'linux',
        uid: 1000,
        tmpRoot: `/${'a'.repeat(110)}`,
      });
      assert.equal(f08a.status, 'fail');
      if (process.platform !== 'win32') {
        const dPaths = daemonPaths({ home: env.kbHome, tmpRoot: env.tmpRoot });
        fs.chmodSync(dPaths.dir, 0o755);
        const f08b = await checkDoc08DaemonIpc(env.opts);
        assert.equal(f08b.status, 'fail');
        assert.ok(f08b.detail.includes('0700'));
      }

      // DOC-09: Non-SHA256 entry inside mirror cache
      fs.mkdirSync(path.join(env.kbHome, 'cache', 'mirrors', 'not-a-sha256'), { recursive: true });
      const f09 = await checkDoc09MirrorContainment(env.opts);
      assert.equal(f09.status, 'fail');
      assert.ok(f09.detail.includes('not-a-sha256'));

      // DOC-10: Forged Ed25519 signature rejected
      const otherKey = crypto.generateKeyPairSync('ed25519').publicKey;
      const f10 = await checkDoc10ReleaseIntegrity({
        ...env.opts,
        pinnedPubKeys: [otherKey],
      });
      assert.equal(f10.status, 'fail');
      assert.ok(f10.detail.includes('Ed25519'));

      // DOC-11: Drifted MCP config detected
      fs.writeFileSync(env.vscodeFile, '{"servers":{}}\n', 'utf8');
      const f11 = await checkDoc11McpWiring(env.opts);
      assert.equal(f11.status, 'fail');
      assert.ok(f11.remediation.length > 0);

      // DOC-12: Slow offline fallback > timeout AND fail-open negative canary detected
      const f12a = await checkDoc12OfflineAndCanary({
        offlineTimeoutMs: 5,
        async offlineFallbackCheck() {
          await new Promise((r) => setTimeout(r, 25));
          return { ok: true };
        },
      });
      assert.equal(f12a.status, 'fail');
      assert.ok(f12a.detail.includes('exceeding'));

      const f12b = await checkDoc12OfflineAndCanary({
        async negativeCanaryCheck() {
          return { rejected: false };
        },
      });
      assert.equal(f12b.status, 'fail');
      assert.ok(f12b.detail.includes('fail-open'));

      // Human report shows [FAIL] + Remediation lines when unhealthy
      const failedReport = await runDoctor(env.opts);
      assert.equal(failedReport.ok, false);
      const renderedFail = formatDoctorReport(failedReport, { json: false });
      assert.ok(renderedFail.includes('[FAIL]'));
      assert.ok(renderedFail.includes('Remediation:'));
      assert.ok(renderedFail.includes('Summary: FAILED'));
    } finally {
      env.cleanup();
    }
  });
});

describe('PA-030 security regressions: kb doctor false-pass hardening', () => {
  it('fails DOC-05/07/08/09/10 on broken-symlink kbHome', async () => {
    const env = await setupHealthyEnv();
    try {
      fs.rmSync(env.kbHome, { recursive: true, force: true });
      fs.symlinkSync(path.join(env.root, 'missing-home-target'), env.kbHome);

      for (const [label, res] of [
        ['DOC-05', await checkDoc05KeychainHygiene(env.opts)],
        ['DOC-07', await checkDoc07RegistrySchemas(env.opts)],
        ['DOC-08', await checkDoc08DaemonIpc(env.opts)],
        ['DOC-09', await checkDoc09MirrorContainment(env.opts)],
        ['DOC-10', await checkDoc10ReleaseIntegrity(env.opts)],
      ]) {
        assert.equal(res.status, 'fail', `${label} must fail on broken-symlink kbHome`);
        assert.match(res.detail, /symlink|Invalid kbHome|Invalid daemon/i);
      }
    } finally {
      env.cleanup();
    }
  });

  it('fails DOC-08 when a live Unix socket exists without a valid 0600 daemon.token', async (t) => {
    if (process.platform === 'win32') {
      t.skip('POSIX Unix socket test');
      return;
    }
    const env = await setupHealthyEnv();
    let server = null;
    try {
      const paths = daemonPaths({ home: env.kbHome, tmpRoot: env.tmpRoot });
      fs.unlinkSync(paths.tokenFile);
      server = net.createServer();
      await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(paths.socketPath, resolve);
      });
      fs.chmodSync(paths.socketPath, 0o600);

      const res = await checkDoc08DaemonIpc(env.opts);
      assert.equal(res.status, 'fail');
      assert.match(res.detail, /daemon\.token/);
    } finally {
      if (server) await new Promise((resolve) => server.close(resolve));
      env.cleanup();
    }
  });

  it('fails DOC-10 closed when current-release.json lacks pinned keys or a verifier', async () => {
    const env = await setupHealthyEnv();
    try {
      const noPinned = await checkDoc10ReleaseIntegrity({
        ...env.opts,
        pinnedPubKeys: undefined,
        verifyReleaseSignature: undefined,
      });
      assert.equal(noPinned.status, 'fail');
      assert.match(noPinned.detail, /pinned|verifier|fail/i);

      const pointerPath = path.join(env.kbHome, RELEASE_POINTER_FILE);
      const parsed = JSON.parse(fs.readFileSync(pointerPath, 'utf8'));
      delete parsed.signature;
      fs.writeFileSync(pointerPath, `${JSON.stringify(parsed, null, 2)}\n`, 'utf8');
      const noSig = await checkDoc10ReleaseIntegrity({
        ...env.opts,
        pinnedPubKeys: undefined,
      });
      assert.equal(noSig.status, 'fail');
      assert.match(noSig.detail, /signature/i);
    } finally {
      env.cleanup();
    }
  });

  it('fails DOC-09 when <kbHome>/cache is a symlink or a broken symlink', async (t) => {
    if (process.platform === 'win32') {
      t.skip('POSIX symlink test');
      return;
    }
    const env = await setupHealthyEnv();
    try {
      const cachePath = path.join(env.kbHome, 'cache');
      const realCache = path.join(env.root, 'cache-real');
      fs.renameSync(cachePath, realCache);
      fs.symlinkSync(realCache, cachePath);
      const symlinked = await checkDoc09MirrorContainment(env.opts);
      assert.equal(symlinked.status, 'fail');
      assert.match(symlinked.detail, /symlink/i);

      fs.unlinkSync(cachePath);
      fs.symlinkSync(path.join(env.root, 'missing-cache-target'), cachePath);
      const broken = await checkDoc09MirrorContainment(env.opts);
      assert.equal(broken.status, 'fail');
      assert.match(broken.detail, /symlink/i);
    } finally {
      env.cleanup();
    }
  });

  it('fails DOC-05 on unreachable keychain binary and unresolved declared authRef / missing scrypt vault', async () => {
    const env = await setupHealthyEnv();
    try {
      const badBinary = await checkDoc05KeychainHygiene({
        ...env.opts,
        platform: 'darwin',
        keychain: { darwinBinary: '/nonexistent/kb-security-bin' },
      });
      assert.equal(badBinary.status, 'fail');
      assert.match(badBinary.detail, /missing or not executable/);

      const failingExec = await checkDoc05KeychainHygiene({
        ...env.opts,
        platform: 'darwin',
        keychain: {
          execFile(_bin, _args, _opts, cb) {
            cb(new Error('ENOENT'));
          },
        },
      });
      assert.equal(failingExec.status, 'fail');

      const badAuth = await checkDoc05KeychainHygiene({
        ...env.opts,
        resolveAuth: async () => ({ ok: false, reason: 'not_found' }),
      });
      assert.equal(badAuth.status, 'fail');
      assert.match(badAuth.detail, /core-api-ref/);

      fs.unlinkSync(path.join(env.kbHome, 'vault.scrypt.json'));
      const noVault = await checkDoc05KeychainHygiene({
        ...env.opts,
        platform: 'linux',
        env: {},
        keychain: { isWsl2: false },
      });
      assert.equal(noVault.status, 'fail');
      assert.match(noVault.detail, /vault\.scrypt\.json/);
    } finally {
      env.cleanup();
    }
  });

  it('enforces POSIX 0600/0700 and go-w mode checks across DOC-07/09/10/11', async (t) => {
    if (process.platform === 'win32') {
      t.skip('POSIX permission test');
      return;
    }
    const env = await setupHealthyEnv();
    try {
      const sourcesPath = path.join(env.kbHome, 'sources.jsonl');
      fs.chmodSync(sourcesPath, 0o644);
      const doc07 = await checkDoc07RegistrySchemas(env.opts);
      assert.equal(doc07.status, 'fail');
      assert.match(doc07.detail, /0600/);
      fs.chmodSync(sourcesPath, 0o600);

      const mirrorHash = fs.readdirSync(path.join(env.kbHome, 'cache', 'mirrors'))[0];
      const mirrorDir = path.join(env.kbHome, 'cache', 'mirrors', mirrorHash);
      fs.chmodSync(mirrorDir, 0o755);
      const doc09 = await checkDoc09MirrorContainment(env.opts);
      assert.equal(doc09.status, 'fail');
      assert.match(doc09.detail, /0700/);
      fs.chmodSync(mirrorDir, 0o700);

      fs.chmodSync(env.vscodeFile, 0o644);
      const doc11 = await checkDoc11McpWiring(env.opts);
      assert.equal(doc11.status, 'fail');
      assert.match(doc11.detail, /insecure_permissions/);
      fs.chmodSync(env.vscodeFile, 0o600);

      const releaseDir = path.join(env.kbHome, 'releases', '1.0.0');
      fs.chmodSync(releaseDir, 0o775);
      const doc10 = await checkDoc10ReleaseIntegrity(env.opts);
      assert.equal(doc10.status, 'fail');
      assert.match(doc10.detail, /group\/world write/);
    } finally {
      env.cleanup();
    }
  });
});

describe('DOC-02 optional bootstrap parity and strict zero-symlink enforcement', () => {
  it('passes in a clean directory with zero symlinks and no instruction files', async () => {
    const dir = makeTempDir('kb-doc02-clean-');
    try {
      fs.writeFileSync(path.join(dir, 'README.md'), '# Unrelated repo\n', 'utf8');
      const res = await checkDoc02InstructionParity({ instructionDir: dir });
      assert.equal(res.status, 'pass', res.detail);
      assert.match(res.detail, /No symlinks found/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('fails when any symlink exists in a directory without instruction files', async (t) => {
    if (process.platform === 'win32') {
      t.skip('POSIX symlink test');
      return;
    }
    const dir = makeTempDir('kb-doc02-sym-');
    try {
      fs.writeFileSync(path.join(dir, 'notes.md'), '# Notes\n', 'utf8');
      fs.symlinkSync(path.join(dir, 'notes.md'), path.join(dir, 'notes-link.md'));
      const res = await checkDoc02InstructionParity({ instructionDir: dir });
      assert.equal(res.status, 'fail');
      assert.match(res.detail, /notes-link\.md/);

      // Nested broken symlink must also fail
      fs.unlinkSync(path.join(dir, 'notes-link.md'));
      fs.mkdirSync(path.join(dir, 'sub'));
      fs.symlinkSync(path.join(dir, 'missing'), path.join(dir, 'sub', 'dangling'));
      const brokenRes = await checkDoc02InstructionParity({ instructionDir: dir });
      assert.equal(brokenRes.status, 'fail');
      assert.match(brokenRes.detail, /dangling/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('fails on partial or drifted instruction files even without explicit docsPackDir', async () => {
    const dir = makeTempDir('kb-doc02-partial-');
    try {
      // Partial set (only AGENTS.md)
      materializeInstructionFiles(dir);
      fs.unlinkSync(path.join(dir, 'CLAUDE.md'));
      const partialRes = await checkDoc02InstructionParity({ instructionDir: dir });
      assert.equal(partialRes.status, 'fail');
      assert.match(partialRes.detail, /CLAUDE\.md/);

      // Full valid set passes
      materializeInstructionFiles(dir);
      const validRes = await checkDoc02InstructionParity({ instructionDir: dir });
      assert.equal(validRes.status, 'pass', validRes.detail);

      // Drifted content fails
      fs.appendFileSync(path.join(dir, 'SKILL.md'), '\n# drifted\n', 'utf8');
      const driftRes = await checkDoc02InstructionParity({ instructionDir: dir });
      assert.equal(driftRes.status, 'fail');
      assert.match(driftRes.detail, /SKILL\.md/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('fails when explicit docs-pack or requireInstructions is set and instruction files are missing', async () => {
    const dir = makeTempDir('kb-doc02-explicit-');
    try {
      const explicitPackRes = await checkDoc02InstructionParity({
        instructionDir: dir,
        docsPackDir: DEFAULT_DOCS_PACK_FIXTURE,
      });
      assert.equal(explicitPackRes.status, 'fail');
      assert.match(explicitPackRes.detail, /missing:.*AGENTS\.md/);

      const requiredRes = await checkDoc02InstructionParity({
        instructionDir: dir,
        requireInstructions: true,
      });
      assert.equal(requiredRes.status, 'fail');
      assert.match(requiredRes.detail, /missing:.*AGENTS\.md/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
