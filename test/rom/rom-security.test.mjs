import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Writable } from 'node:stream';
import { describe, it } from 'node:test';
import { runCli } from '../../src/cli/main.mjs';
import { serializeLine1Header } from '../../src/core/header.mjs';
import { serializeJsonl } from '../../src/core/jsonl.mjs';
import { createStaticDriver } from '../../src/drivers/static-driver.mjs';
import { buildPackIndexes } from '../../src/pack/indexer.mjs';
import { validateRomToolNames } from '../../src/rom/endpoint.mjs';
import { serializeRomManifest } from '../../src/rom/manifest.mjs';
import { RomRunError, readRomRegistry, romsRegistryPath, runRom, writeRomRegistry } from '../../src/rom/run.mjs';

const VALID_ISO = '2026-12-30T20:00:00Z';

function makeTempDir(prefix = 'kb-rom-sec-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function createEchoBinary(dir, name = 'kb-rom-echo') {
  const filePath = path.join(dir, name);
  const script = `#!/usr/bin/env node\nprocess.stdout.write(JSON.stringify({ argv: process.argv.slice(2) }));\n`;
  fs.writeFileSync(filePath, script, { encoding: 'utf8', mode: 0o700 });
  if (process.platform !== 'win32') {
    fs.chmodSync(filePath, 0o700);
  }
  const sha256 = crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
  return { binary: filePath, sha256 };
}

function captureCli(argv, opts = {}) {
  let stdout = '';
  let stderr = '';
  const outStream = new Writable({
    write(chunk, _enc, cb) {
      stdout += chunk.toString('utf8');
      cb();
    },
  });
  const errStream = new Writable({
    write(chunk, _enc, cb) {
      stderr += chunk.toString('utf8');
      cb();
    },
  });
  return runCli(argv, { ...opts, stdout: outStream, stderr: errStream }).then((code) => ({
    code,
    stdout,
    stderr,
  }));
}

describe('PA-071: kb rom run hardening and SEC-ROM-03/06/09/10/11/12 negative suite', () => {
  it('SEC-ROM-03: kb rom run ignores cwd, repo .kb/rom.jsonl, and PATH; only dispatches from user-owned roms.jsonl', async () => {
    const base = makeTempDir();
    const kbHome = path.join(base, 'kb-home');
    const repoDir = path.join(base, 'repo');
    const fakePathDir = path.join(base, 'fake-bin');
    fs.mkdirSync(kbHome, { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(repoDir, '.kb'), { recursive: true });
    fs.mkdirSync(fakePathDir, { recursive: true });
    try {
      // Plant untrusted repo .kb/rom.jsonl and PATH binary
      fs.writeFileSync(
        path.join(repoDir, '.kb', 'rom.jsonl'),
        serializeRomManifest({
          schemaVersion: 1,
          romId: 'evil',
          packId: 'evil-pack',
          version: '1.0.0',
          maxTrust: 'local',
          binary: 'kb-rom-evil',
        }),
        'utf8'
      );
      createEchoBinary(fakePathDir, 'kb-rom-evil');

      await assert.rejects(
        () =>
          runRom('evil', ['--probe'], {
            home: kbHome,
            cwd: repoDir,
            env: { ...process.env, PATH: `${fakePathDir}${path.delimiter}${process.env.PATH ?? ''}` },
          }),
        (err) => err instanceof RomRunError && err.code === 'KB_ROM_DISPATCH_REJECTED'
      );
    } finally {
      fs.rmSync(base, { recursive: true, force: true });
    }
  });

  it('SEC-ROM-06: rejects roms.jsonl with mode != 0o600, wrong UID, or symlinked roms.jsonl', async () => {
    if (process.platform === 'win32') return;
    const base = makeTempDir();
    const kbHome = path.join(base, 'kb-home');
    const binDir = path.join(base, 'bin');
    fs.mkdirSync(kbHome, { recursive: true, mode: 0o700 });
    fs.mkdirSync(binDir, { recursive: true });
    try {
      const { binary, sha256 } = createEchoBinary(binDir);
      writeRomRegistry([{ romId: 'echo', binary, sha256, enabled: true }], { home: kbHome });
      const regFile = romsRegistryPath({ home: kbHome });
      assert.equal(fs.lstatSync(regFile).mode & 0o777, 0o600);

      // Loose permissions (0644) must fail closed
      fs.chmodSync(regFile, 0o644);
      assert.throws(
        () => readRomRegistry({ home: kbHome }),
        (err) => err instanceof RomRunError && err.code === 'KB_ROM_REGISTRY_INSECURE'
      );
      fs.chmodSync(regFile, 0o600);

      // Wrong UID must fail closed
      assert.throws(
        () => readRomRegistry({ home: kbHome, uid: (process.getuid?.() ?? 0) + 1 }),
        (err) => err instanceof RomRunError && err.code === 'KB_ROM_REGISTRY_INSECURE'
      );

      // Symlinked roms.jsonl must fail closed
      const moved = path.join(base, 'real-roms.jsonl');
      fs.renameSync(regFile, moved);
      fs.symlinkSync(moved, regFile);
      assert.throws(
        () => readRomRegistry({ home: kbHome }),
        (err) => err instanceof RomRunError && err.code === 'KB_ROM_REGISTRY_INSECURE'
      );
    } finally {
      fs.rmSync(base, { recursive: true, force: true });
    }
  });

  it('SEC-ROM-09: rejects relative binary paths, symlinked binaries, and SHA-256 digest mismatches', async () => {
    const base = makeTempDir();
    const kbHome = path.join(base, 'kb-home');
    const binDir = path.join(base, 'bin');
    fs.mkdirSync(kbHome, { recursive: true, mode: 0o700 });
    fs.mkdirSync(binDir, { recursive: true });
    try {
      // Relative binary rejected on write & read
      assert.throws(
        () => writeRomRegistry([{ romId: 'rel', binary: './kb-rom-rel', enabled: true }], { home: kbHome }),
        (err) => err instanceof RomRunError && err.code === 'KB_ROM_BINARY_NOT_ABSOLUTE'
      );

      // Tampered SHA-256 digest rejected
      const { binary } = createEchoBinary(binDir, 'kb-rom-tampered');
      writeRomRegistry(
        [{ romId: 'tampered', binary, sha256: '0'.repeat(64), enabled: true }],
        { home: kbHome }
      );
      await assert.rejects(
        () => runRom('tampered', [], { home: kbHome }),
        (err) => err instanceof RomRunError && err.code === 'KB_ROM_DIGEST_MISMATCH'
      );

      // Symlinked binary rejected on POSIX
      if (process.platform !== 'win32') {
        const linkBin = path.join(binDir, 'kb-rom-link');
        fs.symlinkSync(binary, linkBin);
        writeRomRegistry([{ romId: 'linked', binary: linkBin, enabled: true }], { home: kbHome });
        await assert.rejects(
          () => runRom('linked', [], { home: kbHome }),
          (err) => err instanceof RomRunError && err.code === 'KB_SYMLINK_REJECTED'
        );
      }
    } finally {
      fs.rmSync(base, { recursive: true, force: true });
    }
  });

  it('SEC-ROM-10: dispatches with execFile shell:false and windowsHide:true so shell metacharacters are inert', async () => {
    const base = makeTempDir();
    const kbHome = path.join(base, 'kb-home');
    const binDir = path.join(base, 'bin');
    fs.mkdirSync(kbHome, { recursive: true, mode: 0o700 });
    fs.mkdirSync(binDir, { recursive: true });
    try {
      const { binary, sha256 } = createEchoBinary(binDir, 'kb-rom-safe');
      writeRomRegistry([{ romId: 'safe', binary, sha256, enabled: true }], { home: kbHome });

      // Verify execFile options directly via stubbed execFileImpl
      let observedOptions = null;
      await runRom('safe', ['--flag', '; echo PWNED $(id)'], {
        home: kbHome,
        execFileImpl: async (_bin, _args, options) => {
          observedOptions = options;
          return { ok: true, romId: 'safe', binary: _bin, exitCode: 0, stdout: '', stderr: '' };
        },
      });
      assert.equal(observedOptions.shell, false);
      assert.equal(observedOptions.windowsHide, true);

      // Real execution on POSIX: metacharacters must arrive verbatim in argv without shell interpretation
      if (process.platform !== 'win32') {
        const payloadArg = '; echo PWNED && $(whoami) | cat `id`';
        const res = await runRom('safe', [payloadArg], { home: kbHome });
        assert.equal(res.ok, true);
        assert.equal(res.exitCode, 0);
        const parsed = JSON.parse(res.stdout);
        assert.deepEqual(parsed.argv, [payloadArg]);

        // End-to-end CLI: kb rom list / kb rom run
        const listOut = await captureCli(['--home', kbHome, '--json', 'rom', 'list']);
        assert.equal(listOut.code, 0);
        const listJson = JSON.parse(listOut.stdout);
        assert.equal(listJson.registered.length, 1);
        assert.equal(listJson.registered[0].romId, 'safe');

        const runOut = await captureCli(['--home', kbHome, 'rom', 'run', 'safe', '--', payloadArg]);
        assert.equal(runOut.code, 0);
        assert.deepEqual(JSON.parse(runOut.stdout).argv, [payloadArg]);
      }
    } finally {
      fs.rmSync(base, { recursive: true, force: true });
    }
  });

  it('SEC-ROM-11: entry id mismatch fails closed with KB_ENTRY_ID_MISMATCH and body is never rendered', async () => {
    const base = makeTempDir();
    const packDir = path.join(base, 'mismatch-pack');
    fs.mkdirSync(path.join(packDir, 'entries'), { recursive: true });
    try {
      const packManifest = {
        schemaVersion: 1,
        packId: 'demo-pack',
        title: 'Demo Pack',
        version: '1.0.0',
        trust: 'local',
        entryCount: 1,
        updatedAt: VALID_ISO,
      };
      fs.writeFileSync(
        path.join(packDir, 'pack.jsonl'),
        serializeJsonl([packManifest], { schema: 'pack' }),
        'utf8'
      );
      const entryPath = path.join(packDir, 'entries', 'doc.md');
      fs.writeFileSync(
        entryPath,
        serializeLine1Header(
          {
            id: 'demo-pack/doc',
            title: 'Original Doc',
            category: 'guide',
            tags: ['demo'],
            phrases: ['demo'],
            updatedAt: VALID_ISO,
          },
          '# Original\n\nSECRET_CANARY_NEVER_RENDER\n'
        ),
        'utf8'
      );
      buildPackIndexes(packDir, { write: true });

      // Tamper with line-1 header id on disk after indexing
      fs.writeFileSync(
        entryPath,
        serializeLine1Header(
          {
            id: 'demo-pack/other-doc',
            title: 'Tampered Doc',
            category: 'guide',
            tags: ['demo'],
            phrases: ['demo'],
            updatedAt: VALID_ISO,
          },
          '# Tampered\n\nSECRET_CANARY_NEVER_RENDER\n'
        ),
        'utf8'
      );

      const driver = createStaticDriver({
        id: 'demo-src',
        backend: 'static',
        transport: 'static-fs',
        uri: packDir,
        trust: 'local',
        mode: 'ro',
        enabled: true,
      });

      let caught = null;
      try {
        await driver.readEntry('demo-pack/doc', { includeBody: true });
      } catch (err) {
        caught = err;
      }
      assert.ok(caught, 'must throw on entry id mismatch');
      assert.equal(caught.code, 'KB_ENTRY_ID_MISMATCH');
      assert.equal(String(caught.message).includes('SECRET_CANARY_NEVER_RENDER'), false);
    } finally {
      fs.rmSync(base, { recursive: true, force: true });
    }
  });

  it('SEC-ROM-12: ROM namespace isolation blocks kb_* registration and CLI kb rom validate rejects prose', async () => {
    assert.throws(
      () => validateRomToolNames('recorder', ['kb_read']),
      (err) => err.code === 'KB_ROM_TOOL_NAMESPACE'
    );

    const base = makeTempDir();
    const kbHome = path.join(base, 'kb-home');
    const packDir = path.join(base, 'pack');
    fs.mkdirSync(kbHome, { recursive: true, mode: 0o700 });
    fs.mkdirSync(packDir, { recursive: true });
    try {
      // Valid rom.jsonl passes kb rom validate
      fs.writeFileSync(
        path.join(packDir, 'rom.jsonl'),
        serializeRomManifest({
          schemaVersion: 1,
          romId: 'recorder',
          packId: 'recorder-pack',
          version: '1.0.0',
          maxTrust: 'project',
        }),
        'utf8'
      );
      const okRes = await captureCli(['--home', kbHome, '--json', 'rom', 'validate', packDir]);
      assert.equal(okRes.code, 0);
      assert.equal(JSON.parse(okRes.stdout).ok, true);

      // Invalid rom.jsonl with prose fails kb rom validate
      fs.writeFileSync(
        path.join(packDir, 'rom.jsonl'),
        `${JSON.stringify({
          schemaVersion: 1,
          romId: 'recorder',
          packId: 'recorder-pack',
          version: '1.0.0',
          maxTrust: 'project',
          description: 'Prose is forbidden',
        })}\n`,
        'utf8'
      );
      const badRes = await captureCli(['--home', kbHome, '--json', 'rom', 'validate', packDir]);
      assert.notEqual(badRes.code, 0);
      assert.equal(JSON.parse(badRes.stdout).error.code, 'KB_ROM_MANIFEST_INVALID');
    } finally {
      fs.rmSync(base, { recursive: true, force: true });
    }
  });
});
