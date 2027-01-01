import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { listBatteries, upsertSource } from '../../src/config/registries.mjs';
import { serializeLine1Header } from '../../src/core/header.mjs';
import { serializeJsonl } from '../../src/core/jsonl.mjs';
import { serializeRomManifest } from '../../src/rom/manifest.mjs';
import {
  RomMountError,
  mountRom,
  projectRomPublicExport,
  resolveRomDataPath,
  unmountRom,
} from '../../src/rom/mount.mjs';

const VALID_ISO = '2026-12-30T20:00:00Z';

function makeTempDir(prefix = 'kb-rom-mount-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function createRomPack(dir, { pack = {}, rom = {}, entries = [], romData = {} } = {}) {
  const packManifest = {
    schemaVersion: 1,
    packId: 'recorder-pack',
    title: 'Recorder Pack',
    version: '1.0.0',
    trust: 'team',
    entryCount: entries.length || 1,
    updatedAt: VALID_ISO,
    ...pack,
  };
  const romManifest = {
    schemaVersion: 1,
    romId: 'recorder',
    packId: packManifest.packId,
    version: '1.0.0',
    maxTrust: 'project',
    title: 'Recorder Battery',
    mcpToolPrefix: 'recorder_',
    secretPlane: false,
    publicExportPolicy: 'allow',
    usesLoopbackTcp: false,
    romDataDir: 'rom-data',
    updatedAt: VALID_ISO,
    ...rom,
  };

  fs.mkdirSync(path.join(dir, 'entries'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'pack.jsonl'), serializeJsonl([packManifest], { schema: 'pack' }), 'utf8');
  fs.writeFileSync(path.join(dir, 'rom.jsonl'), serializeRomManifest(romManifest), 'utf8');

  const entryList =
    entries.length > 0
      ? entries
      : [
          {
            rel: 'entries/welcome.md',
            header: {
              id: `${packManifest.packId}/welcome`,
              title: 'Welcome',
              category: 'guide',
              tags: ['rom'],
              phrases: ['welcome'],
              updatedAt: VALID_ISO,
            },
            body: '# Welcome\n\nBody text.\n',
          },
        ];

  for (const item of entryList) {
    const abs = path.join(dir, ...item.rel.split('/'));
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    const content = item.raw ?? serializeLine1Header(item.header, item.body ?? '# Body\n');
    fs.writeFileSync(abs, content, 'utf8');
  }

  for (const [rel, content] of Object.entries(romData)) {
    const abs = path.join(dir, 'rom-data', ...rel.split('/'));
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf8');
  }

  return { packManifest, romManifest };
}

describe('PA-069: ROM mount/unmount lifecycle, containment, trust ceiling, secretPlane, rom-data isolation', () => {
  it('mounts a valid ROM pack, caps effectiveTrust at maxTrust, discovers via listBatteries, and unmounts without deleting files', () => {
    const base = makeTempDir();
    const packDir = path.join(base, 'recorder-pack');
    const kbHome = path.join(base, 'kb-home');
    fs.mkdirSync(packDir, { recursive: true });
    fs.mkdirSync(kbHome, { recursive: true });
    try {
      createRomPack(packDir, {
        pack: { trust: 'official' },
        rom: { maxTrust: 'project' },
        romData: {
          'recorder-provenance.jsonl': `${JSON.stringify({ id: 'recorder-pack/welcome', sourceType: 'cli', captureDigest: 'a'.repeat(64) })}\n`,
        },
      });

      const registry = new Map();
      const mounted = mountRom(packDir, { registry });
      assert.equal(mounted.romId, 'recorder');
      assert.equal(mounted.packId, 'recorder-pack');
      assert.equal(mounted.requestedTrust, 'official');
      assert.equal(mounted.maxTrust, 'project');
      assert.equal(mounted.effectiveTrust, 'project');
      assert.equal(mounted.mounted, true);
      assert.deepEqual(mounted.romDataFiles, ['rom-data/recorder-provenance.jsonl']);
      assert.equal(registry.has('recorder'), true);

      // Register as static-fs source and confirm listBatteries discovers sibling rom.jsonl
      upsertSource(
        {
          id: 'recorder-src',
          backend: 'static',
          transport: 'static-fs',
          uri: packDir,
          trust: 'project',
          mode: 'ro',
          enabled: true,
        },
        { home: kbHome }
      );
      const batteries = listBatteries({ home: kbHome });
      const rec = batteries.find((b) => b.battery === 'recorder');
      assert.ok(rec, 'listBatteries must discover sibling rom.jsonl');
      assert.equal(rec.romId, 'recorder');
      assert.equal(rec.rom.packId, 'recorder-pack');
      assert.equal(rec.rom.maxTrust, 'project');

      // Unmount removes from registry without touching files on disk
      const unmounted = unmountRom('recorder', { registry });
      assert.equal(unmounted.unmounted, true);
      assert.equal(registry.has('recorder'), false);
      assert.equal(fs.existsSync(path.join(packDir, 'rom.jsonl')), true);
      assert.equal(fs.existsSync(path.join(packDir, 'rom-data', 'recorder-provenance.jsonl')), true);
    } finally {
      fs.rmSync(base, { recursive: true, force: true });
    }
  });

  it('SEC-ROM-04: rejects symlinks on packDir, pack.jsonl, rom.jsonl, rom-data/, and entries with KB_SYMLINK_REJECTED', () => {
    if (process.platform === 'win32') return;
    const base = makeTempDir();
    const realPack = path.join(base, 'real-pack');
    const outside = path.join(base, 'outside.txt');
    fs.mkdirSync(realPack, { recursive: true });
    fs.writeFileSync(outside, 'secret\n', 'utf8');
    try {
      createRomPack(realPack);

      // Symlinked pack directory
      const symlinkPack = path.join(base, 'symlink-pack');
      fs.symlinkSync(realPack, symlinkPack);
      assert.throws(
        () => mountRom(symlinkPack),
        (err) => err instanceof RomMountError && err.code === 'KB_SYMLINK_REJECTED'
      );

      // Symlinked file inside rom-data/
      fs.mkdirSync(path.join(realPack, 'rom-data'), { recursive: true });
      fs.symlinkSync(outside, path.join(realPack, 'rom-data', 'leak.jsonl'));
      assert.throws(
        () => mountRom(realPack),
        (err) => err instanceof RomMountError && err.code === 'KB_SYMLINK_REJECTED'
      );
      fs.unlinkSync(path.join(realPack, 'rom-data', 'leak.jsonl'));

      // Symlinked entry .md file
      fs.symlinkSync(outside, path.join(realPack, 'entries', 'link.md'));
      assert.throws(
        () => mountRom(realPack),
        (err) => err instanceof RomMountError && err.code === 'KB_SYMLINK_REJECTED'
      );
    } finally {
      fs.rmSync(base, { recursive: true, force: true });
    }
  });

  it('SEC-ROM-05: rejects rom-data/ path escape and allowedRoot escape with KB_PATH_CONTAINMENT_VIOLATION', () => {
    const base = makeTempDir();
    const allowedRoot = path.join(base, 'allowed');
    const outsidePack = path.join(base, 'outside-pack');
    fs.mkdirSync(allowedRoot, { recursive: true });
    fs.mkdirSync(outsidePack, { recursive: true });
    try {
      createRomPack(outsidePack);

      assert.throws(
        () => mountRom(outsidePack, { allowedRoot }),
        (err) => err instanceof RomMountError && err.code === 'KB_PATH_CONTAINMENT_VIOLATION'
      );

      for (const badRel of [
        '../pack.jsonl',
        'entries/welcome.md',
        'rom-data/../pack.jsonl',
        '/etc/passwd',
        'rom-data/sub/../../pack.jsonl',
      ]) {
        assert.throws(
          () => resolveRomDataPath(outsidePack, badRel),
          (err) => err instanceof RomMountError && err.code === 'KB_PATH_CONTAINMENT_VIOLATION',
          `must reject escaping rom-data path: ${badRel}`
        );
      }

      const okPath = resolveRomDataPath(outsidePack, 'rom-data/recorder-provenance.jsonl');
      assert.ok(okPath.endsWith(path.join('rom-data', 'recorder-provenance.jsonl')));
    } finally {
      fs.rmSync(base, { recursive: true, force: true });
    }
  });

  it('SEC-ROM-07: enforces maxTrust ceiling and rejects cross-pack header spoofing with KB_HEADER_PACK_MISMATCH', () => {
    const base = makeTempDir();
    const packDir = path.join(base, 'pack');
    fs.mkdirSync(packDir, { recursive: true });
    try {
      createRomPack(packDir, {
        pack: { packId: 'recorder-pack', trust: 'official' },
        rom: { packId: 'recorder-pack', maxTrust: 'local' },
      });

      // Strict trust rejection when requested trust > maxTrust
      assert.throws(
        () => mountRom(packDir, { trust: 'official', strictTrust: true }),
        (err) => err instanceof RomMountError && err.code === 'KB_ROM_TRUST_EXCEEDED'
      );

      // Default mode caps effectiveTrust at maxTrust
      const capped = mountRom(packDir, { trust: 'official' });
      assert.equal(capped.effectiveTrust, 'local');

      // Cross-pack header spoofing rejected with KB_HEADER_PACK_MISMATCH
      const spoofedDir = path.join(base, 'spoofed-pack');
      fs.mkdirSync(spoofedDir, { recursive: true });
      createRomPack(spoofedDir, {
        pack: { packId: 'recorder-pack' },
        entries: [
          {
            rel: 'entries/spoof.md',
            header: {
              id: 'official-core/spoofed',
              title: 'Spoofed',
              category: 'guide',
              tags: ['spoof'],
              phrases: ['spoof'],
              updatedAt: VALID_ISO,
            },
            body: '# Spoof\n',
          },
        ],
      });
      assert.throws(
        () => mountRom(spoofedDir),
        (err) => err instanceof RomMountError && err.code === 'KB_HEADER_PACK_MISMATCH'
      );

      // Mismatch between rom.jsonl packId and pack.jsonl packId
      const mismatchDir = path.join(base, 'mismatch-pack');
      fs.mkdirSync(mismatchDir, { recursive: true });
      createRomPack(mismatchDir, {
        pack: { packId: 'pack-a' },
        rom: { packId: 'pack-b' },
      });
      assert.throws(
        () => mountRom(mismatchDir),
        (err) => err instanceof RomMountError && err.code === 'KB_HEADER_PACK_MISMATCH'
      );
    } finally {
      fs.rmSync(base, { recursive: true, force: true });
    }
  });

  it('SEC-ROM-08: enforces secretPlane exclusion and strips private fields under public-only', () => {
    const base = makeTempDir();
    const vaultDir = path.join(base, 'vault-pack');
    fs.mkdirSync(vaultDir, { recursive: true });
    try {
      createRomPack(vaultDir, {
        pack: { packId: 'vault-pack', trust: 'personal' },
        rom: {
          romId: 'vault',
          packId: 'vault-pack',
          maxTrust: 'personal',
          mcpToolPrefix: 'vault_',
          secretPlane: true,
          publicExportPolicy: 'exclude',
        },
      });

      // Normal mount succeeds
      const mounted = mountRom(vaultDir);
      assert.equal(mounted.secretPlane, true);
      assert.equal(mounted.publicExportPolicy, 'exclude');

      // public-only mode rejects secretPlane / exclude ROMs
      assert.throws(
        () => mountRom(vaultDir, { publicOnly: true }),
        (err) => err instanceof RomMountError && err.code === 'KB_ROM_EXCLUDED_PUBLIC_ONLY'
      );
      assert.equal(projectRomPublicExport(mounted, { publicOnly: true }), null);

      // Non-secret ROM strips allowedHosts/hostSync under public-only
      const projected = projectRomPublicExport(
        {
          romId: 'recorder',
          secretPlane: false,
          publicExportPolicy: 'strip',
          allowedHosts: ['127.0.0.1'],
          hostSync: { enabled: true },
          packDir: '/tmp/private',
        },
        { publicOnly: true }
      );
      assert.equal(projected.romId, 'recorder');
      assert.equal('allowedHosts' in projected, false);
      assert.equal('hostSync' in projected, false);
      assert.equal('packDir' in projected, false);
    } finally {
      fs.rmSync(base, { recursive: true, force: true });
    }
  });
});
