import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { ROM_MANIFEST_SCHEMA, validateSchema } from '../../src/core/schemas.mjs';
import {
  ROM_MANIFEST_FILE,
  ROM_MANIFEST_MAX_BYTES,
  ROM_PROSE_KEYS,
  RomManifestError,
  discoverRomManifest,
  loadRomManifest,
  parseRomManifest,
  serializeRomManifest,
} from '../../src/rom/manifest.mjs';

function makeTempDir(prefix = 'kb-rom-manifest-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function validManifest(overrides = {}) {
  return {
    schemaVersion: 1,
    romId: 'recorder',
    packId: 'recorder-pack',
    version: '1.0.0',
    maxTrust: 'project',
    title: 'Recorder ROM',
    mcpToolPrefix: 'recorder_',
    secretPlane: false,
    publicExportPolicy: 'allow',
    usesLoopbackTcp: false,
    romDataDir: 'rom-data',
    binary: 'kb-rom-recorder',
    capabilities: ['capture', 'provenance'],
    updatedAt: '2026-12-30T20:00:00Z',
    ...overrides,
  };
}

describe('PA-068 / SEC-ROM-01: Sibling rom.json strict schema and loader', () => {
  it('validates kb://schemas/rom with additionalProperties: false and round-trips pretty-printed JSON', () => {
    assert.equal(ROM_MANIFEST_SCHEMA.$id, 'kb://schemas/rom');
    assert.equal(ROM_MANIFEST_SCHEMA.additionalProperties, false);
    assert.equal(ROM_MANIFEST_FILE, 'rom.json');
    assert.equal(ROM_MANIFEST_MAX_BYTES, 4096);

    const sample = validManifest();
    assert.equal(validateSchema('rom', sample).ok, true);

    const serialized = serializeRomManifest(sample);
    assert.equal(serialized, `${JSON.stringify(sample, null, 2)}\n`);
    assert.ok(serialized.endsWith('\n'));
    assert.equal(serialized.includes('\r'), false);
    const parsed = parseRomManifest(serialized);
    assert.deepEqual(parsed.manifest, sample);
    assert.ok(parsed.byteLength > 0 && parsed.byteLength <= 4096);
    assert.deepEqual(parseRomManifest(`${JSON.stringify(sample)}\n`).manifest, sample);

    const dir = makeTempDir();
    try {
      fs.writeFileSync(path.join(dir, 'rom.json'), serialized, 'utf8');
      const loaded = loadRomManifest(dir);
      assert.deepEqual(loaded.manifest, sample);
      assert.equal(loaded.path, path.join(dir, 'rom.json'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('SEC-ROM-01: rejects unknown extra keys and all prose keys (description, notes, summary, reason)', () => {
    assert.ok(ROM_PROSE_KEYS.includes('description'));
    assert.ok(ROM_PROSE_KEYS.includes('notes'));
    assert.ok(ROM_PROSE_KEYS.includes('summary'));
    assert.ok(ROM_PROSE_KEYS.includes('reason'));

    for (const proseKey of ['description', 'notes', 'summary', 'reason', 'bodyMd', 'content']) {
      const bad = { ...validManifest(), [proseKey]: 'Human prose does not belong in rom.json.' };
      assert.equal(validateSchema('rom', bad).ok, false);
      assert.throws(
        () => parseRomManifest(`${JSON.stringify(bad)}\n`),
        (err) => err instanceof RomManifestError && err.code === 'KB_ROM_MANIFEST_INVALID'
      );
    }

    const withExtra = { ...validManifest(), unknownKey: 'nope' };
    assert.throws(
      () => parseRomManifest(`${JSON.stringify(withExtra)}\n`),
      (err) => err instanceof RomManifestError && err.code === 'KB_ROM_MANIFEST_INVALID'
    );
  });

  it('SEC-ROM-01: enforces <= 4096 UTF-8 byte ceiling, single JSON object, LF-only, no BOM, no CRLF', () => {
    const base = validManifest();
    const validLine = `${JSON.stringify(base)}\n`;
    assert.equal(parseRomManifest(validLine).manifest.romId, 'recorder');

    // Oversized (> 4096 bytes) must fail with KB_ROM_MANIFEST_INVALID
    const oversized = `${JSON.stringify({ ...base, capabilities: Array.from({ length: 80 }, (_, i) => `cap-${'a'.repeat(50)}-${i}`) })}\n`;
    assert.ok(Buffer.byteLength(oversized, 'utf8') > 4096);
    assert.throws(
      () => parseRomManifest(oversized),
      (err) => err instanceof RomManifestError && err.code === 'KB_ROM_MANIFEST_INVALID'
    );

    // Multi-object / trailing garbage rom.json rejected
    assert.throws(
      () => parseRomManifest(`${JSON.stringify(base)}\n${JSON.stringify(base)}\n`),
      (err) => err instanceof RomManifestError && err.code === 'KB_ROM_MANIFEST_INVALID'
    );
    assert.throws(
      () => parseRomManifest('[]\n'),
      (err) => err instanceof RomManifestError && err.code === 'KB_ROM_MANIFEST_INVALID'
    );

    // UTF-8 BOM (string and bytes) rejected
    assert.throws(
      () => parseRomManifest(`\uFEFF${validLine}`),
      (err) => err instanceof RomManifestError && err.code === 'KB_ROM_MANIFEST_INVALID'
    );
    const bomBuf = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(validLine, 'utf8')]);
    assert.throws(
      () => parseRomManifest(bomBuf),
      (err) => err instanceof RomManifestError && err.code === 'KB_ROM_MANIFEST_INVALID'
    );

    // CRLF and bare CR rejected
    assert.throws(
      () => parseRomManifest(`${JSON.stringify(base)}\r\n`),
      (err) => err instanceof RomManifestError && err.code === 'KB_ROM_MANIFEST_INVALID'
    );
    assert.throws(
      () => parseRomManifest(`${JSON.stringify(base)}\r`),
      (err) => err instanceof RomManifestError && err.code === 'KB_ROM_MANIFEST_INVALID'
    );

    // Invalid UTF-8 bytes rejected
    assert.throws(
      () => parseRomManifest(Uint8Array.from([0xff, 0xfe, 0xfd])),
      (err) => err instanceof RomManifestError && err.code === 'KB_ROM_MANIFEST_INVALID'
    );

    // Prototype pollution rejected
    assert.throws(
      () => parseRomManifest('{"__proto__":{"polluted":true},"schemaVersion":1,"romId":"a","packId":"a","version":"1","maxTrust":"local"}\n'),
      (err) => err instanceof RomManifestError && err.code === 'KB_ROM_MANIFEST_INVALID'
    );
  });

  it('rejects secretPlane: true without publicExportPolicy: "exclude" and reserved kb_ prefix', () => {
    const badVault = validManifest({
      romId: 'vault',
      packId: 'vault-pack',
      mcpToolPrefix: 'vault_',
      secretPlane: true,
      publicExportPolicy: 'allow',
    });
    assert.equal(validateSchema('rom', badVault).ok, false);
    assert.throws(
      () => parseRomManifest(`${JSON.stringify(badVault)}\n`),
      (err) => err instanceof RomManifestError && err.code === 'KB_ROM_MANIFEST_INVALID'
    );

    const goodVault = { ...badVault, publicExportPolicy: 'exclude' };
    assert.equal(validateSchema('rom', goodVault).ok, true);

    const badPrefix = validManifest({ mcpToolPrefix: 'kb_' });
    assert.equal(validateSchema('rom', badPrefix).ok, false);
  });

  it('discoverRomManifest returns null when sibling rom.json is absent and rejects symlinked rom.json', () => {
    const dir = makeTempDir();
    try {
      assert.equal(discoverRomManifest(dir), null);
      assert.throws(
        () => loadRomManifest(dir),
        (err) => err instanceof RomManifestError && err.code === 'KB_ROM_MANIFEST_NOT_FOUND'
      );

      if (process.platform !== 'win32') {
        const target = path.join(dir, 'real-rom.json');
        fs.writeFileSync(target, serializeRomManifest(validManifest()), 'utf8');
        fs.symlinkSync(target, path.join(dir, 'rom.json'));
        assert.throws(
          () => loadRomManifest(dir),
          (err) => err instanceof RomManifestError && err.code === 'KB_SYMLINK_REJECTED'
        );
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
