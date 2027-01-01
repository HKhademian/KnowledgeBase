import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { serializeLine1Header } from '../../src/core/header.mjs';
import { serializeJsonObject } from '../../src/core/json.mjs';
import { serializeJsonl } from '../../src/core/jsonl.mjs';
import { buildPackIndexes } from '../../src/pack/indexer.mjs';

export const SCALE_PACK_COUNT = 10;
export const SCALE_ENTRIES_PER_PACK = 100;
export const SCALE_TOTAL_ENTRIES = 1000;

function bodyFor(index) {
  if (index === 0) {
    const paragraph = 'Deterministic scale fixture prose for explicit read budget checks. '.repeat(24);
    const lines = [];
    for (let i = 0; i < 12; i += 1) {
      lines.push(`## Section ${i}`);
      lines.push('');
      lines.push(paragraph);
      lines.push('');
    }
    return `# Scale Entry ${index}\n\n## Overview\n\n${paragraph}\n\n${lines.join('\n')}\n`;
  }
  return `# Scale Entry ${index}\n\n## Overview\n\nDeterministic scale fixture entry ${index}.\n\n## Details\n\nLine one for ${index}.\nLine two for ${index}.\nLine three for ${index}.\n`;
}

export function buildScaleFixture({ root = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-cost-')) } = {}) {
  const packs = [];
  let totalEntries = 0;
  for (let p = 0; p < SCALE_PACK_COUNT; p += 1) {
    const packId = `scale-${String(p).padStart(2, '0')}`;
    const packDir = path.join(root, packId);
    fs.mkdirSync(path.join(packDir, 'entries'), { recursive: true });
    const manifest = {
      schemaVersion: 1,
      packId,
      title: `Scale Pack ${p}`,
      version: '1.0.0',
      trust: 'team',
      entryCount: SCALE_ENTRIES_PER_PACK,
      updatedAt: '2026-12-30T10:00:00Z',
    };
    fs.writeFileSync(path.join(packDir, 'pack.json'), serializeJsonObject(manifest, { schema: 'pack' }), 'utf8');
    for (let i = 0; i < SCALE_ENTRIES_PER_PACK; i += 1) {
      const slug = `entry-${String(i).padStart(3, '0')}`;
      const updatedAt = new Date(Date.UTC(2026, 11, 30, 10, 0, 0) - i * 60000 - p * 600000).toISOString();
      const header = {
        id: `${packId}/${slug}`,
        title: `Scale Entry ${p}-${i}`,
        category: i % 3 === 0 ? 'operations' : i % 3 === 1 ? 'architecture' : 'security',
        tags: ['scale', p % 2 === 0 ? 'even-pack' : 'odd-pack'],
        phrases: [`scale phrase ${p} ${i}`],
        updatedAt,
        status: 'active',
        version: '1.0.0',
      };
      fs.writeFileSync(
        path.join(packDir, 'entries', `${slug}.md`),
        serializeLine1Header(header, bodyFor(i), { packId }),
        'utf8'
      );
      totalEntries += 1;
    }
    buildPackIndexes(packDir, { write: true });
    packs.push({ packId, dir: packDir });
  }
  return {
    root,
    packs,
    entryCount: totalEntries,
    cleanup() {
      try {
        fs.rmSync(root, { recursive: true, force: true });
      } catch {
        // best-effort cleanup
      }
    },
  };
}

export function createScaleKbHome(fixture, fixtureRoot = fixture.root) {
  const kbHome = path.join(fixtureRoot, 'kb-home');
  fs.mkdirSync(kbHome, { recursive: true, mode: 0o700 });
  const rows = fixture.packs.map((pack) => ({
    id: pack.packId,
    backend: 'static',
    transport: 'static-fs',
    uri: pack.dir,
    trust: 'team',
    mode: 'ro',
    enabled: true,
    pinnedRef: null,
    authRef: null,
    tags: [],
    packId: pack.packId,
  }));
  fs.writeFileSync(
    path.join(kbHome, 'sources.jsonl'),
    serializeJsonl(rows, { schema: 'source' }),
    { encoding: 'utf8', mode: 0o600 }
  );
  return kbHome;
}
