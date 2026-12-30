import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..', '..');

test('runtime satisfies Node >= 20 LTS', () => {
  const major = Number.parseInt(process.versions.node.split('.')[0], 10);
  assert.ok(Number.isInteger(major) && major >= 20, `Expected Node >= 20, got ${process.versions.node}`);
});

test('package.json enforces pure-Node >=20 ESM with zero native addons or YAML deps', () => {
  const pkgPath = path.join(REPO_ROOT, 'package.json');
  const raw = fs.readFileSync(pkgPath, 'utf8');
  assert.ok(!raw.includes('\r'), 'package.json must use LF line endings');

  const pkg = JSON.parse(raw);
  assert.equal(pkg.name, 'knowledgebase');
  assert.equal(pkg.version, '0.1.0');
  assert.equal(pkg.private, true);
  assert.equal(pkg.license, 'LicenseRef-Proprietary');
  assert.equal(pkg.type, 'module');
  assert.equal(pkg.engines?.node, '>=20');
  assert.equal(pkg.bin?.kb, './bin/kb.mjs');

  assert.equal(pkg.scripts?.test, 'node --test');
  assert.equal(pkg.scripts?.['check:collisions'], 'node scripts/check-collisions.mjs');
  assert.equal(pkg.scripts?.['check:zero-leak'], 'node scripts/check-zero-leak.mjs');

  for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
    const deps = pkg[field] ?? {};
    assert.equal(Object.keys(deps).length, 0, `Expected zero entries in ${field}`);
  }
  assert.equal(pkg.gypfile, undefined, 'gypfile is prohibited');

  const serialized = JSON.stringify(pkg).toLowerCase();
  for (const banned of ['node-gyp', 'prebuild', 'yaml', 'gray-matter', '.node']) {
    assert.ok(!serialized.includes(banned), `package.json must not reference ${banned}`);
  }
});

test('.gitattributes enforces LF line endings and forbids merge=union', () => {
  const attrPath = path.join(REPO_ROOT, '.gitattributes');
  const raw = fs.readFileSync(attrPath, 'utf8');

  assert.ok(!raw.startsWith('\uFEFF'), '.gitattributes must not have a UTF-8 BOM');
  assert.ok(!raw.includes('\r'), '.gitattributes must use LF-only line endings');
  assert.match(raw, /^\*\s+text=auto\s+eol=lf$/m);

  for (const ext of ['*.mjs', '*.json', '*.jsonl', '*.md']) {
    const escaped = ext.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    assert.match(
      raw,
      new RegExp(`^${escaped}\\s+text\\s+eol=lf$`, 'm'),
      `.gitattributes must declare explicit LF rule for ${ext}`
    );
  }

  const forbiddenMerge = ['merge', '=union'].join('');
  assert.ok(!raw.toLowerCase().includes(forbiddenMerge), `.gitattributes must never contain ${forbiddenMerge}`);
});
