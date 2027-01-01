import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  HeaderValidationError,
  parseLine1Header,
  serializeLine1Header,
} from '../../src/core/header.mjs';
import { parseJsonl, serializeJsonl } from '../../src/core/jsonl.mjs';
import {
  PackIndexError,
  buildPackIndexes,
  collectMarkdownFiles,
  computeEntrySha256,
  detectCaseCollisions,
  verifyPackIndexes,
} from '../../src/pack/indexer.mjs';

const ISO_TS = '2026-12-30T20:00:00Z';

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-pack-idx-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function writeSyntheticPack(dir, overrides = {}) {
  const packManifest = {
    schemaVersion: 1,
    packId: 'alpha-pack',
    title: 'Alpha Knowledge Pack',
    version: '1.0.0',
    trust: 'team',
    entryCount: 3,
    updatedAt: ISO_TS,
    ...overrides.pack,
  };

  fs.writeFileSync(
    path.join(dir, 'pack.jsonl'),
    serializeJsonl([packManifest], { schema: 'pack' }),
    'utf8'
  );

  const docs = overrides.docs ?? [
    {
      relPath: 'guides/zebra.md',
      header: {
        id: `${packManifest.packId}/zebra-guide`,
        title: 'Zebra Operations Guide',
        category: 'operations',
        tags: ['ops', 'reliability', 'ops'],
        phrases: ['Zero Trust Boundary', 'Deterministic Build'],
        updatedAt: '2026-12-30T19:00:00Z',
        status: 'active',
        version: '1.2.0',
        aliases: ['z-guide', 'a-guide', 'z-guide'],
      },
      body: '# Zebra Guide\n\nUNIQUE_PROSE_BODY_MARKER_ZEBRA_9912 that must never appear in derived indexes.\n',
    },
    {
      relPath: 'README.md',
      header: {
        id: `${packManifest.packId}/alpha-overview`,
        title: 'Alpha Overview',
        category: 'overview',
        tags: ['intro', 'reliability'],
        phrases: ['zero trust boundary', 'alpha pack overview'],
        updatedAt: '2026-12-30T18:00:00Z',
      },
      body: '# Alpha Overview\n\nUNIQUE_PROSE_BODY_MARKER_ALPHA_4410 prose paragraph.\n',
    },
    {
      relPath: 'decisions/0001-design.md',
      header: {
        id: `${packManifest.packId}/adr-0001`,
        title: 'ADR 0001 Design',
        category: 'operations',
        tags: ['adr'],
        phrases: ['architecture record'],
        updatedAt: '2026-12-30T17:00:00Z',
      },
      body: '# ADR 0001\n\nUNIQUE_PROSE_BODY_MARKER_ADR_7721 rationale text.\n',
    },
  ];

  for (const doc of docs) {
    const fullPath = path.join(dir, ...doc.relPath.split('/'));
    fs.mkdirSync(path.dirname(fullPath), { recursive: true });
    const content = serializeLine1Header(doc.header, doc.body, { packId: packManifest.packId });
    fs.writeFileSync(fullPath, content, 'utf8');
  }

  if (overrides.repos !== undefined) {
    fs.writeFileSync(
      path.join(dir, 'repos.jsonl'),
      serializeJsonl(overrides.repos, { schema: 'repoEdge' }),
      'utf8'
    );
  }

  if (overrides.tombstones !== undefined) {
    fs.writeFileSync(
      path.join(dir, 'tombstones.jsonl'),
      serializeJsonl(overrides.tombstones, { schema: 'tombstone' }),
      'utf8'
    );
  }

  return packManifest;
}

test('TC-P1-02: deterministic byte-for-byte index rebuild, zero prose duplication, and lossless root manifest sorting', () => {
  withTempDir((tmp) => {
    const unsortedRepos = [
      {
        uri: 'https://KB.Example.invalid:443/org/zeta-pack.git/',
        trust: 'local',
        packId: 'zeta-pack',
        label: 'Zeta Child Pack',
        transport: 'git-remote',
        pinnedRef: 'v1.0.0',
        authRef: null,
        enabled: true,
      },
      {
        uri: 'git@kb.example.invalid:org/beta-pack.git',
        trust: 'project',
        packId: 'beta-pack',
        enabled: true,
      },
    ];

    const unsortedTombstones = [
      {
        id: 'alpha-pack/old-zeta',
        reasonCode: 'withdrawn',
        deletedAt: '2026-12-30T15:00:00Z',
        emitterPackId: 'alpha-pack',
        replacedBy: 'alpha-pack/zebra-guide',
        targetTrust: 'project',
      },
      {
        id: 'alpha-pack/old-alpha',
        reasonCode: 'reorganized',
        deletedAt: '2026-12-30T12:00:00Z',
      },
    ];

    writeSyntheticPack(tmp, {
      repos: unsortedRepos,
      tombstones: unsortedTombstones,
    });

    // Also add files inside .git/ and node_modules/ to confirm they are skipped
    fs.mkdirSync(path.join(tmp, '.git'), { recursive: true });
    fs.writeFileSync(path.join(tmp, '.git', 'IGNORED.md'), '# Not a kb entry\n', 'utf8');
    fs.mkdirSync(path.join(tmp, 'node_modules', 'pkg'), { recursive: true });
    fs.writeFileSync(path.join(tmp, 'node_modules', 'pkg', 'README.md'), '# Ignored dep\n', 'utf8');

    const rootReposBefore = fs.readFileSync(path.join(tmp, 'repos.jsonl'));
    const rootTombstonesBefore = fs.readFileSync(path.join(tmp, 'tombstones.jsonl'));

    const run1 = buildPackIndexes(tmp);
    const snapshot1 = {};
    for (const [kind, filePath] of Object.entries(run1.files)) {
      const buf = fs.readFileSync(filePath);
      const text = buf.toString('utf8');
      assert.equal(text.includes('\r'), false, `${kind}.jsonl must be LF-only`);
      assert.equal(text.startsWith('\uFEFF'), false, `${kind}.jsonl must have no BOM`);
      snapshot1[kind] = buf;
    }

    // Second rebuild must be byte-for-byte identical
    const run2 = buildPackIndexes(tmp);
    for (const [kind, filePath] of Object.entries(run2.files)) {
      const buf2 = fs.readFileSync(filePath);
      assert.equal(
        buf2.equals(snapshot1[kind]),
        true,
        `Expected ${kind}.jsonl to be byte-for-byte identical across runs`
      );
    }

    const verification = verifyPackIndexes(tmp);
    assert.equal(verification.ok, true);
    assert.deepEqual(verification.mismatches, []);

    // Root authored manifests MUST NEVER be wiped or mutated
    assert.equal(fs.readFileSync(path.join(tmp, 'repos.jsonl')).equals(rootReposBefore), true);
    assert.equal(
      fs.readFileSync(path.join(tmp, 'tombstones.jsonl')).equals(rootTombstonesBefore),
      true
    );

    // Zero prose duplication across all derived indexes
    for (const [kind, buf] of Object.entries(snapshot1)) {
      const rawText = buf.toString('utf8');
      assert.equal(rawText.includes('UNIQUE_PROSE_BODY_MARKER_ZEBRA_9912'), false, `Prose leaked in ${kind}`);
      assert.equal(rawText.includes('UNIQUE_PROSE_BODY_MARKER_ALPHA_4410'), false, `Prose leaked in ${kind}`);
      assert.equal(rawText.includes('UNIQUE_PROSE_BODY_MARKER_ADR_7721'), false, `Prose leaked in ${kind}`);
      assert.equal(rawText.includes('bodyMd'), false, `bodyMd field leaked in ${kind}`);
    }

    // Verify entries.jsonl schema, sorting, sha256, and optional metadata
    const entries = parseJsonl(snapshot1.entries, { schema: 'indexEntry' });
    assert.deepEqual(
      entries.map((e) => e.id),
      ['alpha-pack/adr-0001', 'alpha-pack/alpha-overview', 'alpha-pack/zebra-guide']
    );
    const zebraEntry = entries[2];
    assert.equal(zebraEntry.path, 'guides/zebra.md');
    assert.equal('tags' in zebraEntry, false);
    assert.equal('phrases' in zebraEntry, false);
    assert.equal(Object.prototype.hasOwnProperty.call(zebraEntry, 'aliases'), false);
    assert.equal(zebraEntry.status, 'active');
    assert.equal(zebraEntry.version, '1.2.0');
    assert.equal(zebraEntry.byteLength, fs.readFileSync(path.join(tmp, 'guides', 'zebra.md')).byteLength);
    assert.equal(
      zebraEntry.sha256,
      computeEntrySha256(fs.readFileSync(path.join(tmp, 'guides', 'zebra.md')))
    );

    // Verify categories.jsonl
    const categories = parseJsonl(snapshot1.categories, { schema: 'indexCategory' });
    assert.deepEqual(categories, [
      {
        category: 'operations',
        count: 2,
        ids: ['alpha-pack/adr-0001', 'alpha-pack/zebra-guide'],
      },
      {
        category: 'overview',
        count: 1,
        ids: ['alpha-pack/alpha-overview'],
      },
    ]);

    // Verify tags.jsonl
    const tags = parseJsonl(snapshot1.tags, { schema: 'indexTag' });
    assert.deepEqual(tags, [
      { tag: 'adr', count: 1, ids: ['alpha-pack/adr-0001'] },
      { tag: 'intro', count: 1, ids: ['alpha-pack/alpha-overview'] },
      { tag: 'ops', count: 1, ids: ['alpha-pack/zebra-guide'] },
      {
        tag: 'reliability',
        count: 2,
        ids: ['alpha-pack/alpha-overview', 'alpha-pack/zebra-guide'],
      },
    ]);

    // Verify phrases.jsonl normalized lowercase merging & sorting
    const phrases = parseJsonl(snapshot1.phrases, { schema: 'indexPhrase' });
    assert.deepEqual(phrases, [
      { phrase: 'alpha pack overview', count: 1, ids: ['alpha-pack/alpha-overview'] },
      { phrase: 'architecture record', count: 1, ids: ['alpha-pack/adr-0001'] },
      { phrase: 'deterministic build', count: 1, ids: ['alpha-pack/zebra-guide'] },
      {
        phrase: 'zero trust boundary',
        count: 2,
        ids: ['alpha-pack/alpha-overview', 'alpha-pack/zebra-guide'],
      },
    ]);

    // Verify lossless sorted index/repos.jsonl & index/tombstones.jsonl
    const indexRepos = parseJsonl(snapshot1.repos, { schema: 'repoEdge' });
    assert.equal(indexRepos.length, 2);
    assert.equal(indexRepos[0].packId, 'beta-pack');
    assert.equal(indexRepos[1].packId, 'zeta-pack');
    assert.deepEqual(indexRepos[1], unsortedRepos[0]);

    const indexTombstones = parseJsonl(snapshot1.tombstones, { schema: 'tombstone' });
    assert.equal(indexTombstones.length, 2);
    assert.equal(indexTombstones[0].id, 'alpha-pack/old-alpha');
    assert.equal(indexTombstones[1].id, 'alpha-pack/old-zeta');
    assert.deepEqual(indexTombstones[1], unsortedTombstones[0]);
  });
});

test('TC-P1-02 / SEC-P1-01: indexer rejects symlinks, cross-pack ID spoofing, unauthorized tombstones, and duplicate IDs', () => {
  // 1. Symlinked markdown file inside pack
  withTempDir((tmp) => {
    const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-outside-'));
    try {
      const outsideFile = path.join(outsideDir, 'secret.md');
      fs.writeFileSync(
        outsideFile,
        serializeLine1Header(
          {
            id: 'alpha-pack/secret',
            title: 'Outside',
            category: 'ops',
            tags: ['x'],
            phrases: ['outside'],
            updatedAt: ISO_TS,
          },
          '# Secret\n'
        ),
        'utf8'
      );
      writeSyntheticPack(tmp);
      fs.symlinkSync(outsideFile, path.join(tmp, 'linked.md'));

      assert.throws(
        () => buildPackIndexes(tmp),
        (err) => err instanceof PackIndexError && err.code === 'KB_SYMLINK_REJECTED'
      );
    } finally {
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }
  });

  // 2. Symlinked index directory is rejected
  withTempDir((tmp) => {
    const outsideIndex = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-idx-out-'));
    try {
      writeSyntheticPack(tmp);
      fs.symlinkSync(outsideIndex, path.join(tmp, 'index'));

      assert.throws(
        () => buildPackIndexes(tmp),
        (err) => err instanceof PackIndexError && err.code === 'KB_SYMLINK_REJECTED'
      );
    } finally {
      fs.rmSync(outsideIndex, { recursive: true, force: true });
    }
  });

  // 3. Cross-pack ID spoofing in .md line-1 header is rejected
  withTempDir((tmp) => {
    writeSyntheticPack(tmp);
    const spoofedMd = `<!-- kb: ${JSON.stringify({
      id: 'victim-pack/hijack',
      title: 'Spoofed Entry',
      category: 'ops',
      tags: ['spoof'],
      phrases: ['spoofed phrase'],
      updatedAt: ISO_TS,
    })} -->\n# Spoofed\n`;
    fs.writeFileSync(path.join(tmp, 'spoof.md'), spoofedMd, 'utf8');

    assert.throws(
      () => buildPackIndexes(tmp),
      (err) => err instanceof HeaderValidationError && err.code === 'KB_HEADER_PACK_MISMATCH'
    );
  });

  // 4. Duplicate entry ID across two files in the same pack is rejected
  withTempDir((tmp) => {
    writeSyntheticPack(tmp);
    const dupContent = serializeLine1Header(
      {
        id: 'alpha-pack/alpha-overview',
        title: 'Duplicate ID Entry',
        category: 'overview',
        tags: ['dup'],
        phrases: ['dup'],
        updatedAt: ISO_TS,
      },
      '# Duplicate\n'
    );
    fs.writeFileSync(path.join(tmp, 'duplicate.md'), dupContent, 'utf8');

    assert.throws(
      () => buildPackIndexes(tmp),
      (err) => err instanceof PackIndexError && err.code === 'KB_DUPLICATE_ENTRY_ID'
    );
  });

  // 5. Cross-namespace tombstone in root tombstones.jsonl is rejected
  withTempDir((tmp) => {
    writeSyntheticPack(tmp, {
      tombstones: [
        {
          id: 'other-pack/target',
          reasonCode: 'invalid',
          deletedAt: ISO_TS,
        },
      ],
    });
    assert.throws(() => buildPackIndexes(tmp));
  });

  // 6. Trust-escalating tombstone (team pack targeting official targetTrust) is rejected
  withTempDir((tmp) => {
    writeSyntheticPack(tmp, {
      pack: { trust: 'team' },
      tombstones: [
        {
          id: 'alpha-pack/zebra-guide',
          reasonCode: 'invalid',
          deletedAt: ISO_TS,
          targetTrust: 'official',
        },
      ],
    });
    assert.throws(
      () => buildPackIndexes(tmp),
      (err) => err instanceof PackIndexError && err.code === 'KB_TOMBSTONE_UNAUTHORIZED'
    );
  });
});

test('TC-P1-02: case-insensitive path collision detector catches file and directory collisions', () => {
  const fileCollisions = detectCaseCollisions(['guides/Setup.md', 'guides/setup.md', 'README.md']);
  assert.equal(fileCollisions.length, 1);
  assert.equal(fileCollisions[0].kind, 'file');
  assert.deepEqual(fileCollisions[0].paths, ['guides/Setup.md', 'guides/setup.md']);

  const dirCollisions = detectCaseCollisions(['Guides/a.md', 'guides/b.md']);
  assert.equal(dirCollisions.length, 1);
  assert.equal(dirCollisions[0].kind, 'directory');
  assert.deepEqual(dirCollisions[0].paths, ['Guides', 'guides']);

  // Verify collectMarkdownFiles & buildPackIndexes reject case collisions even on case-insensitive host FS
  withTempDir((tmp) => {
    writeSyntheticPack(tmp);
    const canonicalTmp = fs.realpathSync(tmp);
    const realReadmePath = path.join(canonicalTmp, 'README.md');
    const fakeLowerReadmePath = path.join(canonicalTmp, 'readme.md');
    const mockFs = {
      ...fs,
      readdirSync(targetDir, ...rest) {
        const real = fs.realpathSync(targetDir);
        const list = fs.readdirSync(targetDir, ...rest);
        if (real === canonicalTmp) {
          return [...list, 'readme.md'];
        }
        return list;
      },
      lstatSync(targetPath, ...rest) {
        if (targetPath === fakeLowerReadmePath) {
          return fs.lstatSync(realReadmePath, ...rest);
        }
        return fs.lstatSync(targetPath, ...rest);
      },
      realpathSync(targetPath, ...rest) {
        if (targetPath === fakeLowerReadmePath) {
          return realReadmePath;
        }
        return fs.realpathSync(targetPath, ...rest);
      },
    };

    assert.throws(
      () => collectMarkdownFiles(tmp, { fs: mockFs }),
      (err) => err instanceof PackIndexError && err.code === 'KB_CASE_COLLISION'
    );
    assert.throws(
      () => buildPackIndexes(tmp, { fs: mockFs }),
      (err) => err instanceof PackIndexError && err.code === 'KB_CASE_COLLISION'
    );
  });
});

function assertExternalPackInvariants(fixtureDir) {
  const packManifestPath = path.join(fixtureDir, 'pack.jsonl');
  assert.equal(fs.existsSync(packManifestPath), true, 'Expected pack.jsonl in external pack fixture');

  const sourcePackBefore = fs.readFileSync(packManifestPath);
  const entriesIndexPath = path.join(fixtureDir, 'index', 'entries.jsonl');
  const hadEntriesBefore = fs.existsSync(entriesIndexPath);
  const sourceEntriesBefore = hadEntriesBefore ? fs.readFileSync(entriesIndexPath) : null;

  withTempDir((tmpCopy) => {
    function copyPackWithoutGit(srcDir, dstDir) {
      fs.mkdirSync(dstDir, { recursive: true });
      for (const name of fs.readdirSync(srcDir)) {
        if (name === '.git') continue;
        const srcPath = path.join(srcDir, name);
        const dstPath = path.join(dstDir, name);
        const stat = fs.lstatSync(srcPath);
        assert.equal(stat.isSymbolicLink(), false);
        if (stat.isDirectory()) {
          copyPackWithoutGit(srcPath, dstPath);
        } else if (stat.isFile()) {
          fs.copyFileSync(srcPath, dstPath);
        }
      }
    }

    copyPackWithoutGit(fixtureDir, tmpCopy);

    const firstBuild = buildPackIndexes(tmpCopy);
    assert.equal(typeof firstBuild.pack.packId, 'string');
    assert.ok(firstBuild.pack.packId.length > 0);
    assert.ok(firstBuild.entries.length > 0, 'Expected non-empty entries in external pack');
    for (const entry of firstBuild.entries) {
      assert.equal(entry.id.startsWith(`${firstBuild.pack.packId}/`), true);
    }

    const firstBytes = {};
    for (const [kind, filePath] of Object.entries(firstBuild.files)) {
      firstBytes[kind] = fs.readFileSync(filePath);
      assert.equal(firstBytes[kind].toString('utf8').includes('bodyMd'), false);
    }

    // Verify prose body lines from markdown files are never duplicated in derived entries.jsonl
    const entriesRaw = firstBytes.entries.toString('utf8');
    for (const entry of firstBuild.entries) {
      const mdPath = path.join(tmpCopy, ...entry.path.split('/'));
      const { header, bodyMd } = parseLine1Header(fs.readFileSync(mdPath), {
        packId: firstBuild.pack.packId,
      });
      const headerJson = JSON.stringify(header);
      for (const rawLine of bodyMd.split('\n')) {
        const trimmedLine = rawLine.trim();
        if (trimmedLine.length >= 24 && !headerJson.includes(trimmedLine)) {
          assert.equal(
            entriesRaw.includes(trimmedLine),
            false,
            `Unexpected prose duplication in entries.jsonl from ${entry.path}`
          );
        }
      }
    }

    // Rebuild a second time and verify byte-for-byte identity
    const secondBuild = buildPackIndexes(tmpCopy);
    for (const [kind, filePath] of Object.entries(secondBuild.files)) {
      assert.equal(fs.readFileSync(filePath).equals(firstBytes[kind]), true);
    }
    assert.equal(verifyPackIndexes(tmpCopy).ok, true);
  });

  // Assert external source pack remained 100% untouched
  assert.equal(fs.readFileSync(packManifestPath).equals(sourcePackBefore), true);
  assert.equal(fs.existsSync(entriesIndexPath), hadEntriesBefore);
  if (hadEntriesBefore && sourceEntriesBefore !== null) {
    assert.equal(fs.readFileSync(entriesIndexPath).equals(sourceEntriesBefore), true);
  }
}

test('TC-P1-02: nested */index/ directories are indexed while root index/ is skipped and root Index/ vs index/ collisions fail closed', () => {
  withTempDir((tmp) => {
    writeSyntheticPack(tmp, {
      pack: { entryCount: 2 },
      docs: [
        {
          relPath: 'guides/index/intro.md',
          header: {
            id: 'alpha-pack/guides-index-intro',
            title: 'Guides Nested Index Intro',
            category: 'guides',
            tags: ['nested', 'guides'],
            phrases: ['nested index directory'],
            updatedAt: ISO_TS,
          },
          body: '# Nested Guides Index\n\nNested directory named index must be indexed.\n',
        },
        {
          relPath: 'README.md',
          header: {
            id: 'alpha-pack/readme',
            title: 'Pack Root Readme',
            category: 'overview',
            tags: ['root'],
            phrases: ['pack root readme'],
            updatedAt: ISO_TS,
          },
          body: '# Root Readme\n\nOverview prose.\n',
        },
      ],
    });

    const collectedBefore = collectMarkdownFiles(tmp);
    assert.deepEqual(collectedBefore, ['README.md', 'guides/index/intro.md']);

    const built = buildPackIndexes(tmp, { strictEntryCount: true });
    assert.deepEqual(
      built.entries.map((e) => e.path),
      ['guides/index/intro.md', 'README.md']
    );

    // Put a decoy .md inside root index/ to verify root index/ stays skipped on rebuild
    fs.writeFileSync(path.join(tmp, 'index', 'decoy.md'), '# Not an authored entry\n', 'utf8');
    assert.deepEqual(collectMarkdownFiles(tmp), ['README.md', 'guides/index/intro.md']);

    // Root-level Index/ vs index/ case collision must be detected even though root index/ is skipped
    const canonicalTmp = fs.realpathSync(tmp);
    const realIndexPath = path.join(canonicalTmp, 'index');
    const fakeUpperIndexDir = path.join(canonicalTmp, 'Index');
    const mockFs = {
      ...fs,
      readdirSync(targetDir, ...rest) {
        if (targetDir === fakeUpperIndexDir) {
          return [];
        }
        const real = fs.realpathSync(targetDir);
        if (real === canonicalTmp) {
          const list = fs.readdirSync(targetDir, ...rest);
          return [...list, 'Index'];
        }
        return fs.readdirSync(targetDir, ...rest);
      },
      lstatSync(targetPath, ...rest) {
        if (targetPath === fakeUpperIndexDir) {
          return fs.lstatSync(realIndexPath, ...rest);
        }
        return fs.lstatSync(targetPath, ...rest);
      },
      realpathSync(targetPath, ...rest) {
        if (targetPath === fakeUpperIndexDir) {
          return realIndexPath;
        }
        return fs.realpathSync(targetPath, ...rest);
      },
    };

    assert.throws(
      () => collectMarkdownFiles(tmp, { fs: mockFs }),
      (err) => err instanceof PackIndexError && err.code === 'KB_CASE_COLLISION'
    );
  });

  // Also reject symlink pack root even with trailing path separator
  withTempDir((tmp) => {
    const linkParent = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-idx-link-'));
    try {
      writeSyntheticPack(tmp);
      const symlinkRoot = path.join(linkParent, 'pack-link');
      fs.symlinkSync(tmp, symlinkRoot);

      assert.throws(
        () => buildPackIndexes(`${symlinkRoot}${path.sep}`),
        (err) => err instanceof PackIndexError && err.code === 'KB_SYMLINK_REJECTED'
      );
    } finally {
      fs.rmSync(linkParent, { recursive: true, force: true });
    }
  });
});

test('TC-P1-02: optional KB_EXTERNAL_PACK_FIXTURE rebuilds deterministically inside an isolated temp copy', () => {
  // Always verify the generic external fixture invariant harness on a synthetic fixture first
  withTempDir((syntheticFixture) => {
    writeSyntheticPack(syntheticFixture);
    buildPackIndexes(syntheticFixture);
    assertExternalPackInvariants(syntheticFixture);
  });

  const fixtureDir = process.env.KB_EXTERNAL_PACK_FIXTURE?.trim() ?? '';
  if (!fixtureDir) {
    return;
  }

  assertExternalPackInvariants(fixtureDir);
});
