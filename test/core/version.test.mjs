import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import { formatVersionString, resolveBuildInfo } from '../../src/core/version.mjs';

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-version-test-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function writePkg(dir, version = '0.1.0') {
  fs.writeFileSync(path.join(dir, 'package.json'), `${JSON.stringify({ name: 'test-kb', version }, null, 2)}\n`, 'utf8');
}

describe('src/core/version zero-subprocess commit resolution', () => {
  it('prefers valid build-info.json over .git/HEAD', () => {
    withTempDir((dir) => {
      writePkg(dir, '1.2.3');
      const buildSha = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678';
      const gitSha = 'ffffffffffffffffffffffffffffffffffffffff';
      fs.writeFileSync(
        path.join(dir, 'build-info.json'),
        `${JSON.stringify({ version: '1.2.3', commit: buildSha.toUpperCase() }, null, 2)}\n`,
        'utf8'
      );
      fs.mkdirSync(path.join(dir, '.git', 'refs', 'heads'), { recursive: true });
      fs.writeFileSync(path.join(dir, '.git', 'HEAD'), 'ref: refs/heads/dev\n', 'utf8');
      fs.writeFileSync(path.join(dir, '.git', 'refs', 'heads', 'dev'), `${gitSha}\n`, 'utf8');

      const info = resolveBuildInfo({ packageRoot: dir });
      assert.deepEqual(info, {
        version: '1.2.3',
        commit: buildSha,
        shortCommit: 'a1b2c3d',
        source: 'build-info',
      });
      assert.equal(formatVersionString({ packageRoot: dir }), 'kb 1.2.3 (a1b2c3d)');
    });
  });

  it('ignores symlinked and oversized build-info.json files', () => {
    withTempDir((dir) => {
      writePkg(dir, '0.1.0');
      const outside = path.join(dir, 'outside.json');
      const gitSha = '1234567890abcdef1234567890abcdef12345678';
      fs.writeFileSync(outside, JSON.stringify({ commit: 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef' }), 'utf8');
      fs.symlinkSync(outside, path.join(dir, 'build-info.json'));

      fs.mkdirSync(path.join(dir, '.git'), { recursive: true });
      fs.writeFileSync(path.join(dir, '.git', 'HEAD'), `${gitSha}\n`, 'utf8');

      const fromSymlink = resolveBuildInfo({ packageRoot: dir });
      assert.equal(fromSymlink.commit, gitSha);
      assert.equal(fromSymlink.source, 'git');

      fs.unlinkSync(path.join(dir, 'build-info.json'));
      fs.writeFileSync(
        path.join(dir, 'build-info.json'),
        JSON.stringify({ commit: 'deadbeef', pad: 'x'.repeat(5000) }),
        'utf8'
      );
      const fromOversized = resolveBuildInfo({ packageRoot: dir });
      assert.equal(fromOversized.commit, gitSha);
      assert.equal(fromOversized.source, 'git');
    });
  });

  it('resolves loose ref in .git/HEAD', () => {
    withTempDir((dir) => {
      writePkg(dir, '0.1.0');
      const sha = '0f1e2d3c4b5a69788796a5b4c3d2e1f001122334';
      fs.mkdirSync(path.join(dir, '.git', 'refs', 'heads', 'feature'), { recursive: true });
      fs.writeFileSync(path.join(dir, '.git', 'HEAD'), 'ref: refs/heads/feature/topic\n', 'utf8');
      fs.writeFileSync(path.join(dir, '.git', 'refs', 'heads', 'feature', 'topic'), `${sha}\n`, 'utf8');

      assert.deepEqual(resolveBuildInfo({ packageRoot: dir }), {
        version: '0.1.0',
        commit: sha,
        shortCommit: '0f1e2d3',
        source: 'git',
      });
    });
  });

  it('resolves detached HEAD SHA', () => {
    withTempDir((dir) => {
      writePkg(dir, '0.1.0');
      const sha = 'abcdef0123456789abcdef0123456789abcdef01';
      fs.mkdirSync(path.join(dir, '.git'), { recursive: true });
      fs.writeFileSync(path.join(dir, '.git', 'HEAD'), `${sha}\n`, 'utf8');

      assert.equal(formatVersionString({ packageRoot: dir }), 'kb 0.1.0 (abcdef0)');
    });
  });

  it('falls back to packed-refs when loose ref is absent', () => {
    withTempDir((dir) => {
      writePkg(dir, '0.1.0');
      const sha = 'fedcba9876543210fedcba9876543210fedcba98';
      fs.mkdirSync(path.join(dir, '.git'), { recursive: true });
      fs.writeFileSync(path.join(dir, '.git', 'HEAD'), 'ref: refs/heads/dev\n', 'utf8');
      fs.writeFileSync(
        path.join(dir, '.git', 'packed-refs'),
        `# pack-refs with: peeled fully-peeled sorted\n${sha} refs/heads/dev\n^0000000000000000000000000000000000000000\n`,
        'utf8'
      );

      assert.deepEqual(resolveBuildInfo({ packageRoot: dir }), {
        version: '0.1.0',
        commit: sha,
        shortCommit: 'fedcba9',
        source: 'git',
      });
    });
  });

  it('supports .git file with gitdir: and commondir', () => {
    withTempDir((dir) => {
      const worktree = path.join(dir, 'wt');
      const commonDir = path.join(dir, 'repo.git');
      const gitDir = path.join(commonDir, 'worktrees', 'wt');
      const sha = '2468ace013579bdf2468ace013579bdf2468ace0';

      fs.mkdirSync(worktree, { recursive: true });
      fs.mkdirSync(gitDir, { recursive: true });
      fs.mkdirSync(path.join(commonDir, 'refs', 'heads'), { recursive: true });
      writePkg(worktree, '0.1.0');

      fs.writeFileSync(path.join(worktree, '.git'), 'gitdir: ../repo.git/worktrees/wt\n', 'utf8');
      fs.writeFileSync(path.join(gitDir, 'commondir'), '../..\n', 'utf8');
      fs.writeFileSync(path.join(gitDir, 'HEAD'), 'ref: refs/heads/dev\n', 'utf8');
      fs.writeFileSync(path.join(commonDir, 'refs', 'heads', 'dev'), `${sha}\n`, 'utf8');

      assert.deepEqual(resolveBuildInfo({ packageRoot: worktree }), {
        version: '0.1.0',
        commit: sha,
        shortCommit: '2468ace',
        source: 'git',
      });
    });
  });

  it('rejects traversal refs and falls back cleanly when .git is missing', () => {
    withTempDir((dir) => {
      writePkg(dir, '0.1.0');
      assert.deepEqual(resolveBuildInfo({ packageRoot: dir }), {
        version: '0.1.0',
        commit: null,
        shortCommit: null,
        source: null,
      });
      assert.equal(formatVersionString({ packageRoot: dir }), 'kb 0.1.0');

      fs.mkdirSync(path.join(dir, '.git'), { recursive: true });
      fs.writeFileSync(path.join(dir, '.git', 'HEAD'), 'ref: refs/heads/../../secret\n', 'utf8');
      assert.equal(resolveBuildInfo({ packageRoot: dir }).commit, null);
      assert.equal(formatVersionString({ packageRoot: dir }), 'kb 0.1.0');
    });
  });
});
