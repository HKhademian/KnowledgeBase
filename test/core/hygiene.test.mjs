import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { checkCollisions, findPathCollisions } from '../../scripts/check-collisions.mjs';
import { checkZeroLeak } from '../../scripts/check-zero-leak.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..', '..');
const ZERO_LEAK_SCRIPT = path.join(REPO_ROOT, 'scripts', 'check-zero-leak.mjs');

const GIT_OPTS = {
  encoding: 'utf8',
  shell: false,
  windowsHide: true,
};

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-hygiene-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function initTempGitRepo(dir) {
  execFileSync('git', ['init', '-q'], { ...GIT_OPTS, cwd: dir });
  execFileSync('git', ['config', 'user.name', 'Test Author'], { ...GIT_OPTS, cwd: dir });
  execFileSync('git', ['config', 'user.email', 'test@example.invalid'], { ...GIT_OPTS, cwd: dir });
}

function sha12(value) {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 12);
}

test('findPathCollisions detects file and directory case collisions', () => {
  const fileCollisions = findPathCollisions(['Foo.txt', 'foo.txt', 'bar.txt']);
  assert.equal(fileCollisions.length, 1);
  assert.equal(fileCollisions[0].kind, 'file');
  assert.deepEqual(fileCollisions[0].paths, ['Foo.txt', 'foo.txt']);

  const dirCollisions = findPathCollisions(['Src/a.mjs', 'src/b.mjs']);
  assert.equal(dirCollisions.length, 1);
  assert.equal(dirCollisions[0].kind, 'directory');
  assert.deepEqual(dirCollisions[0].paths, ['Src', 'src']);
});

test('checkCollisions detects Foo.txt vs foo.txt in git index and rejects symlinks', () => {
  withTempDir((tmp) => {
    initTempGitRepo(tmp);
    const blob = execFileSync('git', ['hash-object', '-w', '--stdin'], {
      ...GIT_OPTS,
      cwd: tmp,
      input: 'hello\n',
    }).trim();

    execFileSync('git', ['update-index', '--add', '--cacheinfo', `100644,${blob},Foo.txt`], {
      ...GIT_OPTS,
      cwd: tmp,
    });
    execFileSync('git', ['update-index', '--add', '--cacheinfo', `100644,${blob},foo.txt`], {
      ...GIT_OPTS,
      cwd: tmp,
    });

    const res = checkCollisions(tmp);
    assert.equal(res.ok, false);
    assert.equal(res.mode, 'git');
    assert.equal(res.collisions.length, 1);
    assert.deepEqual(res.collisions[0].paths, ['Foo.txt', 'foo.txt']);
  });

  withTempDir((tmp) => {
    fs.writeFileSync(path.join(tmp, 'target.txt'), 'ok\n', 'utf8');
    fs.symlinkSync(path.join(tmp, 'target.txt'), path.join(tmp, 'link.txt'));

    const res = checkCollisions(tmp);
    assert.equal(res.ok, false);
    assert.deepEqual(res.symlinks, ['link.txt']);
  });

  withTempDir((tmp) => {
    fs.writeFileSync(path.join(tmp, 'alpha.mjs'), 'export const a = 1;\n', 'utf8');
    fs.writeFileSync(path.join(tmp, 'beta.mjs'), 'export const b = 2;\n', 'utf8');
    const res = checkCollisions(tmp);
    assert.equal(res.ok, true);
    assert.equal(res.collisions.length, 0);
    assert.equal(res.symlinks.length, 0);
  });
});

test('checkCollisions passes on the current repository', () => {
  const res = checkCollisions(REPO_ROOT);
  assert.equal(res.ok, true, `Unexpected collisions/symlinks: ${JSON.stringify(res)}`);
});

test('checkZeroLeak catches generic OS home paths with zero-echo reporting', () => {
  withTempDir((tmp) => {
    const macPath = ['/', 'Users', '/', 'alice', '/project'].join('');
    const macUri = ['file:///', 'Users', '/', 'alice', '/project'].join('');
    const linuxPath = ['/', 'home', '/', 'bob', '/work'].join('');
    const winPath = ['C:', '\\', 'Users', '\\', 'carol', '\\code'].join('');
    const winEscaped = JSON.stringify(['C:', '\\', 'Users', '\\', 'carol', '\\code'].join(''));

    fs.writeFileSync(
      path.join(tmp, 'paths.txt'),
      [macPath, macUri, linuxPath, winPath, `{"p":${winEscaped}}`].join('\n') + '\n',
      'utf8'
    );

    const res = checkZeroLeak(tmp);
    assert.equal(res.ok, false);
    const rules = new Set(res.findings.map((f) => f.ruleId));
    assert.ok(rules.has('abs-path-macos'));
    assert.ok(rules.has('abs-path-linux'));
    assert.ok(rules.has('abs-path-windows'));
    assert.ok(rules.has('abs-path-windows-escaped'));

    const serialized = JSON.stringify(res.findings);
    assert.ok(!serialized.includes('alice'));
    assert.ok(!serialized.includes('bob'));
    assert.ok(!serialized.includes('carol'));
    for (const f of res.findings) {
      assert.match(f.sha256, /^[0-9a-f]{12}$/);
      assert.equal(f.file, 'paths.txt');
      assert.equal(typeof f.line, 'number');
    }
  });
});

test('checkZeroLeak catches synthetic secrets, tokens, JWTs, and PEM headers without echoing values', () => {
  withTempDir((tmp) => {
    const fakeGhp = ['gh', 'p_', 'A'.repeat(24)].join('');
    const fakePat = ['github_', 'pat_', 'B'.repeat(24)].join('');
    const fakeGlpat = ['gl', 'pat-', 'C'.repeat(24)].join('');
    const fakeAkia = ['AK', 'IA', '0'.repeat(16)].join('');
    const fakeAsia = ['AS', 'IA', '1'.repeat(16)].join('');
    const fakeAiza = ['AI', 'za', 'x'.repeat(35)].join('');
    const fakeSkProj = ['sk', '-proj-', 'D'.repeat(18)].join('');
    const fakeSkAnt = ['sk', '-ant-', 'E'.repeat(18)].join('');
    const fakeXoxb = ['xo', 'xb-', 'F'.repeat(18)].join('');
    const fakeJwt = [
      'ey',
      'JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
      '.',
      'ey',
      'JzdWIiOiIxMjM0NTY3ODkwIn0',
      '.',
      'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
    ].join('');
    const fakeRsaKey = ['-----', 'BEGIN ', 'RSA ', 'PRIVATE KEY', '-----'].join('');
    const fakePgpKey = ['-----', 'BEGIN ', 'PGP ', 'PRIVATE KEY ', 'BLOCK', '-----'].join('');

    const allSecrets = [
      fakeGhp,
      fakePat,
      fakeGlpat,
      fakeAkia,
      fakeAsia,
      fakeAiza,
      fakeSkProj,
      fakeSkAnt,
      fakeXoxb,
      fakeJwt,
      fakeRsaKey,
      fakePgpKey,
    ];
    fs.writeFileSync(path.join(tmp, 'creds.txt'), `${allSecrets.join('\n')}\n`, 'utf8');

    const res = checkZeroLeak(tmp);
    assert.equal(res.ok, false);
    assert.equal(res.findings.filter((f) => f.ruleId === 'secret-api-token').length, 9);
    assert.equal(res.findings.filter((f) => f.ruleId === 'secret-jwt').length, 1);
    assert.equal(res.findings.filter((f) => f.ruleId === 'secret-private-key').length, 2);

    const ghpFinding = res.findings.find((f) => f.line === 1);
    assert.equal(ghpFinding.sha256, sha12(fakeGhp));

    const serialized = JSON.stringify(res.findings);
    for (const secret of allSecrets) {
      assert.ok(!serialized.includes(secret), 'Findings must never echo raw secret values');
    }
  });
});

test('checkZeroLeak supports external JSON blocklist via options, CLI flag, and env var', () => {
  withTempDir((tmp) => {
    const repoDir = path.join(tmp, 'repo');
    fs.mkdirSync(repoDir, { recursive: true });
    const sentinel = 'SYNTH_FORBIDDEN_ALPHA_42';
    fs.writeFileSync(path.join(repoDir, 'note.txt'), `value=${sentinel}\n`, 'utf8');

    const blocklistFile = path.join(tmp, 'blocklist.json');
    fs.writeFileSync(
      blocklistFile,
      JSON.stringify([
        {
          id: 'synthetic-alpha',
          pattern: 'SYNTH_FORBIDDEN_ALPHA_[0-9]+',
          flags: 'gi',
          description: 'Synthetic external blocklist match',
        },
      ]),
      'utf8'
    );

    // Without blocklist, repo passes generic rules.
    assert.equal(checkZeroLeak(repoDir).ok, true);

    // Programmatic blocklistPath catches sentinel and redacts it.
    const progRes = checkZeroLeak(repoDir, { blocklistPath: blocklistFile });
    assert.equal(progRes.ok, false);
    assert.equal(progRes.externalRulesLoaded, 1);
    assert.equal(progRes.findings[0].ruleId, 'synthetic-alpha');
    assert.equal(progRes.findings[0].sha256, sha12(sentinel));
    assert.ok(!JSON.stringify(progRes.findings).includes(sentinel));

    // CLI --blocklist flag returns exit 1 and never prints the sentinel.
    assert.throws(
      () => {
        execFileSync(
          'node',
          [ZERO_LEAK_SCRIPT, '--dir', repoDir, '--blocklist', blocklistFile, '--json'],
          { ...GIT_OPTS, stdio: 'pipe' }
        );
      },
      (err) => {
        assert.equal(err.status, 1);
        assert.ok(!String(err.stdout).includes(sentinel));
        assert.ok(!String(err.stderr).includes(sentinel));
        const parsed = JSON.parse(String(err.stdout));
        assert.equal(parsed.ok, false);
        assert.equal(parsed.findings[0].ruleId, 'synthetic-alpha');
        return true;
      }
    );

    // CLI KB_LEAK_BLOCKLIST_PATH env var also activates external rules.
    assert.throws(
      () => {
        execFileSync('node', [ZERO_LEAK_SCRIPT, '--dir', repoDir], {
          ...GIT_OPTS,
          stdio: 'pipe',
          env: { ...process.env, KB_LEAK_BLOCKLIST_PATH: blocklistFile },
        });
      },
      (err) => {
        assert.equal(err.status, 1);
        assert.ok(!String(err.stderr).includes(sentinel));
        assert.match(String(err.stderr), /synthetic-alpha/);
        return true;
      }
    );

    // Invalid/missing blocklist fails closed.
    assert.throws(() => checkZeroLeak(repoDir, { blocklistPath: path.join(tmp, 'missing.json') }));
    const badFile = path.join(tmp, 'bad.json');
    fs.writeFileSync(badFile, '{"not":"an array"}\n', 'utf8');
    assert.throws(() => checkZeroLeak(repoDir, { blocklistPath: badFile }));
  });
});

test('checkZeroLeak catches committed-then-deleted secrets and blocklist commit messages via --git-history', () => {
  withTempDir((tmp) => {
    const repoDir = path.join(tmp, 'repo');
    fs.mkdirSync(repoDir, { recursive: true });
    initTempGitRepo(repoDir);
    execFileSync('git', ['checkout', '-q', '-b', 'main'], { ...GIT_OPTS, cwd: repoDir });

    const leakedToken = ['gh', 'p_', 'Z'.repeat(24)].join('');
    fs.writeFileSync(path.join(repoDir, 'temp.txt'), `token=${leakedToken}\n`, 'utf8');
    execFileSync('git', ['add', 'temp.txt'], { ...GIT_OPTS, cwd: repoDir });
    execFileSync('git', ['commit', '-q', '-m', 'chore: add temporary file'], {
      ...GIT_OPTS,
      cwd: repoDir,
    });

    fs.unlinkSync(path.join(repoDir, 'temp.txt'));
    fs.writeFileSync(path.join(repoDir, 'clean.txt'), 'clean content\n', 'utf8');
    execFileSync('git', ['add', '-A'], { ...GIT_OPTS, cwd: repoDir });
    execFileSync('git', ['commit', '-q', '-m', 'chore: remove temporary file SYNTH_TAG_99'], {
      ...GIT_OPTS,
      cwd: repoDir,
    });

    const blocklistFile = path.join(tmp, 'msg-blocklist.json');
    fs.writeFileSync(
      blocklistFile,
      JSON.stringify([{ id: 'synthetic-msg-tag', pattern: 'SYNTH_TAG_[0-9]+' }]),
      'utf8'
    );

    assert.equal(checkZeroLeak(repoDir, { gitHistory: false }).ok, true);

    const withHistory = checkZeroLeak(repoDir, {
      gitHistory: true,
      gitRef: 'refs/heads/main',
      blocklistPath: blocklistFile,
    });
    assert.equal(withHistory.ok, false);
    assert.ok(
      withHistory.findings.some(
        (f) => f.kind === 'git-history-patch' && f.ruleId === 'secret-api-token'
      )
    );
    assert.ok(
      withHistory.findings.some(
        (f) => f.kind === 'git-commit' && f.ruleId === 'synthetic-msg-tag'
      )
    );
    assert.ok(!JSON.stringify(withHistory.findings).includes(leakedToken));

    // Reject refs starting with '-'
    assert.throws(() => {
      execFileSync('node', [ZERO_LEAK_SCRIPT, '--dir', repoDir, '--git-history=-badref'], {
        ...GIT_OPTS,
        stdio: 'pipe',
      });
    });

    // CLI supports --git-history=<ref> and --dir=<path>
    assert.throws(() => {
      execFileSync(
        'node',
        [ZERO_LEAK_SCRIPT, `--dir=${repoDir}`, '--git-history=refs/heads/main'],
        { ...GIT_OPTS, stdio: 'pipe' }
      );
    });
  });

  withTempDir((tmp) => {
    initTempGitRepo(tmp);
    execFileSync('git', ['checkout', '-q', '-b', 'main'], { ...GIT_OPTS, cwd: tmp });
    fs.writeFileSync(path.join(tmp, 'clean.txt'), 'clean content\n', 'utf8');
    execFileSync('git', ['add', 'clean.txt'], { ...GIT_OPTS, cwd: tmp });
    execFileSync('git', ['commit', '-q', '-m', 'feat: clean commit'], { ...GIT_OPTS, cwd: tmp });

    const out1 = execFileSync(
      'node',
      [ZERO_LEAK_SCRIPT, '--dir', tmp, '--git-history', 'refs/heads/main'],
      { ...GIT_OPTS }
    );
    assert.match(out1, /check-zero-leak: OK/);

    const out2 = execFileSync('node', [ZERO_LEAK_SCRIPT, '--dir', tmp, '--git-history=HEAD'], {
      ...GIT_OPTS,
    });
    assert.match(out2, /check-zero-leak: OK/);
  });
});

test('checkZeroLeak passes on the current repository including git history', () => {
  const res = checkZeroLeak(REPO_ROOT, { gitHistory: true });
  assert.equal(res.ok, true, `Unexpected zero-leak findings: ${JSON.stringify(res.findings)}`);
});
