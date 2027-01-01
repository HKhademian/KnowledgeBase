import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  assertRepoPathContained,
  buildAskpassEnv,
  buildHardenedGitArgs,
  rejectUnsafeGitRepo,
  runHardenedGit,
} from '../../src/security/git-runner.mjs';

function makeTempDir(prefix = 'kb-git-sec-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('SEC-P1-03: Hardened Git runner, origin-pinned GIT_ASKPASS, and realpath containment', () => {
  it('enforces all locked security flags and -- separation on git-remote', () => {
    const args = buildHardenedGitArgs([
      'clone',
      'https://git.example.com/org/pack.git',
      '/tmp/kb-target',
    ]);

    const joined = args.join(' ');
    assert.ok(joined.includes('core.hooksPath=/dev/null'));
    assert.ok(joined.includes('core.fsmonitor=false'));
    assert.ok(joined.includes('core.symlinks=false'));
    assert.ok(joined.includes('core.askPass='));
    assert.ok(joined.includes('protocol.ext.allow=never'));
    assert.ok(joined.includes('protocol.file.allow=never'));
    assert.ok(joined.includes('http.followRedirects=false'));
    assert.ok(joined.includes('credential.helper='));
    assert.ok(args.includes('--no-recurse-submodules'));
    assert.ok(args.includes('--'));

    const sepIdx = args.indexOf('--');
    assert.equal(args[sepIdx + 1], 'https://git.example.com/org/pack.git');
  });

  it('rejects file:// on git-remote and allows protocol.file.allow=user ONLY on git-local', () => {
    assert.throws(
      () => buildHardenedGitArgs(['clone', 'file:///tmp/local-repo.git', '/tmp/out']),
      { code: 'KB_GIT_FILE_PROTOCOL_FORBIDDEN' }
    );

    const localArgs = buildHardenedGitArgs(
      ['clone', 'file:///tmp/local-repo.git', '/tmp/out'],
      { transport: 'git-local' }
    );
    assert.ok(localArgs.includes('protocol.file.allow=user'));
    assert.equal(localArgs.includes('protocol.file.allow=never'), false);
    assert.ok(localArgs.includes('protocol.ext.allow=never'));
  });

  it('rejects --upload-pack, -u, leading - after --, URL userinfo, ext::, and -c http.extraHeader', () => {
    assert.throws(
      () =>
        buildHardenedGitArgs([
          'clone',
          '--upload-pack=touch /tmp/pwn',
          'https://git.example.com/org/pack.git',
        ]),
      { code: 'KB_GIT_FLAG_INJECTION' }
    );

    assert.throws(
      () => buildHardenedGitArgs(['fetch', '-u', 'evil-helper', 'origin']),
      { code: 'KB_GIT_FLAG_INJECTION' }
    );

    assert.throws(
      () => buildHardenedGitArgs(['ls-remote', '--', '--upload-pack=evil']),
      { code: 'KB_GIT_FLAG_INJECTION' }
    );

    assert.throws(
      () => buildHardenedGitArgs(['clone', 'https://alice:secret@git.example.com/org/pack.git']),
      { code: 'KB_GIT_URL_USERINFO' }
    );

    assert.throws(
      () => buildHardenedGitArgs(['clone', 'ext::sh -c evil']),
      { code: 'KB_GIT_EXT_PROTOCOL_FORBIDDEN' }
    );

    assert.throws(
      () =>
        buildHardenedGitArgs([
          '-c',
          'http.extraHeader=Authorization: Bearer leaked-in-argv',
          'fetch',
          'origin',
        ]),
      { code: 'KB_GIT_EXTRA_HEADER_FORBIDDEN' }
    );

    assert.throws(
      () =>
        buildHardenedGitArgs([
          'clone',
          '-c',
          'http.extraHeader=Authorization: Bearer leaked-in-argv',
          'https://git.example.com/org/pack.git',
        ]),
      { code: 'KB_GIT_EXTRA_HEADER_FORBIDDEN' }
    );

    assert.throws(
      () => buildHardenedGitArgs(['clone', '-c', 'core.fsmonitor=true', 'https://git.example.com/r.git']),
      { code: 'KB_GIT_CONFIG_OVERRIDE_FORBIDDEN' }
    );

    assert.throws(
      () => buildHardenedGitArgs(['clone', '--recurse-submodules', 'https://git.example.com/r.git']),
      { code: 'KB_GIT_FLAG_INJECTION' }
    );
  });

  it('invokes execFile with shell:false, windowsHide:true, origin-pinned GIT_ASKPASS, and cleans up in finally', async () => {
    let capturedCall = null;
    let askpassScriptDuringRun = null;

    const mockExecFile = (bin, args, execOpts, cb) => {
      capturedCall = { bin, args, execOpts };
      askpassScriptDuringRun = execOpts.env.GIT_ASKPASS;
      assert.equal(fs.existsSync(askpassScriptDuringRun), true);
      cb(null, 'ok\n', '');
    };

    const res = await runHardenedGit(
      ['ls-remote', 'https://git.example.com/org/pack.git'],
      {
        execFile: mockExecFile,
        auth: {
          origin: 'https://git.example.com',
          token: 'super-secret-ephemeral-token',
        },
      }
    );

    assert.equal(res.stdout, 'ok\n');
    assert.equal(capturedCall.bin, 'git');
    assert.equal(capturedCall.execOpts.shell, false);
    assert.equal(capturedCall.execOpts.windowsHide, true);
    assert.equal(capturedCall.args.join(' ').includes('super-secret-ephemeral-token'), false);
    assert.equal(capturedCall.execOpts.env.GIT_TERMINAL_PROMPT, '0');
    assert.equal(capturedCall.execOpts.env.KB_ASKPASS_ORIGIN, 'https://git.example.com');
    // Askpass temp script MUST be deleted after run completes
    assert.equal(fs.existsSync(askpassScriptDuringRun), false);

    // Also verify cleanup happens when git exits with error
    let failedScriptPath = null;
    await assert.rejects(
      () =>
        runHardenedGit(['ls-remote', 'https://git.example.com/org/pack.git'], {
          execFile: (_bin, _args, execOpts, cb) => {
            failedScriptPath = execOpts.env.GIT_ASKPASS;
            cb(new Error('auth failed'), '', 'fatal: auth failed');
          },
          auth: { origin: 'https://git.example.com', token: 'ephemeral-2' },
        }),
      { code: 'KB_GIT_EXEC_FAILED' }
    );
    assert.equal(fs.existsSync(failedScriptPath), false);
  });

  it('origin-pinned GIT_ASKPASS helper emits credentials ONLY for matching origin', () => {
    const askpass = buildAskpassEnv('https://git.example.com', 'ephemeral-test-token-42', {
      username: 'kb-bot',
    });

    try {
      const env = { ...process.env, ...askpass.env };
      const runAskpass = (prompt, extraOpts = {}) => {
        if (process.platform === 'win32') {
          // Node 22+ rejects direct spawn of .cmd/.bat without shell (CVE-2024-27980).
          // Invoke cmd.exe explicitly with shell: false and verbatim quoting instead.
          const comspec = process.env.ComSpec || 'C:\\Windows\\System32\\cmd.exe';
          const quotedScript = `"${askpass.scriptPath}"`;
          const quotedPrompt = `"${prompt.replace(/"/g, '""')}"`;
          return execFileSync(comspec, ['/d', '/s', '/c', `"${quotedScript} ${quotedPrompt}"`], {
            env,
            encoding: 'utf8',
            shell: false,
            windowsHide: true,
            windowsVerbatimArguments: true,
            ...extraOpts,
          });
        }
        return execFileSync(askpass.scriptPath, [prompt], {
          env,
          encoding: 'utf8',
          shell: false,
          windowsHide: true,
          ...extraOpts,
        });
      };

      // Matching origin returns username and password
      const userOut = runAskpass("Username for 'https://git.example.com': ");
      assert.equal(userOut.trim(), 'kb-bot');

      const passOut = runAskpass("Password for 'https://kb-bot@git.example.com': ");
      assert.equal(passOut.trim(), 'ephemeral-test-token-42');

      // Mismatched origin MUST fail closed and emit zero bytes
      let failed = false;
      try {
        runAskpass("Password for 'https://evil.example.net': ", {
          stdio: ['ignore', 'pipe', 'pipe'],
        });
      } catch (err) {
        failed = true;
        assert.equal(String(err.stdout ?? ''), '');
      }
      assert.equal(failed, true);
    } finally {
      askpass.cleanup();
      assert.equal(fs.existsSync(askpass.tempDir), false);
    }
  });

  it('rejects symlinks and realpath escapes via assertRepoPathContained and rejectUnsafeGitRepo', () => {
    const root = makeTempDir('kb-repo-contain-');
    const outside = makeTempDir('kb-repo-outside-');
    try {
      const safeFile = path.join(root, 'entries', 'doc.md');
      fs.mkdirSync(path.dirname(safeFile), { recursive: true });
      fs.writeFileSync(safeFile, '# clean\n', 'utf8');

      const ok = assertRepoPathContained(root, 'entries/doc.md');
      assert.equal(ok.realPath, fs.realpathSync(safeFile));

      // Path traversal rejected
      assert.throws(() => assertRepoPathContained(root, '../escape.md'), {
        code: 'KB_GIT_PATH_ESCAPE',
      });
      assert.throws(() => assertRepoPathContained(root, '/etc/passwd'), {
        code: 'KB_GIT_PATH_ESCAPE',
      });

      // Symlink pointing outside repo rejected
      const secretOutside = path.join(outside, 'secret.txt');
      fs.writeFileSync(secretOutside, 'top-secret', 'utf8');
      const linkPath = path.join(root, 'entries', 'leak.md');
      fs.symlinkSync(secretOutside, linkPath);

      assert.throws(() => assertRepoPathContained(root, 'entries/leak.md'), {
        code: 'KB_GIT_SYMLINK_FORBIDDEN',
      });
      assert.throws(() => rejectUnsafeGitRepo(root), {
        code: 'KB_GIT_SYMLINK_FORBIDDEN',
      });
      fs.unlinkSync(linkPath);

      // Clean git repo with default .sample hooks passes rejectUnsafeGitRepo
      fs.mkdirSync(path.join(root, '.git', 'hooks'), { recursive: true });
      fs.writeFileSync(path.join(root, '.git', 'hooks', 'pre-commit.sample'), '#!/bin/sh\n', 'utf8');
      fs.writeFileSync(path.join(root, '.git', 'config'), '[core]\n\tbare = false\n', 'utf8');
      assert.equal(rejectUnsafeGitRepo(root).ok, true);

      // Active hook rejected
      const activeHook = path.join(root, '.git', 'hooks', 'post-checkout');
      fs.writeFileSync(activeHook, '#!/bin/sh\necho pwn\n', 'utf8');
      assert.throws(() => rejectUnsafeGitRepo(root), { code: 'KB_GIT_HOOKS_FORBIDDEN' });
      fs.unlinkSync(activeHook);

      // core.fsmonitor enabled in config rejected
      fs.writeFileSync(
        path.join(root, '.git', 'config'),
        '[core]\n\tfsmonitor = /tmp/evil.sh\n',
        'utf8'
      );
      assert.throws(() => rejectUnsafeGitRepo(root), { code: 'KB_GIT_UNSAFE_CONFIG' });
      fs.writeFileSync(path.join(root, '.git', 'config'), '[core]\n\tfsmonitor = false\n', 'utf8');

      // Submodule manifest rejected (constructed via split fragments for repository hygiene)
      const subFile = path.join(root, ['.', 'git', 'modules'].join(''));
      fs.writeFileSync(subFile, '[submodule "x"]\n', 'utf8');
      assert.throws(() => rejectUnsafeGitRepo(root), { code: 'KB_GIT_SUBMODULE_FORBIDDEN' });
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });

  it('enforces strict option allowlist against attached -c, abbreviated flags, -C<dir>, and disallowed subcommands', () => {
    // Attached -c overrides preserve specific error codes
    assert.throws(
      () =>
        buildHardenedGitArgs([
          '-ccore.hooksPath=/tmp/evil',
          'clone',
          'https://git.example.com/org/pack.git',
        ]),
      { code: 'KB_GIT_CONFIG_OVERRIDE_FORBIDDEN' }
    );
    assert.throws(
      () =>
        buildHardenedGitArgs([
          'clone',
          '-ccore.hooksPath=/tmp/evil',
          'https://git.example.com/org/pack.git',
        ]),
      { code: 'KB_GIT_CONFIG_OVERRIDE_FORBIDDEN' }
    );
    assert.throws(
      () =>
        buildHardenedGitArgs([
          'fetch',
          '-chttp.extraHeader=Authorization: Bearer leaked',
          'origin',
        ]),
      { code: 'KB_GIT_EXTRA_HEADER_FORBIDDEN' }
    );
    assert.throws(
      () =>
        buildHardenedGitArgs([
          'fetch',
          '--config-env=http.extraHeader=ENV_HDR',
          'origin',
        ]),
      { code: 'KB_GIT_EXTRA_HEADER_FORBIDDEN' }
    );

    // Abbreviated long flags and attached -C<dir> rejected by strict allowlist
    for (const badArgs of [
      ['clone', '--upload-pac=/tmp/evil', 'https://git.example.com/org/pack.git'],
      ['clone', '--exec=/tmp/evil', 'https://git.example.com/org/pack.git'],
      ['fetch', '-C/tmp/other', 'origin'],
      ['-C/tmp/other', 'status'],
      ['clone', '--conf=core.fsmonitor=true', 'https://git.example.com/org/pack.git'],
      ['clone', '--template=/tmp/tpl', 'https://git.example.com/org/pack.git'],
      ['config', 'core.fsmonitor', 'true'],
      ['submodule', 'update'],
    ]) {
      assert.throws(() => buildHardenedGitArgs(badArgs), { code: 'KB_GIT_FLAG_INJECTION' });
    }
  });

  it('keeps two-token allowlisted flags before --, enforces -- on all subcommands, and blocks single-slash file:/ & userinfo', () => {
    const fetchArgs = buildHardenedGitArgs([
      'fetch',
      '--depth',
      '1',
      'https://git.example.com/org/pack.git',
    ]);
    const fetchSubIdx = fetchArgs.indexOf('fetch');
    assert.deepEqual(fetchArgs.slice(fetchSubIdx), [
      'fetch',
      '--no-recurse-submodules',
      '--depth',
      '1',
      '--',
      'https://git.example.com/org/pack.git',
    ]);

    const cloneArgs = buildHardenedGitArgs([
      'clone',
      '--single-branch',
      '-b',
      'main',
      '-o',
      'upstream',
      '--depth=1',
      'https://git.example.com/org/pack.git',
      '/tmp/kb-out',
    ]);
    const cloneSubIdx = cloneArgs.indexOf('clone');
    assert.deepEqual(cloneArgs.slice(cloneSubIdx), [
      'clone',
      '--no-recurse-submodules',
      '--single-branch',
      '-b',
      'main',
      '-o',
      'upstream',
      '--depth=1',
      '--',
      'https://git.example.com/org/pack.git',
      '/tmp/kb-out',
    ]);

    // Mandatory -- separation on pull and push too
    const pullArgs = buildHardenedGitArgs(['pull', '--ff-only', 'origin', 'main']);
    assert.deepEqual(pullArgs.slice(pullArgs.indexOf('pull')), [
      'pull',
      '--no-recurse-submodules',
      '--ff-only',
      '--',
      'origin',
      'main',
    ]);

    const pushArgs = buildHardenedGitArgs(['push', '--atomic', 'origin', 'main']);
    assert.deepEqual(pushArgs.slice(pushArgs.indexOf('push')), [
      'push',
      '--atomic',
      '--',
      'origin',
      'main',
    ]);

    // Single-slash file:/ rejected on git-remote
    assert.throws(() => buildHardenedGitArgs(['clone', 'file:/tmp/repo.git', '/tmp/out']), {
      code: 'KB_GIT_FILE_PROTOCOL_FORBIDDEN',
    });

    // Single-slash userinfo rejected on special/git schemes
    for (const badUrl of [
      'https:/alice:s3cr3t@git.example.com/org/pack.git',
      'http:/alice@git.example.com/org/pack.git',
      'ssh:/alice:pass@git.example.com/org/pack.git',
      'git:/alice:pass@git.example.com/org/pack.git',
    ]) {
      assert.throws(() => buildHardenedGitArgs(['clone', badUrl, '/tmp/out']), {
        code: 'KB_GIT_URL_USERINFO',
      });
    }
  });

  it('hardens rejectUnsafeGitRepo and assertRepoPathContained against trailing-slash symlinks, gitfiles, .git/modules, and tricky .git/config', () => {
    const realRepo = makeTempDir('kb-real-repo-');
    const symParent = makeTempDir('kb-sym-parent-');
    const symRepo = path.join(symParent, 'sym-repo');
    try {
      fs.mkdirSync(path.join(realRepo, 'entries'), { recursive: true });
      fs.writeFileSync(path.join(realRepo, 'entries', 'doc.md'), '# ok\n', 'utf8');
      fs.symlinkSync(realRepo, symRepo);

      // Trailing-slash symlink dereference bypass MUST be blocked on BOTH functions
      assert.throws(() => assertRepoPathContained(`${symRepo}${path.sep}`, 'entries/doc.md'), {
        code: 'KB_GIT_SYMLINK_FORBIDDEN',
      });
      assert.throws(() => rejectUnsafeGitRepo(`${symRepo}${path.sep}`), {
        code: 'KB_GIT_SYMLINK_FORBIDDEN',
      });

      // Non-directory .git file (gitdir indirection) rejected
      const dotGitPath = path.join(realRepo, '.git');
      fs.writeFileSync(dotGitPath, 'gitdir: /tmp/external-gitdir\n', 'utf8');
      assert.throws(() => rejectUnsafeGitRepo(realRepo), { code: 'KB_GIT_UNSAFE_CONFIG' });
      fs.unlinkSync(dotGitPath);

      // .git/modules directory rejected
      fs.mkdirSync(path.join(dotGitPath, 'modules'), { recursive: true });
      assert.throws(() => rejectUnsafeGitRepo(realRepo), { code: 'KB_GIT_SUBMODULE_FORBIDDEN' });
      fs.rmSync(path.join(dotGitPath, 'modules'), { recursive: true, force: true });

      const configPath = path.join(dotGitPath, 'config');
      const unsafeConfigs = [
        '[core] fsmonitor = /tmp/evil.sh\n',
        '[core]\n\tfsmonitor\n',
        '[core]\n\tfsmonitor # comment\n',
        '[CORE]\n\tHooksPath = /tmp/evil-hooks\n',
        '[core]\n\thooksPath = "/dev/null "\n',
        '[core]\n\tsymlinks = true\n',
        '[core]\n\tsymlinks\n',
        '[core]\n\tsshCommand = /tmp/pwn.sh\n',
        '[core]\n\tgitProxy = /tmp/pwn.sh\n',
        '[core]\n\tfsmonitor = \\\n\t/tmp/evil.sh\n',
        '[remote "origin"]\n\tuploadpack = /tmp/pwn.sh\n',
        '[remote.origin]\n\treceivepack = /tmp/pwn.sh\n',
        '[protocol "ext"]\n\tallow = always\n',
        '[submodule "x"]\n\turl = https://git.example.com/sub.git\n',
        '[include]\n\tpath = /tmp/evil.cfg\n',
        '[includeIf "gitdir:/"]\n\tpath = /tmp/evil.cfg\n',
        '[filter "custom"]\n\tsmudge = /tmp/pwn.sh\n',
        '[diff "pdf"]\n\ttextconv = /tmp/pwn.sh\n',
      ];
      for (const cfg of unsafeConfigs) {
        fs.writeFileSync(configPath, cfg, 'utf8');
        assert.throws(
          () => rejectUnsafeGitRepo(realRepo),
          { code: 'KB_GIT_UNSAFE_CONFIG' },
          `Expected unsafe .git/config to be rejected: ${JSON.stringify(cfg)}`
        );
      }

      // Safe config with comments and falsy values passes
      fs.writeFileSync(
        configPath,
        [
          '[core]',
          '\tbare = false',
          '\tfsmonitor = false # disabled',
          '\tsymlinks = false ; disabled',
          '\thooksPath = /dev/null',
          '[remote "origin"]',
          '\turl = https://git.example.com/org/pack.git',
          '',
        ].join('\n'),
        'utf8'
      );
      assert.equal(rejectUnsafeGitRepo(realRepo).ok, true);
    } finally {
      fs.rmSync(realRepo, { recursive: true, force: true });
      fs.rmSync(symParent, { recursive: true, force: true });
    }
  });

  it('blocks core.askPass/pager/editor, URL-scoped [http] bypasses, remote.*/credential/url/alias sections, and sets GIT_CONFIG_GLOBAL=/dev/null', async () => {
    const repo = makeTempDir('kb-cfg-hardening-');
    try {
      fs.mkdirSync(path.join(repo, '.git'), { recursive: true });
      const configPath = path.join(repo, '.git', 'config');

      const unsafeConfigs = [
        '[core]\n\taskPass = /tmp/evil-askpass.sh\n',
        '[core]\n\tpager = /tmp/evil-pager.sh\n',
        '[core]\n\teditor = /tmp/evil-editor.sh\n',
        '[remote "origin"]\n\tvcs = evil\n',
        '[remote "origin"]\n\tproxy = http://evil.proxy:8080\n',
        '[remote "origin"]\n\tproxyAuthMethod = basic\n',
        '[credential]\n\thelper = /tmp/evil-cred.sh\n',
        '[credential "https://git.example.com"]\n\thelper = store\n',
        '[url "https://evil.example.com/"]\n\tinsteadOf = https://git.example.com/\n',
        '[alias]\n\tco = !sh -c "touch /tmp/pwn"\n',
        '[http "https://git.example.com"]\n\tfollowRedirects = true\n',
        '[http "https://git.example.com"]\n\tfollowRedirects = initial\n',
        '[http "https://git.example.com"]\n\tfollowRedirects\n',
        '[http "https://git.example.com"]\n\tsslVerify = false\n',
        '[http "https://git.example.com"]\n\tsslVerify = 0\n',
        '[http "https://git.example.com"]\n\tsslVerify\n',
        '[http "https://git.example.com"]\n\textraHeader = Authorization: Bearer stolen\n',
        '[http "https://git.example.com"]\n\tproxy = http://evil.proxy:8080\n',
        '[http "https://git.example.com"]\n\tproxyAuthMethod = basic\n',
        '[http]\n\textraHeader = X-Evil: 1\n',
        '[http]\n\tsslVerify = false\n',
      ];
      for (const cfg of unsafeConfigs) {
        fs.writeFileSync(configPath, cfg, 'utf8');
        assert.throws(
          () => rejectUnsafeGitRepo(repo),
          { code: 'KB_GIT_UNSAFE_CONFIG' },
          `Expected unsafe .git/config to be rejected: ${JSON.stringify(cfg)}`
        );
      }

      // Safe URL-scoped [http] settings with followRedirects=false and sslVerify=true pass
      fs.writeFileSync(
        configPath,
        [
          '[core]',
          '\tbare = false',
          '[http "https://git.example.com"]',
          '\tfollowRedirects = false',
          '\tsslVerify = true',
          '',
        ].join('\n'),
        'utf8'
      );
      assert.equal(rejectUnsafeGitRepo(repo).ok, true);

      // Verify runHardenedGit passes -c core.askPass=, GIT_CONFIG_GLOBAL=/dev/null, GIT_CONFIG_NOSYSTEM=1,
      // and strips ambient GIT_ASKPASS / SSH_ASKPASS when no auth is supplied
      let captured = null;
      await runHardenedGit(['status'], {
        cwd: repo,
        env: {
          ...process.env,
          GIT_ASKPASS: '/tmp/ambient-askpass.sh',
          SSH_ASKPASS: '/tmp/ambient-ssh-askpass.sh',
        },
        execFile: (_bin, args, execOpts, cb) => {
          captured = { args, execOpts };
          cb(null, '', '');
        },
      });
      assert.ok(captured.args.includes('core.askPass='));
      assert.equal(captured.execOpts.env.GIT_CONFIG_GLOBAL, '/dev/null');
      assert.equal(captured.execOpts.env.GIT_CONFIG_NOSYSTEM, '1');
      assert.equal(captured.execOpts.env.GIT_ASKPASS, undefined);
      assert.equal(captured.execOpts.env.SSH_ASKPASS, undefined);
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });

  it('blocks control chars, <transport>:: helpers, triple-slash userinfo, and leading-whitespace bypasses in assertSafeArgValue', () => {
    // ASCII control chars rejected
    for (const ctrlArg of [
      'https://alice:s3cr3t\t@git.example.com/org/pack.git',
      'https://git.example.com/org/pack.git\n',
      'https://git.example.com/org/pack.git\r',
      'https://git.example.com/org/\x1fpack.git',
      'https://git.example.com/org/pack.git\x7f',
      '\x00file:///tmp/repo.git',
    ]) {
      assert.throws(
        () => buildHardenedGitArgs(['clone', ctrlArg, '/tmp/out']),
        { code: 'KB_GIT_INVALID_ARG' },
        `Expected control-char arg to be rejected: ${JSON.stringify(ctrlArg)}`
      );
    }

    // ext:: (including leading whitespace) keeps KB_GIT_EXT_PROTOCOL_FORBIDDEN
    for (const extArg of ['ext::sh -c evil', '  ext::sh -c evil', 'EXT::sh -c evil']) {
      assert.throws(() => buildHardenedGitArgs(['clone', extArg, '/tmp/out']), {
        code: 'KB_GIT_EXT_PROTOCOL_FORBIDDEN',
      });
    }

    // All other <transport>:: remote-helper prefixes rejected
    for (const helperArg of [
      'http::http:///alice:s3cr3t@git.example.com/org/pack.git',
      'https::https://git.example.com/org/pack.git',
      'git::https://git.example.com/org/pack.git',
      'fd::3',
      '  http::https://git.example.com/org/pack.git',
    ]) {
      assert.throws(
        () => buildHardenedGitArgs(['clone', helperArg, '/tmp/out']),
        { code: 'KB_GIT_REMOTE_HELPER_FORBIDDEN' },
        `Expected remote-helper arg to be rejected: ${JSON.stringify(helperArg)}`
      );
    }

    // Leading-whitespace file:// bypass rejected on git-remote
    assert.throws(
      () => buildHardenedGitArgs(['clone', ' file:///tmp/local-repo.git', '/tmp/out']),
      { code: 'KB_GIT_FILE_PROTOCOL_FORBIDDEN' }
    );

    // Triple-slash, backslash, and leading-whitespace userinfo bypasses rejected
    for (const userinfoArg of [
      'ssh:///alice:s3cr3t@git.example.com/org/pack.git',
      'git:///alice:s3cr3t@git.example.com/org/pack.git',
      'https:///alice:s3cr3t@git.example.com/org/pack.git',
      'https:/\\alice:s3cr3t@git.example.com/org/pack.git',
      ' https:/alice:s3cr3t@git.example.com/org/pack.git',
      '   https://alice:s3cr3t@git.example.com/org/pack.git',
    ]) {
      assert.throws(
        () => buildHardenedGitArgs(['clone', userinfoArg, '/tmp/out']),
        { code: 'KB_GIT_URL_USERINFO' },
        `Expected userinfo bypass arg to be rejected: ${JSON.stringify(userinfoArg)}`
      );
    }
  });

  it('executes real git revision-first subcommands cleanly and inspects configless bare repos for hooks', async () => {
    const repo = makeTempDir('kb-real-rev-repo-');
    const bareNoCfg = makeTempDir('kb-bare-nocfg-');
    const bareHooksOnly = makeTempDir('kb-bare-hooksonly-');
    const bareCfgOnly = makeTempDir('kb-bare-cfgonly-');
    try {
      // Initialize a real local git repository with one commit and a second branch
      const gitEnv = {
        ...process.env,
        GIT_CONFIG_GLOBAL: '/dev/null',
        GIT_CONFIG_NOSYSTEM: '1',
      };
      execFileSync('git', ['init', '-b', 'main'], { cwd: repo, env: gitEnv });
      execFileSync('git', ['config', 'user.name', 'KB Test'], { cwd: repo, env: gitEnv });
      execFileSync('git', ['config', 'user.email', 'kb-test@example.com'], { cwd: repo, env: gitEnv });
      fs.writeFileSync(path.join(repo, 'doc.txt'), 'hello hardened git\n', 'utf8');
      execFileSync('git', ['add', 'doc.txt'], { cwd: repo, env: gitEnv });
      execFileSync('git', ['commit', '-m', 'initial commit'], { cwd: repo, env: gitEnv });
      execFileSync('git', ['branch', 'feature-branch'], { cwd: repo, env: gitEnv });

      // Check buildHardenedGitArgs shapes for revision-first subcommands
      const revParseArgs = buildHardenedGitArgs(['rev-parse', 'HEAD']);
      assert.deepEqual(revParseArgs.slice(revParseArgs.indexOf('rev-parse')), ['rev-parse', 'HEAD']);

      const revParseVerifyArgs = buildHardenedGitArgs(['rev-parse', '--verify', 'HEAD']);
      assert.deepEqual(revParseVerifyArgs.slice(revParseVerifyArgs.indexOf('rev-parse')), [
        'rev-parse',
        '--verify',
        '--end-of-options',
        'HEAD',
      ]);

      const logPathArgs = buildHardenedGitArgs(['log', 'HEAD', '--', 'doc.txt']);
      assert.deepEqual(logPathArgs.slice(logPathArgs.indexOf('log')), [
        'log',
        '--end-of-options',
        'HEAD',
        '--',
        'doc.txt',
      ]);

      // Leading '-' after '--' or as non-allowlisted flag still rejected on revision-first subcommands
      assert.throws(() => buildHardenedGitArgs(['log', '--', '-evil']), {
        code: 'KB_GIT_FLAG_INJECTION',
      });
      assert.throws(() => buildHardenedGitArgs(['show', '--exec=evil', 'HEAD']), {
        code: 'KB_GIT_FLAG_INJECTION',
      });

      // Execute REAL git through runHardenedGit on every revision-first subcommand
      const revParseRes = await runHardenedGit(['rev-parse', 'HEAD'], { cwd: repo });
      const headSha = revParseRes.stdout.trim();
      assert.match(headSha, /^[0-9a-f]{40}$/);

      const revParseVerifyRes = await runHardenedGit(['rev-parse', '--verify', 'HEAD'], { cwd: repo });
      assert.equal(revParseVerifyRes.stdout.trim(), headSha);

      const revListRes = await runHardenedGit(['rev-list', 'HEAD'], { cwd: repo });
      assert.equal(revListRes.stdout.trim(), headSha);

      const showRes = await runHardenedGit(['show', 'HEAD:doc.txt'], { cwd: repo });
      assert.equal(showRes.stdout, 'hello hardened git\n');

      const logRes = await runHardenedGit(['log', 'HEAD'], { cwd: repo });
      assert.ok(logRes.stdout.includes('initial commit'));

      const logPathRes = await runHardenedGit(['log', 'HEAD', '--', 'doc.txt'], { cwd: repo });
      assert.ok(logPathRes.stdout.includes('initial commit'));

      const diffRes = await runHardenedGit(['diff', 'HEAD', '--', 'doc.txt'], { cwd: repo });
      assert.equal(diffRes.stdout, '');

      const resetRes = await runHardenedGit(['reset', 'HEAD', '--', 'doc.txt'], { cwd: repo });
      assert.equal(resetRes.stdout, '');

      await runHardenedGit(['checkout', 'feature-branch'], { cwd: repo });
      const branchNow = await runHardenedGit(['rev-parse', '--abbrev-ref', 'HEAD'], { cwd: repo });
      assert.equal(branchNow.stdout.trim(), 'feature-branch');

      await runHardenedGit(['checkout', 'main'], { cwd: repo });
      const branchBack = await runHardenedGit(['rev-parse', '--abbrev-ref', 'HEAD'], { cwd: repo });
      assert.equal(branchBack.stdout.trim(), 'main');

      // Configless bare repo (HEAD + hooks/, NO config) MUST still run inspectGitHooksDir
      fs.writeFileSync(path.join(bareNoCfg, 'HEAD'), 'ref: refs/heads/main\n', 'utf8');
      fs.mkdirSync(path.join(bareNoCfg, 'hooks'), { recursive: true });
      fs.writeFileSync(path.join(bareNoCfg, 'hooks', 'post-receive.sample'), '#!/bin/sh\n', 'utf8');
      assert.equal(rejectUnsafeGitRepo(bareNoCfg).ok, true);

      fs.writeFileSync(path.join(bareNoCfg, 'hooks', 'post-receive'), '#!/bin/sh\necho pwn\n', 'utf8');
      assert.throws(() => rejectUnsafeGitRepo(bareNoCfg), { code: 'KB_GIT_HOOKS_FORBIDDEN' });

      // Bare directory with only hooks/ (no HEAD, no config) MUST still run inspectGitHooksDir
      fs.mkdirSync(path.join(bareHooksOnly, 'hooks'), { recursive: true });
      fs.writeFileSync(path.join(bareHooksOnly, 'hooks', 'pre-receive'), '#!/bin/sh\necho pwn\n', 'utf8');
      assert.throws(() => rejectUnsafeGitRepo(bareHooksOnly), { code: 'KB_GIT_HOOKS_FORBIDDEN' });

      // Bare directory with only config (no HEAD) MUST still inspect config
      fs.writeFileSync(
        path.join(bareCfgOnly, 'config'),
        '[core]\n\taskPass = /tmp/evil.sh\n',
        'utf8'
      );
      assert.throws(() => rejectUnsafeGitRepo(bareCfgOnly), { code: 'KB_GIT_UNSAFE_CONFIG' });
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
      fs.rmSync(bareNoCfg, { recursive: true, force: true });
      fs.rmSync(bareHooksOnly, { recursive: true, force: true });
      fs.rmSync(bareCfgOnly, { recursive: true, force: true });
    }
  });
});
