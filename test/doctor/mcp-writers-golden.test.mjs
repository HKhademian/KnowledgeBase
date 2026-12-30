import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  MCP_HOST_FORMATS,
  McpWriterError,
  assertNoSecretsInMcpSpec,
  buildCliJsonAddCommand,
  buildNativeApiMcpDescriptor,
  renderJsonMcpServersConfig,
  renderTomlMcpConfig,
  renderVscodeMcpConfig,
  verifyMcpConfigParity,
  writeMcpConfig,
} from '../../src/bootstrap/mcp-writers.mjs';

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

const SAMPLE_SPEC = Object.freeze({
  name: 'kb',
  command: '/usr/local/bin/node',
  args: ['/opt/kb/bin/kb.mjs', 'mcp', 'serve'],
  authRef: 'kb-primary-vault-ref',
  env: {
    KB_HOME: '/var/lib/kb-state',
  },
});

describe('PA-029: Host-exact MCP config writers (all 5 formats)', () => {
  it('exposes exact 5 host formats', () => {
    assert.deepEqual(MCP_HOST_FORMATS, [
      'vscode',
      'json-mcpServers',
      'cli-json-add',
      'toml',
      'native-api',
    ]);
  });

  it('Format 1 (vscode): writes top-level "servers" key and preserves unrelated entries', async () => {
    const existing = `${JSON.stringify(
      {
        inputs: [{ id: 'existing-input', type: 'promptString' }],
        servers: {
          otherTool: { type: 'stdio', command: 'other-bin', args: ['--serve'] },
        },
      },
      null,
      2
    )}\n`;

    const rendered = renderVscodeMcpConfig(SAMPLE_SPEC, existing);
    assert.equal(rendered.includes('\r'), false);

    const parsed = JSON.parse(rendered);
    assert.deepEqual(parsed.inputs, [{ id: 'existing-input', type: 'promptString' }]);
    assert.deepEqual(parsed.servers.otherTool, {
      type: 'stdio',
      command: 'other-bin',
      args: ['--serve'],
    });
    assert.deepEqual(parsed.servers.kb, {
      type: 'stdio',
      command: '/usr/local/bin/node',
      args: ['/opt/kb/bin/kb.mjs', 'mcp', 'serve'],
      env: {
        KB_AUTH_REF: 'kb-primary-vault-ref',
        KB_HOME: '/var/lib/kb-state',
      },
    });

    const tmpDir = makeTempDir('kb-mcp-vscode-');
    try {
      const target = path.join(tmpDir, 'mcp.json');
      fs.writeFileSync(target, existing, 'utf8');
      await writeMcpConfig('vscode', SAMPLE_SPEC, { filePath: target });
      const parity = verifyMcpConfigParity('vscode', SAMPLE_SPEC, { filePath: target });
      assert.equal(parity.ok, true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Format 2 (json-mcpServers): writes top-level "mcpServers" key and preserves unrelated entries', async () => {
    const existing = `${JSON.stringify(
      {
        theme: 'dark',
        mcpServers: {
          filesystem: { command: 'fs-mcp', args: ['.'] },
        },
      },
      null,
      2
    )}\n`;

    const rendered = renderJsonMcpServersConfig(SAMPLE_SPEC, existing);
    const parsed = JSON.parse(rendered);

    assert.equal(parsed.theme, 'dark');
    assert.deepEqual(parsed.mcpServers.filesystem, { command: 'fs-mcp', args: ['.'] });
    assert.deepEqual(parsed.mcpServers.kb, {
      command: '/usr/local/bin/node',
      args: ['/opt/kb/bin/kb.mjs', 'mcp', 'serve'],
      env: {
        KB_AUTH_REF: 'kb-primary-vault-ref',
        KB_HOME: '/var/lib/kb-state',
      },
    });

    const tmpDir = makeTempDir('kb-mcp-json-');
    try {
      const target = path.join(tmpDir, 'claude.json');
      fs.writeFileSync(target, existing, 'utf8');
      await writeMcpConfig('json-mcpServers', SAMPLE_SPEC, { filePath: target });
      assert.equal(verifyMcpConfigParity('json-mcpServers', SAMPLE_SPEC, { filePath: target }).ok, true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Format 3 (cli-json-add): builds deterministic execFile argv with shell:false, windowsHide:true', async () => {
    const built = buildCliJsonAddCommand(SAMPLE_SPEC, { cliBinary: 'claude' });
    assert.equal(built.command, 'claude');
    assert.equal(built.execOptions.shell, false);
    assert.equal(built.execOptions.windowsHide, true);
    assert.deepEqual(built.args.slice(0, 4), ['mcp', 'add-json', '--', 'kb']);

    const payload = JSON.parse(built.args[4]);
    assert.equal(payload.type, 'stdio');
    assert.equal(payload.command, SAMPLE_SPEC.command);
    assert.deepEqual(payload.args, SAMPLE_SPEC.args);
    assert.equal(payload.env.KB_AUTH_REF, 'kb-primary-vault-ref');

    let called = null;
    const applied = await writeMcpConfig('cli-json-add', SAMPLE_SPEC, {
      cliBinary: 'claude',
      apply: true,
      execFile(bin, args, execOpts, cb) {
        called = { bin, args, execOpts };
        cb(null, 'added\n', '');
      },
    });
    assert.equal(applied.applied, true);
    assert.equal(called.bin, 'claude');
    assert.equal(called.execOpts.shell, false);
    assert.equal(called.execOpts.windowsHide, true);
    assert.equal(
      verifyMcpConfigParity('cli-json-add', SAMPLE_SPEC, {
        cliBinary: 'claude',
        actualCommand: built,
      }).ok,
      true
    );
  });

  it('Format 4 (toml): writes [mcp_servers.<name>] preserving comments and unrelated TOML sections', async () => {
    const existingToml = [
      '# Host configuration',
      'model = "default"',
      '',
      '[mcp_servers.other]',
      'command = "other-mcp"',
      'args = ["--stdio"]',
      '',
      '[mcp_servers.kb]',
      'command = "stale-node"',
      'args = ["old"]',
      '',
      '[mcp_servers.kb.env]',
      'KB_HOME = "/old"',
      '',
      '[telemetry]',
      'enabled = false',
      '',
    ].join('\n');

    const rendered = renderTomlMcpConfig(SAMPLE_SPEC, existingToml);
    assert.equal(rendered.includes('\r'), false);
    assert.ok(rendered.includes('# Host configuration'));
    assert.ok(rendered.includes('model = "default"'));
    assert.ok(rendered.includes('[mcp_servers.other]\ncommand = "other-mcp"\nargs = ["--stdio"]'));
    assert.ok(rendered.includes('[telemetry]\nenabled = false'));
    assert.equal(rendered.includes('stale-node'), false);

    const expectedGoldenBlock = [
      '[mcp_servers.kb]',
      'command = "/usr/local/bin/node"',
      'args = ["/opt/kb/bin/kb.mjs", "mcp", "serve"]',
      '',
      '[mcp_servers.kb.env]',
      'KB_AUTH_REF = "kb-primary-vault-ref"',
      'KB_HOME = "/var/lib/kb-state"',
    ].join('\n');
    assert.ok(rendered.includes(expectedGoldenBlock));

    const tmpDir = makeTempDir('kb-mcp-toml-');
    try {
      const target = path.join(tmpDir, 'config.toml');
      fs.writeFileSync(target, existingToml, 'utf8');
      await writeMcpConfig('toml', SAMPLE_SPEC, { filePath: target });
      assert.equal(verifyMcpConfigParity('toml', SAMPLE_SPEC, { filePath: target }).ok, true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Format 5 (native-api): builds deterministic descriptor payload with zero embedded secrets', async () => {
    const desc = buildNativeApiMcpDescriptor(SAMPLE_SPEC);
    assert.deepEqual(desc, {
      format: 'native-api',
      apiVersion: 'kb.mcp/v1',
      name: 'kb',
      transport: 'stdio',
      command: '/usr/local/bin/node',
      args: ['/opt/kb/bin/kb.mjs', 'mcp', 'serve'],
      env: {
        KB_AUTH_REF: 'kb-primary-vault-ref',
        KB_HOME: '/var/lib/kb-state',
      },
      authRef: 'kb-primary-vault-ref',
      secretsEmbedded: false,
    });

    let registered = null;
    const res = await writeMcpConfig('native-api', SAMPLE_SPEC, {
      async register(payload) {
        registered = payload;
        return { registered: true };
      },
    });
    assert.equal(res.applied, true);
    assert.deepEqual(registered, desc);
    assert.equal(
      verifyMcpConfigParity('native-api', SAMPLE_SPEC, { actualDescriptor: desc }).ok,
      true
    );
  });

  it('rejects plaintext secrets in env, args, URL userinfo, and rejects symlink targets', async () => {
    assert.throws(
      () =>
        assertNoSecretsInMcpSpec({
          name: 'kb',
          command: 'node',
          args: [],
          env: { API_TOKEN: 'raw-secret-value' },
        }),
      (err) => err instanceof McpWriterError && err.code === 'KB_MCP_SECRET_REJECTED'
    );

    assert.throws(
      () =>
        assertNoSecretsInMcpSpec({
          name: 'kb',
          command: 'node',
          args: ['--token=raw-secret-value'],
        }),
      (err) => err instanceof McpWriterError && err.code === 'KB_MCP_SECRET_REJECTED'
    );

    assert.throws(
      () =>
        assertNoSecretsInMcpSpec({
          name: 'kb',
          command: 'node',
          args: ['https://alice:pw123@example.invalid/repo'],
        }),
      (err) => err instanceof McpWriterError && err.code === 'KB_MCP_SECRET_REJECTED'
    );

    // Inline Bearer token rejected even inside an allowed env key
    assert.throws(
      () =>
        assertNoSecretsInMcpSpec({
          name: 'kb',
          command: 'node',
          args: [],
          env: { KB_PROFILE: 'Bearer super-secret-value' },
        }),
      (err) => err instanceof McpWriterError && err.code === 'KB_MCP_SECRET_REJECTED'
    );

    // Symlink target file rejected
    const tmpDir = makeTempDir('kb-mcp-symlink-');
    try {
      const realFile = path.join(tmpDir, 'real.json');
      const linkFile = path.join(tmpDir, 'link.json');
      fs.writeFileSync(realFile, '{}', 'utf8');
      fs.symlinkSync(realFile, linkFile);

      await assert.rejects(
        () => writeMcpConfig('vscode', SAMPLE_SPEC, { filePath: linkFile }),
        (err) => err instanceof McpWriterError && err.code === 'KB_MCP_SYMLINK_FORBIDDEN'
      );

      const parity = verifyMcpConfigParity('vscode', SAMPLE_SPEC, { filePath: linkFile });
      assert.equal(parity.ok, false);
      assert.equal(parity.code, 'KB_MCP_SYMLINK_FORBIDDEN');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('PA-029 security regressions: TOML section parsing, JSON prototype keys & camelCase secrets', () => {
  it('preserves unrelated [[profiles]] array-of-tables and bracket/multiline-string content verbatim', () => {
    const existingToml = [
      'title = "host"',
      '',
      '[[profiles]]',
      'name = "dev"',
      'matrix = [',
      '  [1, 2],',
      '  ["a", "b"],',
      ']',
      'banner = """',
      '[mcp_servers.kb]',
      '"""',
      '',
      '[mcp_servers.kb]',
      'command = "stale-node"',
      'args = ["old"]',
      '',
      '[mcp_servers.kb.env]',
      'KB_HOME = "/old"',
      '',
    ].join('\n');

    const rendered = renderTomlMcpConfig(SAMPLE_SPEC, existingToml);
    assert.ok(rendered.includes('[[profiles]]'));
    assert.ok(rendered.includes('matrix = [\n  [1, 2],\n  ["a", "b"],\n]'));
    assert.ok(rendered.includes('banner = """\n[mcp_servers.kb]\n"""'));
    assert.equal(rendered.includes('stale-node'), false);
    assert.ok(
      rendered.includes(
        '[mcp_servers.kb]\ncommand = "/usr/local/bin/node"\nargs = ["/opt/kb/bin/kb.mjs", "mcp", "serve"]'
      )
    );
  });

  it('rejects TOML parity on extra keys and duplicate target sections', async () => {
    const tmpDir = makeTempDir('kb-mcp-toml-reg-');
    try {
      const target = path.join(tmpDir, 'config.toml');
      await writeMcpConfig('toml', SAMPLE_SPEC, { filePath: target });
      const content = fs.readFileSync(target, 'utf8');
      fs.writeFileSync(
        target,
        content.replace(
          'command = "/usr/local/bin/node"',
          'command = "/usr/local/bin/node"\nextra_key = "sneaky"'
        ),
        'utf8'
      );
      const extraParity = verifyMcpConfigParity('toml', SAMPLE_SPEC, { filePath: target });
      assert.equal(extraParity.ok, false);
      assert.match(extraParity.reason, /mismatch/);

      const duplicateFile = path.join(tmpDir, 'duplicate.toml');
      await writeMcpConfig('toml', SAMPLE_SPEC, { filePath: duplicateFile });
      const dupContent = fs.readFileSync(duplicateFile, 'utf8');
      fs.writeFileSync(
        duplicateFile,
        `${dupContent}\n[mcp_servers.kb]\ncommand = "/usr/local/bin/node"\nargs = ["/opt/kb/bin/kb.mjs", "mcp", "serve"]\n`,
        'utf8'
      );
      const dupParity = verifyMcpConfigParity('toml', SAMPLE_SPEC, { filePath: duplicateFile });
      assert.equal(dupParity.ok, false);
      assert.match(dupParity.reason, /duplicate/);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('rejects raw control bytes in spec strings and prototype keys in spec/JSON', () => {
    for (const bad of ['bad\x07arg', 'bad\targ', 'bad\x1barg', 'bad\x7farg']) {
      assert.throws(
        () =>
          assertNoSecretsInMcpSpec({
            name: 'kb',
            command: 'node',
            args: [bad],
          }),
        (err) => err instanceof McpWriterError && err.code === 'KB_MCP_INVALID_SPEC'
      );
    }
    assert.throws(
      () =>
        assertNoSecretsInMcpSpec({
          name: 'kb',
          command: 'node',
          args: [],
          env: { KB_PROFILE: 'bad\x00value' },
        }),
      (err) => err instanceof McpWriterError && err.code === 'KB_MCP_INVALID_SPEC'
    );
    assert.throws(
      () => assertNoSecretsInMcpSpec({ ...SAMPLE_SPEC, name: 'constructor' }),
      (err) => err instanceof McpWriterError && err.code === 'KB_MCP_INVALID_SPEC'
    );
    assert.throws(
      () =>
        assertNoSecretsInMcpSpec({
          ...SAMPLE_SPEC,
          env: { constructor: 'value' },
        }),
      (err) => err instanceof McpWriterError && err.code === 'KB_MCP_INVALID_SPEC'
    );

    for (const existing of [
      '{"servers":{"__proto__":{"command":"node","args":[]}}}',
      '{"servers":{"kb":{"command":"node","args":[],"env":{"constructor":"x"}}}}',
      '{"servers":{"other":{"command":"node","args":[],"nested":{"prototype":1}}}}',
    ]) {
      assert.throws(
        () => renderVscodeMcpConfig(SAMPLE_SPEC, existing),
        (err) => err instanceof McpWriterError && err.code === 'KB_MCP_INVALID_EXISTING'
      );
    }
  });

  it('rejects camelCase and acronym secret key variants in spec and env', () => {
    for (const key of [
      'apiToken',
      'apiKey',
      'APIKey',
      'githubToken',
      'accessToken',
      'refreshToken',
      'authToken',
      'privateKey',
      'clientSecret',
      'secretKey',
    ]) {
      assert.throws(
        () =>
          assertNoSecretsInMcpSpec({
            name: 'kb',
            command: 'node',
            args: [],
            env: { [key]: 'placeholder-value' },
          }),
        (err) => err instanceof McpWriterError && err.code === 'KB_MCP_SECRET_REJECTED',
        `expected env key ${key} to be rejected`
      );
      assert.throws(
        () =>
          assertNoSecretsInMcpSpec({
            name: 'kb',
            command: 'node',
            args: [],
            [key]: 'placeholder-value',
          }),
        (err) => err instanceof McpWriterError && err.code === 'KB_MCP_SECRET_REJECTED',
        `expected spec key ${key} to be rejected`
      );
    }
  });
});
