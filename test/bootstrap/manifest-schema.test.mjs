import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  BOOTSTRAP_MANIFEST_SCHEMA,
  BOOTSTRAP_OPERATIONS,
  TITLE_MAX_LENGTH,
  validateSchema,
} from '../../src/core/schemas.mjs';
import {
  BootstrapManifestError,
  assertBootstrapPathAllowed,
  parseBootstrapManifest,
  verifyBootstrapManifest,
} from '../../src/bootstrap/manifest.mjs';

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('PA-053: bootstrap.jsonl strict schema and path allowlist', () => {
  it('exports strict BOOTSTRAP_MANIFEST_SCHEMA with 3-op allowlist and TITLE_MAX_LENGTH bound', () => {
    assert.equal(BOOTSTRAP_MANIFEST_SCHEMA.additionalProperties, false);
    assert.equal(BOOTSTRAP_MANIFEST_SCHEMA.properties.title.maxLength, TITLE_MAX_LENGTH);
    assert.deepEqual(BOOTSTRAP_OPERATIONS, [
      'register_source',
      'enable_pack',
      'write_harness_mcp_config',
    ]);
  });

  it('accepts a valid 3-operation manifest and rejects unknown op, extra free-text fields, and >120 title', () => {
    const valid = {
      schemaVersion: 1,
      title: 'Team Bootstrap Manifest',
      trust: 'team',
      operations: [
        {
          op: 'register_source',
          id: 'team-docs',
          backend: 'static',
          transport: 'static-http',
          uri: 'https://kb.example.invalid/team-docs',
          trust: 'team',
          mode: 'ro',
        },
        {
          op: 'enable_pack',
          packId: 'team-docs',
        },
        {
          op: 'write_harness_mcp_config',
          format: 'json-mcpServers',
          configPath: '.claude.json',
        },
      ],
    };

    assert.equal(validateSchema('bootstrapManifest', valid).ok, true);
    const parsed = parseBootstrapManifest(`${JSON.stringify(valid)}\n`);
    assert.equal(parsed.title, valid.title);
    assert.equal(parsed.operations.length, 3);

    // Unknown operation key rejected
    assert.throws(
      () =>
        parseBootstrapManifest({
          ...valid,
          operations: [{ op: 'run_shell', cmd: 'echo pwn' }],
        }),
      (err) => err instanceof BootstrapManifestError && err.code === 'KB_BOOTSTRAP_SCHEMA_INVALID'
    );

    // Free-text description field rejected (additionalProperties: false)
    assert.throws(
      () =>
        parseBootstrapManifest({
          ...valid,
          description: 'Free-text prose is forbidden',
        }),
      (err) => err instanceof BootstrapManifestError && err.code === 'KB_BOOTSTRAP_SCHEMA_INVALID'
    );

    // Title exceeding TITLE_MAX_LENGTH (120) rejected
    assert.throws(
      () =>
        parseBootstrapManifest({
          ...valid,
          title: 'x'.repeat(TITLE_MAX_LENGTH + 1),
        }),
      (err) => err instanceof BootstrapManifestError && err.code === 'KB_BOOTSTRAP_SCHEMA_INVALID'
    );

    // Extra property on an operation rejected
    assert.throws(
      () =>
        parseBootstrapManifest({
          ...valid,
          operations: [
            {
              op: 'enable_pack',
              packId: 'team-docs',
              shellCommand: 'id',
            },
          ],
        }),
      (err) => err instanceof BootstrapManifestError && err.code === 'KB_BOOTSTRAP_SCHEMA_INVALID'
    );
  });

  it('enforces strict path allowlist inside <kbHome>/ or allowlisted harness configs', () => {
    const root = makeTempDir('kb-path-allow-');
    const kbHome = path.join(root, 'kbhome');
    const homedir = path.join(root, 'userhome');
    const workspaceDir = path.join(root, 'workspace');
    fs.mkdirSync(kbHome, { recursive: true, mode: 0o700 });
    fs.mkdirSync(homedir, { recursive: true, mode: 0o755 });
    fs.mkdirSync(workspaceDir, { recursive: true, mode: 0o755 });

    try {
      const opts = { home: kbHome, homedir, workspaceDir };

      // Inside <kbHome>/ is allowed
      const insideHome = assertBootstrapPathAllowed(path.join(kbHome, 'packs', 'kb-docs'), opts);
      assert.ok(insideHome.includes('kb-docs'));

      // Allowlisted harness config locations under homedir and workspaceDir are allowed
      const claudeCfg = assertBootstrapPathAllowed(path.join(homedir, '.claude.json'), opts);
      assert.ok(claudeCfg.endsWith('.claude.json'));
      const vscodeCfg = assertBootstrapPathAllowed(path.join(workspaceDir, '.vscode', 'mcp.json'), opts);
      assert.ok(vscodeCfg.endsWith(path.join('.vscode', 'mcp.json')));

      // Arbitrary path outside <kbHome> and allowlist is rejected
      assert.throws(
        () => assertBootstrapPathAllowed(path.join(root, 'outside.json'), opts),
        (err) => err instanceof BootstrapManifestError && err.code === 'KB_BOOTSTRAP_PATH_NOT_ALLOWED'
      );

      // Path traversal is rejected
      assert.throws(
        () => assertBootstrapPathAllowed(path.join(kbHome, '..', 'escape.json'), opts),
        (err) => err instanceof BootstrapManifestError && err.code === 'KB_BOOTSTRAP_PATH_NOT_ALLOWED'
      );

      // Verify full manifest rejects out-of-allowlist configPath
      assert.throws(
        () =>
          verifyBootstrapManifest(
            {
              schemaVersion: 1,
              title: 'Bad Path Manifest',
              trust: 'team',
              operations: [
                {
                  op: 'write_harness_mcp_config',
                  format: 'vscode',
                  configPath: path.join(root, 'etc-passwd-like.json'),
                },
              ],
            },
            opts
          ),
        (err) => err instanceof BootstrapManifestError && err.code === 'KB_BOOTSTRAP_PATH_NOT_ALLOWED'
      );
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});
