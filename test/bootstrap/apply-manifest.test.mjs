import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  BootstrapManifestError,
  canonicalBootstrapPayload,
} from '../../src/bootstrap/manifest.mjs';
import { applyBootstrapManifest } from '../../src/bootstrap/apply-manifest.mjs';
import { readSources } from '../../src/config/registries.mjs';

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function snapshotTree(rootDir) {
  const out = {};
  if (!fs.existsSync(rootDir)) return out;
  function walk(dir, rel) {
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
      a.name < b.name ? -1 : a.name > b.name ? 1 : 0
    );
    for (const entry of entries) {
      const abs = path.join(dir, entry.name);
      const key = rel ? `${rel}/${entry.name}` : entry.name;
      const stat = fs.lstatSync(abs);
      if (stat.isDirectory()) {
        out[key] = { type: 'dir' };
        walk(abs, key);
      } else if (stat.isFile()) {
        out[key] = {
          type: 'file',
          sha256: crypto.createHash('sha256').update(fs.readFileSync(abs)).digest('hex'),
        };
      } else {
        out[key] = { type: 'other' };
      }
    }
  }
  walk(rootDir, '');
  return out;
}

describe('PA-053: apply-manifest mandatory pre-apply Ed25519 gate and zero writes on failure', () => {
  it('leaves target home byte-identical (zero writes) on schema, path, and unsigned official failures', async () => {
    const root = makeTempDir('kb-apply-reject-');
    const kbHome = path.join(root, 'kbhome');
    const workspaceDir = path.join(root, 'ws');
    fs.mkdirSync(kbHome, { recursive: true, mode: 0o700 });
    fs.mkdirSync(workspaceDir, { recursive: true, mode: 0o755 });
    fs.writeFileSync(path.join(kbHome, 'sentinel.txt'), 'keep-me\n', 'utf8');

    const before = snapshotTree(root);

    try {
      // 1. Schema failure (unknown operation)
      await assert.rejects(
        () =>
          applyBootstrapManifest(
            {
              schemaVersion: 1,
              title: 'Unknown Op',
              operations: [{ op: 'exec_shell', command: 'whoami' }],
            },
            { home: kbHome, workspaceDir }
          ),
        (err) => err instanceof BootstrapManifestError && err.code === 'KB_BOOTSTRAP_SCHEMA_INVALID'
      );
      assert.deepStrictEqual(snapshotTree(root), before);

      // 2. Path outside allowlist
      await assert.rejects(
        () =>
          applyBootstrapManifest(
            {
              schemaVersion: 1,
              title: 'Escaping Path',
              trust: 'team',
              operations: [
                {
                  op: 'write_harness_mcp_config',
                  format: 'vscode',
                  configPath: path.join(root, 'not-allowed.json'),
                },
              ],
            },
            { home: kbHome, workspaceDir }
          ),
        (err) => err instanceof BootstrapManifestError && err.code === 'KB_BOOTSTRAP_PATH_NOT_ALLOWED'
      );
      assert.deepStrictEqual(snapshotTree(root), before);

      // 3. Unsigned manifest claiming official trust (NO silent downgrade, zero writes)
      await assert.rejects(
        () =>
          applyBootstrapManifest(
            {
              schemaVersion: 1,
              title: 'Unsigned Official Claim',
              trust: 'official',
              operations: [
                {
                  op: 'register_source',
                  id: 'official-docs',
                  backend: 'static',
                  transport: 'static-http',
                  uri: 'https://kb.example.invalid/official-docs',
                  trust: 'official',
                  mode: 'ro',
                },
              ],
            },
            { home: kbHome, workspaceDir }
          ),
        (err) => err instanceof BootstrapManifestError && err.code === 'KB_BOOTSTRAP_SIGNATURE_INVALID'
      );
      assert.deepStrictEqual(snapshotTree(root), before);

      // 4. Forged Ed25519 signature over official manifest rejected with zero writes
      const { publicKey } = crypto.generateKeyPairSync('ed25519');
      const { privateKey: wrongKey } = crypto.generateKeyPairSync('ed25519');
      const officialUnsigned = {
        schemaVersion: 1,
        title: 'Forged Official Manifest',
        trust: 'official',
        operations: [
          {
            op: 'register_source',
            id: 'official-docs',
            backend: 'static',
            transport: 'static-http',
            uri: 'https://kb.example.invalid/official-docs',
            trust: 'official',
            mode: 'ro',
          },
        ],
      };
      const forgedSig = crypto
        .sign(null, canonicalBootstrapPayload(officialUnsigned), wrongKey)
        .toString('base64');

      await assert.rejects(
        () =>
          applyBootstrapManifest(
            { ...officialUnsigned, signature: forgedSig },
            { home: kbHome, workspaceDir, trustedPubkeys: [publicKey] }
          ),
        (err) => err instanceof BootstrapManifestError && err.code === 'KB_BOOTSTRAP_SIGNATURE_INVALID'
      );
      assert.deepStrictEqual(snapshotTree(root), before);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('applies a valid Ed25519-signed official manifest and an unsigned team manifest cleanly with audit rows', async () => {
    const root = makeTempDir('kb-apply-ok-');
    const kbHome = path.join(root, 'kbhome');
    const workspaceDir = path.join(root, 'ws');
    fs.mkdirSync(workspaceDir, { recursive: true, mode: 0o755 });

    try {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
      const vscodeConfigPath = path.join(workspaceDir, '.vscode', 'mcp.json');
      const officialUnsigned = {
        schemaVersion: 1,
        title: 'Official Signed Bootstrap',
        trust: 'official',
        operations: [
          {
            op: 'register_source',
            id: 'kb-official',
            backend: 'static',
            transport: 'static-http',
            uri: 'https://kb.example.invalid/official',
            trust: 'official',
            mode: 'ro',
          },
          {
            op: 'enable_pack',
            packId: 'kb-official',
          },
          {
            op: 'write_harness_mcp_config',
            format: 'vscode',
            configPath: vscodeConfigPath,
          },
        ],
      };
      const signature = crypto
        .sign(null, canonicalBootstrapPayload(officialUnsigned), privateKey)
        .toString('base64');

      const res = await applyBootstrapManifest(
        `${JSON.stringify({ ...officialUnsigned, signature })}\n`,
        {
          home: kbHome,
          workspaceDir,
          trustedPubkeys: [publicKey],
        }
      );

      assert.equal(res.ok, true);
      assert.equal(res.signed, true);
      assert.equal(res.claimedTrust, 'official');
      assert.equal(res.appliedOps.length, 3);
      assert.equal(res.audit.length, 3);
      assert.equal(fs.existsSync(vscodeConfigPath), true);

      const sources = readSources({ home: kbHome });
      assert.equal(sources.length, 1);
      assert.equal(sources[0].id, 'kb-official');
      assert.equal(sources[0].trust, 'official');

      // Audit log written to <kbHome>/audit.jsonl
      const auditLines = fs
        .readFileSync(path.join(kbHome, 'audit.jsonl'), 'utf8')
        .trim()
        .split('\n');
      assert.equal(auditLines.length, 3);

      // Unsigned team manifest applies cleanly without signature
      const teamRes = await applyBootstrapManifest(
        {
          schemaVersion: 1,
          title: 'Unsigned Team Pack',
          trust: 'team',
          operations: [
            {
              op: 'register_source',
              id: 'team-pack',
              backend: 'static',
              transport: 'static-http',
              uri: 'https://kb.example.invalid/team',
              trust: 'team',
              mode: 'ro',
            },
          ],
        },
        { home: kbHome, workspaceDir }
      );
      assert.equal(teamRes.ok, true);
      assert.equal(teamRes.signed, false);
      assert.equal(teamRes.claimedTrust, 'team');
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});
