import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { serializeLine1Header } from '../../src/core/header.mjs';
import { serializeJsonl } from '../../src/core/jsonl.mjs';
import { buildPackIndexes } from '../../src/pack/indexer.mjs';

export const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));
export const KB_BIN = path.join(REPO_ROOT, 'bin', 'kb.mjs');
export const NODE = process.execPath;

export const SPAWN_OPTS = Object.freeze({
  shell: false,
  windowsHide: true,
  cwd: REPO_ROOT,
});

/**
 * Runs `bin/kb.mjs` exactly the way a host would: absolute node binary, shell: false,
 * windowsHide: true, and an explicitly controlled environment.
 */
export function runKb(args, { env = {}, input = null, cwd = REPO_ROOT, timeoutMs = 120000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(NODE, [KB_BIN, ...args], {
      ...SPAWN_OPTS,
      cwd,
      env: { ...process.env, ...env },
      stdio: ['pipe', 'pipe', 'pipe'],
      timeout: timeoutMs,
    });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('error', reject);
    child.on('close', (code, signal) => {
      resolve({ code, signal, stdout, stderr, args });
    });
    if (input !== null) {
      child.stdin.end(input);
    } else {
      child.stdin.end();
    }
  });
}

export function makeSandbox(prefix = 'kb-cli-') {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  const kbHome = path.join(root, 'home');
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), `${prefix}t-`));
  fs.mkdirSync(kbHome, { mode: 0o700 });
  return {
    root,
    kbHome,
    tmpRoot,
    workspace: path.join(root, 'workspace'),
    cleanup() {
      fs.rmSync(root, { recursive: true, force: true });
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    },
  };
}

export function parseJson(text) {
  return JSON.parse(text);
}

export function firstJsonLine(stdout) {
  const line = stdout.split('\n').find((l) => l.trim().length > 0);
  return line ? JSON.parse(line) : null;
}

export function collectJsonLines(text) {
  return text
    .split('\n')
    .filter((l) => l.trim().length > 0)
    .map((l) => JSON.parse(l));
}

export function createFixturePack(packDir, { packId = 'fixture-pack', title = 'Fixture Pack', trust = 'local', entries } = {}) {
  fs.mkdirSync(path.join(packDir, 'entries'), { recursive: true });
  const docs = entries ?? [
    {
      relPath: 'entries/alpha.md',
      header: {
        id: `${packId}/alpha`,
        title: 'Alpha Guide',
        category: 'architecture',
        tags: ['alpha', 'jsonl'],
        phrases: ['alpha guide'],
        updatedAt: '2026-12-30T09:00:00Z',
        summary: 'Alpha summary',
      },
      bodyMd: '# Alpha\n\nALPHA_BODY_PROSE_MARKER that must never leak into metadata-only output.\n',
    },
    {
      relPath: 'entries/beta.md',
      header: {
        id: `${packId}/beta`,
        title: 'Beta Reference',
        category: 'security',
        tags: ['beta', 'security'],
        phrases: ['beta reference'],
        updatedAt: '2026-12-30T09:30:00Z',
      },
      bodyMd: '# Beta\n\nBETA_BODY_PROSE_MARKER private prose.\n',
    },
  ];
  const manifest = {
    schemaVersion: 1,
    packId,
    title,
    version: '1.0.0',
    trust,
    description: 'Deterministic fixture pack',
    entryCount: docs.length,
    updatedAt: '2026-12-30T10:00:00Z',
  };
  fs.writeFileSync(path.join(packDir, 'pack.jsonl'), serializeJsonl([manifest], { schema: 'pack' }), 'utf8');
  for (const doc of docs) {
    const abs = path.join(packDir, ...doc.relPath.split('/'));
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, serializeLine1Header(doc.header, doc.bodyMd, { packId }), 'utf8');
  }
  return buildPackIndexes(packDir, { write: true });
}

export function jsonToken(result) {
  return JSON.parse(result.stdout).dryRunToken;
}

export function sha256File(filePath) {
  return fs.readFileSync(filePath);
}
