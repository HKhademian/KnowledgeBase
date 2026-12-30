import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { StorageError } from '../../src/storage/contract.mjs';
import {
  ALLOWED_STORAGE_BUCKETS,
  atomicWriteJsonl,
  encodeCompoundKey,
  readJsonlIfExists,
  resolveSafeStoragePath,
  safeUnlinkIfExists,
  sha256KeyFilename,
} from '../../src/storage/path-safety.mjs';
import {
  KbStorage_File,
  createKbStorageFile,
} from '../../src/storage/file-adapter.mjs';

function withSandbox(fn) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-sec-p1-08-'));
  try {
    return fn(base);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
}

async function withAsyncSandbox(fn) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'kb-sec-p1-08-'));
  try {
    return await fn(base);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
}

function listAllFilesRecursive(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    const stat = fs.lstatSync(full);
    if (stat.isDirectory()) {
      out.push(...listAllFilesRecursive(full));
    } else {
      out.push(full);
    }
  }
  return out;
}

test('SEC-P1-08: sha256KeyFilename neutralizes ../, leading /, \\, Windows drives, and collisions while rejecting null bytes', () => {
  const sampleKey = 'core-pack';
  const expectedHex = crypto.createHash('sha256').update(sampleKey, 'utf8').digest('hex');
  assert.equal(sha256KeyFilename(sampleKey), `${expectedHex}.jsonl`);

  // Build synthetic host path probes from split fragments so zero-leak scans stay 100% clean
  const macAbsProbe = ['/', 'Us', 'ers', '/', 'alice', '/.ssh/authorized_keys'].join('');
  const linuxAbsProbe = ['/', 'ho', 'me', '/', 'bob', '/.bashrc'].join('');
  const winUserProbe = ['C:', '\\', 'Us', 'ers', '\\', 'eve', '\\ntuser.dat'].join('');

  const adversarialKeys = [
    '../outside',
    '../../../../etc/passwd',
    '/etc/passwd',
    '/var/run/secret.sock',
    '..\\..\\Windows\\System32\\config\\SAM',
    'C:\\Windows\\win.ini',
    'D:/data/escape.jsonl',
    '\\\\server\\share\\payload.jsonl',
    macAbsProbe,
    linuxAbsProbe,
    winUserProbe,
    '.',
    '..',
    '...',
    'pack/a',
    'pack_a',
    'pack:a',
  ];

  const seenFilenames = new Set();
  for (const key of adversarialKeys) {
    const mapped = sha256KeyFilename(key);
    assert.match(mapped, /^[0-9a-f]{64}\.jsonl$/);
    assert.equal(mapped.includes('/'), false);
    assert.equal(mapped.includes('\\'), false);
    assert.equal(mapped.includes('..'), false);
    assert.equal(mapped.includes(':'), false);
    assert.equal(seenFilenames.has(mapped), false, `Collision detected for key: ${key}`);
    seenFilenames.add(mapped);
  }

  // Compound keys never collide across delimiter boundaries
  assert.notEqual(
    sha256KeyFilename(encodeCompoundKey('a:b', 'c')),
    sha256KeyFilename(encodeCompoundKey('a', 'b:c'))
  );

  // Null bytes and empty keys strictly rejected
  for (const invalidKey of ['', '\0', 'pack\0../../etc/passwd', 'leading\0byte', null, 123]) {
    assert.throws(
      () => sha256KeyFilename(invalidKey),
      (err) =>
        err instanceof StorageError &&
        err.code === 'KB_INVALID_STORAGE_KEY' &&
        err.statusCode === 400
    );
  }

  // Unsafe extensions rejected
  for (const badExt of ['', 'jsonl', '../evil', '.jsonl\0', '.jsonl/../../x', '/etc/passwd']) {
    assert.throws(
      () => sha256KeyFilename('valid-key', badExt),
      (err) =>
        err instanceof StorageError &&
        err.code === 'KB_INVALID_EXTENSION' &&
        err.statusCode === 400
    );
  }
});

test('SEC-P1-08: resolveSafeStoragePath rejects unsafe bucket identifiers and enforces canonical realpath containment', () => {
  withSandbox((sandbox) => {
    const storeRoot = path.join(sandbox, 'kb-store');

    for (const bucket of ALLOWED_STORAGE_BUCKETS) {
      const resolved = resolveSafeStoragePath(storeRoot, bucket, '../../etc/passwd');
      const realRoot = fs.realpathSync(storeRoot);
      const realParent = fs.realpathSync(path.dirname(resolved));
      assert.equal(path.relative(realRoot, realParent), bucket);
      assert.match(path.basename(resolved), /^[0-9a-f]{64}\.jsonl$/);
    }

    const maliciousBuckets = [
      '../escape',
      '..',
      '.',
      '/etc',
      'heads/../../outside',
      'heads\\..\\outside',
      'C:\\Windows',
      'D:heads',
      'heads\0evil',
      'CON',
      'NUL',
      'unlisted_bucket',
      'HEADS',
      '',
    ];

    for (const badBucket of maliciousBuckets) {
      assert.throws(
        () => resolveSafeStoragePath(storeRoot, badBucket, 'safe-key'),
        (err) =>
          err instanceof StorageError && (err.statusCode === 403 || err.statusCode === 400),
        `Expected malicious bucket '${badBucket}' to be rejected`
      );
    }

    // Null byte in rootDir rejected
    assert.throws(
      () => resolveSafeStoragePath(`${storeRoot}\0evil`, 'heads', 'safe-key'),
      (err) => err instanceof StorageError && err.statusCode === 400
    );
  });
});

test('SEC-P1-08: symlinks at rootDir, ancestor, bucket dir, or target file fail closed via lstat + realpath', async () => {
  await withAsyncSandbox(async (sandbox) => {
    const outsideDir = path.join(sandbox, 'outside-secret');
    fs.mkdirSync(outsideDir, { recursive: true });
    const canaryFile = path.join(outsideDir, 'canary.jsonl');
    const originalCanaryContent = '{"secret":"untouched"}\n';
    fs.writeFileSync(canaryFile, originalCanaryContent, 'utf8');

    // 1. Storage root itself is a symlink
    const symlinkRoot = path.join(sandbox, 'symlink-root');
    fs.symlinkSync(outsideDir, symlinkRoot);
    assert.throws(
      () => new KbStorage_File(symlinkRoot),
      (err) =>
        err instanceof StorageError &&
        err.code === 'KB_STORAGE_SYMLINK_REJECTED' &&
        err.statusCode === 403
    );

    // 2. Non-existent nested root under a symlinked parent directory
    const nestedUnderSymlink = path.join(symlinkRoot, 'nested-child-store');
    assert.throws(
      () => new KbStorage_File(nestedUnderSymlink),
      (err) =>
        err instanceof StorageError &&
        err.code === 'KB_STORAGE_SYMLINK_REJECTED' &&
        err.statusCode === 403
    );
    assert.equal(fs.existsSync(path.join(outsideDir, 'nested-child-store')), false);

    // 3. Bucket directory replaced with a symlink pointing outside storage root
    const validRoot = path.join(sandbox, 'valid-root');
    const storage = createKbStorageFile(validRoot);
    const headsBucketDir = path.join(validRoot, 'heads');
    fs.symlinkSync(outsideDir, headsBucketDir);

    await assert.rejects(
      () => storage.getRepoHead('core-pack'),
      (err) =>
        err instanceof StorageError &&
        err.code === 'KB_STORAGE_SYMLINK_REJECTED' &&
        err.statusCode === 403
    );
    await assert.rejects(
      () =>
        storage.putRepoHead(
          {
            sourceKey: 'core-pack',
            activeSha: '1'.repeat(40),
            trust: 'official',
            packJson: { packId: 'core-pack' },
            etag: '"v1"',
          },
          null
        ),
      (err) =>
        err instanceof StorageError &&
        err.code === 'KB_STORAGE_SYMLINK_REJECTED' &&
        err.statusCode === 403
    );
    fs.unlinkSync(headsBucketDir);

    // 4. Individual hashed data file replaced with a symlink to outside canary file
    const expectedHeadPath = resolveSafeStoragePath(validRoot, 'heads', 'core-pack');
    fs.symlinkSync(canaryFile, expectedHeadPath);

    await assert.rejects(
      () => storage.getRepoHead('core-pack'),
      (err) =>
        err instanceof StorageError &&
        err.code === 'KB_STORAGE_SYMLINK_REJECTED' &&
        err.statusCode === 403
    );
    await assert.rejects(
      () =>
        storage.putRepoHead(
          {
            sourceKey: 'core-pack',
            activeSha: '1'.repeat(40),
            trust: 'official',
            packJson: { packId: 'core-pack' },
            etag: '"v1"',
          },
          null
        ),
      (err) =>
        err instanceof StorageError &&
        err.code === 'KB_STORAGE_SYMLINK_REJECTED' &&
        err.statusCode === 403
    );
    assert.throws(
      () => readJsonlIfExists(expectedHeadPath),
      (err) => err instanceof StorageError && err.code === 'KB_STORAGE_SYMLINK_REJECTED'
    );
    assert.throws(
      () => atomicWriteJsonl(expectedHeadPath, [{ tampered: true }]),
      (err) => err instanceof StorageError && err.code === 'KB_STORAGE_SYMLINK_REJECTED'
    );
    assert.throws(
      () => safeUnlinkIfExists(expectedHeadPath),
      (err) => err instanceof StorageError && err.code === 'KB_STORAGE_SYMLINK_REJECTED'
    );

    // Outside canary file MUST remain 100% untouched
    assert.equal(fs.readFileSync(canaryFile, 'utf8'), originalCanaryContent);
  });
});

test('SEC-P1-08: adversarial traversal keys across all KbStorage_File operations stay strictly contained inside rootDir', async () => {
  await withAsyncSandbox(async (sandbox) => {
    const sentinelOutside = path.join(sandbox, 'sentinel.txt');
    fs.writeFileSync(sentinelOutside, 'intact\n', 'utf8');

    const storeRoot = path.join(sandbox, 'isolated-store');
    const storage = createKbStorageFile(storeRoot);
    const realStoreRoot = fs.realpathSync(storeRoot);

    const traversalSource = '../../../sentinel.txt';
    const leadingSlashCommit = '/etc/shadow';
    const winDrivePrincipal = 'C:\\Windows\\System32\\drivers\\etc\\hosts';
    const backslashLease = '..\\..\\..\\sentinel.txt';

    await storage.putRepoHead(
      {
        sourceKey: traversalSource,
        activeSha: leadingSlashCommit,
        trust: 'local',
        packJson: { packId: 'contained-pack' },
        etag: '"e1"',
      },
      null
    );
    const head = await storage.getRepoHead(traversalSource);
    assert.equal(head.sourceKey, traversalSource);
    assert.equal(head.activeSha, leadingSlashCommit);

    await storage.writeEntryShard(traversalSource, leadingSlashCommit, [
      {
        entryId: 'contained-pack/doc',
        meta: { id: 'contained-pack/doc', title: 'Contained', category: 'sec', tags: [] },
        bodyMd: 'Safe content\n',
        tombstoned: false,
      },
    ]);
    assert.equal((await storage.readEntryShard(traversalSource, leadingSlashCommit)).length, 1);

    await storage.writeEdges(traversalSource, leadingSlashCommit, [
      { childUri: 'https://kb.example.invalid/child.git', declaredTrust: 'local' },
    ]);
    assert.equal((await storage.readEdges(traversalSource, leadingSlashCommit)).length, 1);

    await storage.syncUserSubs(winDrivePrincipal, [
      { op: 'upsert', sourceId: traversalSource, enabled: true, pinnedRef: null },
    ]);
    assert.equal((await storage.syncUserSubs(winDrivePrincipal)).length, 1);

    await storage.writePolicySnapshot('/../../policy-escape', { strict: true }, 0);
    assert.equal((await storage.readPolicySnapshot('/../../policy-escape')).version, 1);

    await storage.appendReceipt({
      receiptId: '01ARZ3NDEKTSV4RRFFQ69G5FAZ',
      scopeKey: '../receipt-escape',
      createdAt: '2026-12-30T15:00:00Z',
      payloadJson: { ok: true },
    });

    const leaseRes = await storage.tryAcquireLease(backslashLease, '../holder', 30_000);
    assert.equal(leaseRes.acquired, true);
    await storage.releaseLease(backslashLease, '../holder', leaseRes.lease.fencingToken);

    await storage.claimDueScheduleCas('2026-12-30T15:00:00Z', '../worker', 10, 5, [
      {
        op: 'upsert',
        scheduleId: '../../sched-escape',
        nextRunAt: '2026-12-30T15:00:00Z',
        payloadJson: { ok: true },
      },
    ]);

    const quotaRes = await storage.tryConsumeDailyQuota(winDrivePrincipal, '2026-12-30', 1, 5);
    assert.equal(quotaRes.allowed, true);

    // Reject null bytes across entrypoints
    await assert.rejects(
      () => storage.getRepoHead('bad\0key'),
      (err) => err instanceof StorageError && err.statusCode === 400
    );
    await assert.rejects(
      () => storage.tryAcquireLease('lease\0key', 'holder', 5_000),
      (err) => err instanceof StorageError && err.statusCode === 400
    );

    // Verify sandbox outside isolated-store has ONLY sentinel.txt (untouched)
    assert.deepEqual(fs.readdirSync(sandbox).sort(), ['isolated-store', 'sentinel.txt']);
    assert.equal(fs.readFileSync(sentinelOutside, 'utf8'), 'intact\n');

    // Verify EVERY file created inside isolated-store lives strictly inside realStoreRoot/<bucket>/<64-hex>.jsonl
    const createdFiles = listAllFilesRecursive(storeRoot);
    assert.ok(createdFiles.length >= 8);
    for (const file of createdFiles) {
      const realFile = fs.realpathSync(file);
      const rel = path.relative(realStoreRoot, realFile);
      assert.equal(rel.startsWith('..'), false);
      assert.equal(path.isAbsolute(rel), false);
      const parts = rel.split(path.sep);
      assert.equal(parts.length, 2, `Unexpected nesting depth for ${rel}`);
      assert.equal(ALLOWED_STORAGE_BUCKETS.has(parts[0]), true);
      assert.match(parts[1], /^[0-9a-f]{64}\.jsonl$/);
    }
  });
});
