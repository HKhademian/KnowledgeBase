import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  assertMirrorDeletable,
  mirrorsRootPath,
  removeMirrorSafely,
  resolveMirrorPath,
} from '../../src/security/mirror-guard.mjs';
import {
  canonicalizeArgs,
  computeCanonicalArgsSha256,
  MutationWall,
  MutationWallError,
  validateAntiCsrf,
} from '../../src/security/mutation-wall.mjs';

function makeTempDir(prefix = 'kb-mut-mirror-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('SEC-P1-06: Bound single-use dryRunToken mutation wall & anti-CSRF', () => {
  it('canonicalizes equivalent objects identically regardless of key order', () => {
    const a = { z: 1, nested: { b: [2, 1], a: 'ok' }, a: true };
    const b = { a: true, nested: { a: 'ok', b: [2, 1] }, z: 1 };
    assert.equal(canonicalizeArgs(a), canonicalizeArgs(b));
    assert.equal(computeCanonicalArgsSha256(a), computeCanonicalArgsSha256(b));

    // Array ordering IS significant
    const c = { a: true, nested: { a: 'ok', b: [1, 2] }, z: 1 };
    assert.notEqual(computeCanonicalArgsSha256(a), computeCanonicalArgsSha256(c));

    // Plain null-prototype objects and Date (plain string via toJSON) remain supported
    const nullProto = Object.assign(Object.create(null), { b: 2, a: 1 });
    assert.equal(canonicalizeArgs(nullProto), '{"a":1,"b":2}');
    assert.equal(
      canonicalizeArgs({ at: new Date('2026-01-01T00:00:00.000Z') }),
      '{"at":"2026-01-01T00:00:00.000Z"}'
    );
  });

  it('rejects circular toJSON, own __proto__, and non-plain objects in canonicalizeArgs', () => {
    // Self-referential toJSON() throws MutationWallError (never RangeError)
    const selfJson = {
      toJSON() {
        return selfJson;
      },
    };
    assert.throws(
      () => canonicalizeArgs(selfJson),
      (err) => err instanceof MutationWallError && err.code === 'KB_CANONICAL_ARGS_INVALID'
    );

    // Mutually circular toJSON() throws MutationWallError
    const cycleA = { toJSON: () => cycleB };
    const cycleB = { toJSON: () => cycleA };
    assert.throws(
      () => canonicalizeArgs(cycleA),
      (err) => err instanceof MutationWallError && err.code === 'KB_CANONICAL_ARGS_INVALID'
    );

    // Fresh-object infinite toJSON() hits depth limit and throws MutationWallError
    class InfiniteToJson {
      toJSON() {
        return new InfiniteToJson();
      }
    }
    assert.throws(
      () => canonicalizeArgs(new InfiniteToJson()),
      (err) => err instanceof MutationWallError && err.code === 'KB_CANONICAL_ARGS_INVALID'
    );

    // Own '__proto__' property (e.g. from JSON.parse or defineProperty) rejected
    const parsedProto = JSON.parse('{"__proto__":{"polluted":true}}');
    assert.throws(
      () => canonicalizeArgs(parsedProto),
      (err) => err instanceof MutationWallError && err.code === 'KB_CANONICAL_ARGS_INVALID'
    );
    const definedProto = {};
    Object.defineProperty(definedProto, '__proto__', { value: { a: 1 }, enumerable: false });
    assert.throws(
      () => canonicalizeArgs(definedProto),
      (err) => err instanceof MutationWallError && err.code === 'KB_CANONICAL_ARGS_INVALID'
    );

    // Non-plain object instances without plain toJSON() rejected
    class CustomBox {
      constructor(v) {
        this.v = v;
      }
    }
    for (const nonPlain of [
      new Set([1, 2]),
      new Map([['a', 1]]),
      /abc/,
      new CustomBox('x'),
      { nested: new Set([3]) },
    ]) {
      assert.throws(
        () => canonicalizeArgs(nonPlain),
        (err) => err instanceof MutationWallError && err.code === 'KB_CANONICAL_ARGS_INVALID'
      );
    }
  });

  it('enforces single-use, non-expired, exact operation & canonicalArgsSha256 token binding', () => {
    let nowMs = 1_700_000_000_000;
    const wall = new MutationWall({ defaultTtlMs: 60_000, now: () => nowMs });

    const args = { packId: 'team-pack', entryId: 'team-pack/guide', title: 'Guide' };
    const issued = wall.issueDryRunToken('kb_entry_save', args);
    assert.match(issued.canonicalArgsSha256, /^[0-9a-f]{64}$/);
    assert.equal(issued.expiresAt, nowMs + 60_000);

    // Missing or unknown token fails closed
    assert.throws(() => wall.consumeDryRunToken('', 'kb_entry_save', args), {
      code: 'KB_TOKEN_MISSING',
    });
    assert.throws(() => wall.consumeDryRunToken('not-a-real-token', 'kb_entry_save', args), {
      code: 'KB_TOKEN_MISSING',
    });

    // Wrong operation fails closed
    assert.throws(
      () => wall.consumeDryRunToken(issued.dryRunToken, 'kb_entry_remove', args),
      { code: 'KB_TOKEN_MISMATCH' }
    );

    // Altered argument fails closed
    assert.throws(
      () =>
        wall.consumeDryRunToken(issued.dryRunToken, 'kb_entry_save', {
          ...args,
          title: 'Altered Title',
        }),
      { code: 'KB_TOKEN_MISMATCH' }
    );

    // Re-ordered keys with identical canonical value SUCCEED once
    const reorderedArgs = { title: 'Guide', entryId: 'team-pack/guide', packId: 'team-pack' };
    const consumed = wall.consumeDryRunToken(issued.dryRunToken, 'kb_entry_save', reorderedArgs);
    assert.equal(consumed.ok, true);
    assert.equal(consumed.canonicalArgsSha256, issued.canonicalArgsSha256);

    // Replay MUST fail closed with KB_TOKEN_REPLAY
    assert.throws(
      () => wall.consumeDryRunToken(issued.dryRunToken, 'kb_entry_save', reorderedArgs),
      { code: 'KB_TOKEN_REPLAY' }
    );

    // Expired token MUST fail closed with KB_TOKEN_EXPIRED
    const shortToken = wall.issueDryRunToken('kb_source_remove', { id: 'remote-1' }, { ttlMs: 1000 });
    nowMs += 1000;
    assert.throws(
      () => wall.consumeDryRunToken(shortToken.dryRunToken, 'kb_source_remove', { id: 'remote-1' }),
      { code: 'KB_TOKEN_EXPIRED' }
    );
  });

  it('validates anti-CSRF non-simple Content-Type, strict Origin, and timingSafeEqual token', () => {
    // Safe read-only methods pass
    assert.equal(validateAntiCsrf({ method: 'GET' }).ok, true);
    assert.equal(validateAntiCsrf({ method: 'HEAD' }).ok, true);

    const validReq = {
      method: 'POST',
      contentType: 'application/json; charset=utf-8',
      origin: 'https://kb-ui.example.com',
      allowedOrigins: ['https://kb-ui.example.com'],
      csrfToken: 'csrf-secret-token-value-1234',
      expectedCsrfToken: 'csrf-secret-token-value-1234',
    };
    assert.equal(validateAntiCsrf(validReq).ok, true);

    // Reject simple CORS content types
    for (const simpleCt of [
      'text/plain',
      'application/x-www-form-urlencoded',
      'multipart/form-data; boundary=abc',
    ]) {
      assert.throws(() => validateAntiCsrf({ ...validReq, contentType: simpleCt }), {
        code: 'KB_CSRF_INVALID',
      });
    }

    // Reject origin mismatch
    assert.throws(
      () => validateAntiCsrf({ ...validReq, origin: 'https://evil.example.net' }),
      { code: 'KB_CSRF_INVALID' }
    );

    // Reject missing or mismatched CSRF token
    assert.throws(
      () => validateAntiCsrf({ ...validReq, csrfToken: 'wrong-token' }),
      { code: 'KB_CSRF_INVALID' }
    );
    assert.throws(
      () => validateAntiCsrf({ ...validReq, csrfToken: '' }),
      { code: 'KB_CSRF_INVALID' }
    );
  });
});

describe('SEC-P1-08: Mirror deletion containment (<kbHome>/cache/mirrors/<sha256>)', () => {
  it('resolves mirror paths under <kbHome>/cache/mirrors/<sha256> and removes valid mirrors safely', () => {
    const home = makeTempDir('kb-mirror-home-');
    try {
      const mirrorPath = resolveMirrorPath('https://git.example.com/org/pack.git', { home });
      const mirrorsRoot = mirrorsRootPath({ home });
      assert.equal(path.dirname(mirrorPath), mirrorsRoot);
      assert.match(path.basename(mirrorPath), /^[0-9a-f]{64}$/);

      fs.mkdirSync(mirrorPath, { recursive: true });
      fs.writeFileSync(path.join(mirrorPath, 'HEAD'), 'ref: refs/heads/main\n', 'utf8');

      const checked = assertMirrorDeletable(mirrorPath, { home });
      assert.equal(checked.mirrorId, path.basename(mirrorPath));

      const removed = removeMirrorSafely(mirrorPath, { home });
      assert.equal(removed.removed, true);
      assert.equal(fs.existsSync(mirrorPath), false);
      assert.equal(fs.existsSync(mirrorsRoot), true);
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  it('refuses to delete outside dirs, mirrors root, symlinks, traversal paths, or non-sha256 children', () => {
    const home = makeTempDir('kb-mirror-sec-');
    const userDir = makeTempDir('kb-user-worktree-');
    try {
      const mirrorsRoot = mirrorsRootPath({ home });
      fs.mkdirSync(mirrorsRoot, { recursive: true });

      const userFile = path.join(userDir, 'important.txt');
      fs.writeFileSync(userFile, 'do-not-delete', 'utf8');

      // 1. Arbitrary directory outside mirrors root
      assert.throws(() => removeMirrorSafely(userDir, { home }), {
        code: 'KB_MIRROR_OUTSIDE_ROOT',
      });
      assert.equal(fs.existsSync(userFile), true);

      // 2. The mirrors root itself
      assert.throws(() => removeMirrorSafely(mirrorsRoot, { home }), {
        code: 'KB_MIRROR_ROOT_FORBIDDEN',
      });
      assert.equal(fs.existsSync(mirrorsRoot), true);

      // 3. Traversal paths via ../ (both existing parent and non-existing outside path)
      const traversalParent = path.join(mirrorsRoot, '..');
      assert.throws(() => assertMirrorDeletable(traversalParent, { home }), {
        code: 'KB_MIRROR_OUTSIDE_ROOT',
      });
      const traversalEscape = path.join(mirrorsRoot, '..', '..', 'outside-target');
      assert.throws(() => assertMirrorDeletable(traversalEscape, { home }), {
        code: 'KB_MIRROR_OUTSIDE_ROOT',
      });

      // 4. Non-sha256 child directory name
      const badNameDir = path.join(mirrorsRoot, 'not-a-sha256-name');
      fs.mkdirSync(badNameDir, { recursive: true });
      assert.throws(() => removeMirrorSafely(badNameDir, { home }), {
        code: 'KB_MIRROR_INVALID_NAME',
      });
      assert.equal(fs.existsSync(badNameDir), true);

      // 5. Nested child inside a valid sha256 mirror dir
      const validHash = crypto.createHash('sha256').update('nested-test').digest('hex');
      const nestedChild = path.join(mirrorsRoot, validHash, 'sub');
      fs.mkdirSync(nestedChild, { recursive: true });
      assert.throws(() => removeMirrorSafely(nestedChild, { home }), {
        code: 'KB_MIRROR_INVALID_NAME',
      });
      assert.equal(fs.existsSync(nestedChild), true);

      // 6. Symlink with a valid 64-hex name pointing to userDir MUST be rejected without deleting target
      const linkHash = crypto.createHash('sha256').update('symlink-attack').digest('hex');
      const symlinkMirror = path.join(mirrorsRoot, linkHash);
      fs.symlinkSync(userDir, symlinkMirror);
      assert.throws(() => removeMirrorSafely(symlinkMirror, { home }), {
        code: 'KB_MIRROR_SYMLINK',
      });
      assert.equal(fs.existsSync(userFile), true);

      // 7. Trailing-slash symlink bypass pointing to a sibling valid <64-hex-B> mirror MUST be rejected
      const siblingHashB = crypto.createHash('sha256').update('sibling-mirror-b').digest('hex');
      const siblingDirB = path.join(mirrorsRoot, siblingHashB);
      fs.mkdirSync(siblingDirB, { recursive: true });
      const siblingMarker = path.join(siblingDirB, 'HEAD');
      fs.writeFileSync(siblingMarker, 'ref: refs/heads/main\n', 'utf8');

      const symlinkHashA = crypto.createHash('sha256').update('sibling-symlink-a').digest('hex');
      const symlinkA = path.join(mirrorsRoot, symlinkHashA);
      fs.symlinkSync(siblingDirB, symlinkA);

      assert.throws(() => removeMirrorSafely(`${symlinkA}${path.sep}`, { home }), {
        code: 'KB_MIRROR_SYMLINK',
      });
      assert.equal(fs.existsSync(siblingDirB), true);
      assert.equal(fs.existsSync(siblingMarker), true);
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
      fs.rmSync(userDir, { recursive: true, force: true });
    }
  });
});
