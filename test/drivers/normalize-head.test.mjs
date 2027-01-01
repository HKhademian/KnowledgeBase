import test from 'node:test';
import assert from 'node:assert/strict';

import { DriverError, normalizeRepoHead } from '../../src/drivers/normalize.mjs';

test('PA-060: normalizeRepoHead rejects non-string sourceKey, activeSha, and updatedAt without coercion', () => {
  const baseHead = {
    packId: 'core-pack',
    sourceKey: 'core-source',
    activeSha: 'deadbeef1234',
    updatedAt: '2026-12-30T10:00:00Z',
  };

  const invalidValues = [
    Symbol('boom'),
    {
      toString() {
        return 'coerced-string';
      },
    },
    12345,
    null,
    true,
  ];

  for (const field of ['sourceKey', 'activeSha', 'updatedAt']) {
    for (const badValue of invalidValues) {
      assert.throws(
        () => normalizeRepoHead({ ...baseHead, [field]: badValue }),
        (err) =>
          err instanceof DriverError &&
          err.code === 'KB_INVALID_HEAD' &&
          err.statusCode === 500,
        `expected KB_INVALID_HEAD for ${field}=${typeof badValue}`
      );
    }
  }

  const normalized = normalizeRepoHead(baseHead);
  assert.equal(normalized.sourceKey, 'core-source');
  assert.equal(normalized.activeSha, 'deadbeef1234');
  assert.equal(normalized.updatedAt, '2026-12-30T10:00:00Z');
});
