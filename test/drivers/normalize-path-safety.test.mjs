import test from 'node:test';
import assert from 'node:assert/strict';

import { DriverError, assertSafeRelativePosixPath } from '../../src/drivers/normalize.mjs';

test('PA-059: assertSafeRelativePosixPath rejects NTFS reserved device names and trailing dots or spaces per segment', () => {
  const rejected = [
    'CON.md',
    'nul.txt',
    'aux/run.md',
    'COM1.jsonl',
    'lpt9.md',
    'foo./x.md',
    'x.md.',
    'x.md ',
    'dir /file.md',
    'CONIN$',
    'CONOUT$',
    'conin$.md',
    'CONOUT$.txt.log',
    'CONIN$..md',
    'nested/CONOUT$/guide.md',
  ];

  for (const relPath of rejected) {
    assert.throws(
      () => assertSafeRelativePosixPath(relPath, 'entry path'),
      (err) =>
        err instanceof DriverError &&
        err.code === 'KB_PATH_CONTAINMENT_VIOLATION' &&
        err.statusCode === 400,
      `expected rejection for ${JSON.stringify(relPath)}`
    );
  }
});

test('PA-059: assertSafeRelativePosixPath accepts non-reserved lookalike names', () => {
  const accepted = [
    'com10',
    'console',
    'x.con.md',
    'coninput',
    'conoutline',
    'guides/com10.md',
    'guides/console.md',
    'guides/coninput.md',
    'guides/conoutline.md',
  ];

  for (const relPath of accepted) {
    assert.equal(assertSafeRelativePosixPath(relPath, 'entry path'), relPath);
  }
});
