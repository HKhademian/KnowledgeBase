import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  JsonError,
  parseJsonObject,
  serializeJsonObject,
} from '../../src/core/json.mjs';

describe('src/core/json.mjs strict single-object JSON helpers', () => {
  it('serializes pretty-printed 2-space LF JSON and accepts both pretty and compact objects on read', () => {
    const sample = {
      schemaVersion: 1,
      packId: 'demo',
      title: 'Demo Pack',
      version: '1.0.0',
      trust: 'local',
      entryCount: 0,
      updatedAt: '2027-01-01T00:00:00Z',
    };

    const serialized = serializeJsonObject(sample, { schema: 'pack' });
    assert.equal(serialized, `${JSON.stringify(sample, null, 2)}\n`);
    assert.equal(serialized.includes('\r'), false);
    assert.equal(serialized.endsWith('\n'), true);

    assert.deepEqual(parseJsonObject(serialized, { schema: 'pack' }), sample);
    assert.deepEqual(parseJsonObject(`${JSON.stringify(sample)}\n`, { schema: 'pack' }), sample);
    assert.deepEqual(parseJsonObject(Buffer.from(serialized, 'utf8'), { schema: 'pack' }), sample);
  });

  it('rejects non-objects, trailing garbage, empty input, and malformed syntax', () => {
    for (const bad of ['', '   \n', '[]\n', '"hi"\n', '42\n', 'true\n', 'null\n', '{}{}\n', '{"a":1}\n{"b":2}\n', '{bad}\n']) {
      assert.throws(() => parseJsonObject(bad), (err) => err instanceof JsonError);
    }
    for (const bad of [[], null, 'str', 123, true, undefined]) {
      assert.throws(() => serializeJsonObject(bad), (err) => err instanceof JsonError);
    }
  });

  it('rejects BOM, CRLF, bare CR, invalid UTF-8, prototype-pollution keys, non-finite numbers, and oversize payloads', () => {
    assert.throws(() => parseJsonObject('\uFEFF{"a":1}\n'), (err) => err instanceof JsonError && err.code === 'KB_BOM_REJECTED');
    assert.throws(
      () => parseJsonObject(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('{"a":1}\n')])),
      (err) => err instanceof JsonError && err.code === 'KB_BOM_REJECTED'
    );
    assert.throws(() => parseJsonObject('{"a":1}\r\n'), (err) => err instanceof JsonError && err.code === 'KB_CRLF_REJECTED');
    assert.throws(() => parseJsonObject('{"a":1}\r'), (err) => err instanceof JsonError && err.code === 'KB_CR_REJECTED');
    assert.throws(() => parseJsonObject(Uint8Array.from([0xff, 0xfe])), (err) => err instanceof JsonError && err.code === 'KB_INVALID_UTF8');

    for (const key of ['__proto__', 'constructor', 'prototype']) {
      assert.throws(
        () => parseJsonObject(`{"nested":{"${key}":{"polluted":true}}}`),
        (err) => err instanceof JsonError && err.code === 'KB_JSON_PROTOTYPE_KEY'
      );
      const poisoned = Object.defineProperty({}, key, { value: { polluted: true }, enumerable: true });
      assert.throws(
        () => serializeJsonObject(poisoned),
        (err) => err instanceof JsonError && err.code === 'KB_JSON_PROTOTYPE_KEY'
      );
    }

    assert.throws(() => serializeJsonObject({ n: Number.NaN }), (err) => err instanceof JsonError && err.code === 'KB_JSON_NON_FINITE');
    assert.throws(() => serializeJsonObject({ n: Number.POSITIVE_INFINITY }), (err) => err instanceof JsonError && err.code === 'KB_JSON_NON_FINITE');
    assert.throws(() => serializeJsonObject({ u: undefined }), (err) => err instanceof JsonError && err.code === 'KB_JSON_UNDEFINED');

    assert.throws(
      () => parseJsonObject('{"a":"1234567890"}', { maxBytes: 10 }),
      (err) => err instanceof JsonError && err.code === 'KB_JSON_TOO_LARGE'
    );
    assert.throws(
      () => serializeJsonObject({ a: '1234567890' }, { maxBytes: 10 }),
      (err) => err instanceof JsonError && err.code === 'KB_JSON_TOO_LARGE'
    );
  });
});
