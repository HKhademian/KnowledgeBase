import { assertUtf8LfNoBom } from './jsonl.mjs';
import { assertValidSchema, validateSchema } from './schemas.mjs';

export { assertUtf8LfNoBom, validateSchema };

const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export class JsonError extends Error {
  constructor(message, { code = 'KB_JSON_ERROR', cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'JsonError';
    this.code = code;
  }
}

function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function assertNoPrototypeKeys(value, pointer = '$') {
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertNoPrototypeKeys(value[i], `${pointer}[${i}]`);
    }
    return;
  }
  if (typeof value === 'object' && value !== null) {
    for (const key of FORBIDDEN_PROTO_KEYS) {
      if (Object.prototype.hasOwnProperty.call(value, key)) {
        throw new JsonError(`Prohibited '${key}' property at ${pointer}`, {
          code: 'KB_JSON_PROTOTYPE_KEY',
        });
      }
    }
    for (const key of Object.keys(value)) {
      assertNoPrototypeKeys(value[key], `${pointer}.${key}`);
    }
  }
}

function assertSerializableJsonValue(value, path = '$') {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') {
    return;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new JsonError(`Non-finite number at ${path} cannot be serialized to JSON`, {
        code: 'KB_JSON_NON_FINITE',
      });
    }
    return;
  }
  if (typeof value === 'bigint' || typeof value === 'function' || typeof value === 'symbol') {
    throw new JsonError(`Unsupported value type '${typeof value}' at ${path}`, {
      code: 'KB_JSON_UNSUPPORTED_TYPE',
    });
  }
  if (value === undefined) {
    throw new JsonError(`Undefined value at ${path} cannot be serialized to strict JSON`, {
      code: 'KB_JSON_UNDEFINED',
    });
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertSerializableJsonValue(value[i], `${path}[${i}]`);
    }
    return;
  }
  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      assertSerializableJsonValue(v, `${path}.${k}`);
    }
  }
}

function assertMaxBytes(byteLength, maxBytes) {
  if (maxBytes === undefined) return;
  if (!Number.isInteger(maxBytes) || maxBytes < 0) {
    throw new JsonError('maxBytes must be a non-negative integer', {
      code: 'KB_JSON_INVALID_OPTION',
    });
  }
  if (byteLength > maxBytes) {
    throw new JsonError(
      `JSON object exceeds maximum size of ${maxBytes} UTF-8 bytes (got ${byteLength} bytes)`,
      { code: 'KB_JSON_TOO_LARGE' }
    );
  }
}

export function parseJsonObject(input, options = {}) {
  if (input instanceof Uint8Array && options.maxBytes !== undefined) {
    assertMaxBytes(input.byteLength, options.maxBytes);
  }

  let text;
  try {
    text = assertUtf8LfNoBom(input);
  } catch (err) {
    throw new JsonError(err.message, {
      code: err.code ?? 'KB_JSON_ENCODING',
      cause: err,
    });
  }

  const byteLength = Buffer.byteLength(text, 'utf8');
  assertMaxBytes(byteLength, options.maxBytes);

  if (text.trim().length === 0) {
    throw new JsonError('Expected a JSON object, but input is empty', {
      code: 'KB_JSON_EMPTY',
    });
  }

  let parsed;
  try {
    parsed = JSON.parse(text, (key, val) => {
      if (FORBIDDEN_PROTO_KEYS.has(key)) {
        throw new JsonError(`Prohibited '${key}' property in JSON object`, {
          code: 'KB_JSON_PROTOTYPE_KEY',
        });
      }
      return val;
    });
  } catch (err) {
    if (err instanceof JsonError) throw err;
    throw new JsonError(`Invalid JSON: ${err.message}`, {
      code: 'KB_JSON_SYNTAX',
      cause: err,
    });
  }

  if (!isPlainObject(parsed)) {
    throw new JsonError('Root value must be a JSON object', {
      code: 'KB_JSON_NON_OBJECT',
    });
  }

  assertNoPrototypeKeys(parsed);

  if (options.schema) {
    assertValidSchema(options.schema, parsed);
  }

  if (typeof options.validator === 'function') {
    options.validator(parsed);
  }

  return parsed;
}

export function serializeJsonObject(obj, options = {}) {
  if (!isPlainObject(obj)) {
    throw new JsonError('serializeJsonObject expects a plain JSON object', {
      code: 'KB_JSON_NON_OBJECT',
    });
  }

  assertNoPrototypeKeys(obj);
  assertSerializableJsonValue(obj, '$');

  if (options.schema) {
    assertValidSchema(options.schema, obj);
  }

  if (typeof options.validator === 'function') {
    options.validator(obj);
  }

  const encoded = `${JSON.stringify(obj, null, 2)}\n`;
  if (encoded.includes('\r')) {
    throw new JsonError('Serialized JSON object contains CR line break', {
      code: 'KB_JSON_CR_REJECTED',
    });
  }

  assertMaxBytes(Buffer.byteLength(encoded, 'utf8'), options.maxBytes);
  return encoded;
}
