import { assertValidSchema, validateSchema } from './schemas.mjs';

export { validateSchema };

const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

export class JsonlError extends Error {
  constructor(message, { code = 'KB_JSONL_ERROR', line = undefined, cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'JsonlError';
    this.code = code;
    if (line !== undefined) {
      this.line = line;
    }
  }
}

export function assertUtf8LfNoBom(input) {
  let text;
  if (typeof input === 'string') {
    text = input;
  } else if (input instanceof Uint8Array) {
    if (
      input.length >= 3 &&
      input[0] === 0xef &&
      input[1] === 0xbb &&
      input[2] === 0xbf
    ) {
      throw new JsonlError('UTF-8 BOM (0xEF 0xBB 0xBF) is prohibited', {
        code: 'KB_BOM_REJECTED',
      });
    }
    try {
      text = UTF8_DECODER.decode(input);
    } catch (err) {
      throw new JsonlError('Input contains invalid UTF-8 byte sequences', {
        code: 'KB_INVALID_UTF8',
        cause: err,
      });
    }
  } else {
    throw new JsonlError('Input must be a UTF-8 string, Buffer, or Uint8Array', {
      code: 'KB_INVALID_INPUT_TYPE',
    });
  }

  if (text.startsWith('\uFEFF')) {
    throw new JsonlError('UTF-8 BOM (U+FEFF) is prohibited', {
      code: 'KB_BOM_REJECTED',
    });
  }
  if (text.includes('\r\n')) {
    throw new JsonlError('CRLF (\\r\\n) line endings are prohibited; LF (\\n) required', {
      code: 'KB_CRLF_REJECTED',
    });
  }
  if (text.includes('\r')) {
    throw new JsonlError('Bare CR (\\r) characters are prohibited; LF (\\n) required', {
      code: 'KB_CR_REJECTED',
    });
  }

  return text;
}

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function assertNoPrototypeKeys(value, lineNo, pointer = '$') {
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertNoPrototypeKeys(value[i], lineNo, `${pointer}[${i}]`);
    }
    return;
  }
  if (isPlainObject(value)) {
    if (Object.prototype.hasOwnProperty.call(value, '__proto__')) {
      throw new JsonlError(`Prohibited '__proto__' property at ${pointer} on line ${lineNo}`, {
        code: 'KB_JSONL_PROTOTYPE_KEY',
        line: lineNo,
      });
    }
    for (const key of Object.keys(value)) {
      assertNoPrototypeKeys(value[key], lineNo, `${pointer}.${key}`);
    }
  }
}

function assertSerializableJsonValue(value, path = '$', line = undefined) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') {
    return;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new JsonlError(`Non-finite number at ${path} cannot be serialized to JSONL`, {
        code: 'KB_JSONL_NON_FINITE',
        line,
      });
    }
    return;
  }
  if (typeof value === 'bigint' || typeof value === 'function' || typeof value === 'symbol') {
    throw new JsonlError(`Unsupported value type '${typeof value}' at ${path}`, {
      code: 'KB_JSONL_UNSUPPORTED_TYPE',
      line,
    });
  }
  if (value === undefined) {
    throw new JsonlError(`Undefined value at ${path} cannot be serialized to strict JSONL`, {
      code: 'KB_JSONL_UNDEFINED',
      line,
    });
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertSerializableJsonValue(value[i], `${path}[${i}]`, line);
    }
    return;
  }
  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      assertSerializableJsonValue(v, `${path}.${k}`, line);
    }
  }
}

export function parseJsonl(input, options = {}) {
  const text = assertUtf8LfNoBom(input);
  if (text.length === 0) {
    return [];
  }

  const lines = text.split('\n');
  if (lines[lines.length - 1] === '') {
    lines.pop();
  }

  const allowNonObject = options.allowNonObject === true;
  const allowBlankLines = options.allowBlankLines === true;
  const allowLineWhitespace = options.allowLineWhitespace === true;

  const records = [];
  for (let idx = 0; idx < lines.length; idx += 1) {
    const lineNo = idx + 1;
    const rawLine = lines[idx];

    if (rawLine.length === 0) {
      if (allowBlankLines) continue;
      throw new JsonlError(`Blank line at line ${lineNo} is prohibited in strict JSONL`, {
        code: 'KB_JSONL_BLANK_LINE',
        line: lineNo,
      });
    }

    if (!allowLineWhitespace && rawLine.trim() !== rawLine) {
      throw new JsonlError(`Leading or trailing whitespace at line ${lineNo} is prohibited`, {
        code: 'KB_JSONL_WHITESPACE',
        line: lineNo,
      });
    }

    let parsed;
    try {
      parsed = JSON.parse(rawLine);
    } catch (err) {
      throw new JsonlError(`Invalid JSON at line ${lineNo}: ${err.message}`, {
        code: 'KB_JSONL_SYNTAX',
        line: lineNo,
        cause: err,
      });
    }

    assertNoPrototypeKeys(parsed, lineNo);

    if (!allowNonObject && !isPlainObject(parsed)) {
      throw new JsonlError(`Line ${lineNo} must be a JSON object`, {
        code: 'KB_JSONL_NON_OBJECT',
        line: lineNo,
      });
    }

    if (options.schema) {
      assertValidSchema(options.schema, parsed);
    }

    if (typeof options.validator === 'function') {
      options.validator(parsed, lineNo);
    }

    records.push(parsed);
  }

  return records;
}

export function serializeJsonl(records, options = {}) {
  if (!Array.isArray(records)) {
    throw new JsonlError('serializeJsonl expects an array of records', {
      code: 'KB_JSONL_INVALID_RECORDS',
    });
  }

  if (records.length === 0) {
    return '';
  }

  const allowNonObject = options.allowNonObject === true;
  const lines = [];

  for (let idx = 0; idx < records.length; idx += 1) {
    const lineNo = idx + 1;
    const record = records[idx];

    if (!allowNonObject && !isPlainObject(record)) {
      throw new JsonlError(`Record at index ${idx} must be a plain JSON object`, {
        code: 'KB_JSONL_NON_OBJECT',
        line: lineNo,
      });
    }

    assertSerializableJsonValue(record, '$', lineNo);

    if (options.schema) {
      assertValidSchema(options.schema, record);
    }

    if (typeof options.validator === 'function') {
      options.validator(record, lineNo);
    }

    const encoded = JSON.stringify(record);
    if (encoded.includes('\n') || encoded.includes('\r')) {
      throw new JsonlError(`Serialized record at line ${lineNo} contains raw line break`, {
        code: 'KB_JSONL_NEWLINE_IN_RECORD',
        line: lineNo,
      });
    }

    lines.push(encoded);
  }

  return `${lines.join('\n')}\n`;
}
