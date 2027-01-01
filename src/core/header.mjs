import { LINE1_HEADER_MAX_BYTES } from './constants.mjs';
import { assertUtf8LfNoBom } from './jsonl.mjs';
import { assertValidSchema, validateSchema } from './schemas.mjs';

export { validateSchema };

export const HEADER_MAX_BYTES = 4096;
if (LINE1_HEADER_MAX_BYTES !== HEADER_MAX_BYTES) {
  throw new Error(
    `HEADER_MAX_BYTES (${HEADER_MAX_BYTES}) disagrees with LINE1_HEADER_MAX_BYTES (${LINE1_HEADER_MAX_BYTES})`
  );
}

export const HEADER_LINE_REGEX = /^<!-- kb: (\{.*\}) -->$/;

export class HeaderValidationError extends Error {
  constructor(message, { code = 'KB_HEADER_INVALID', errors = undefined, cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'HeaderValidationError';
    this.code = code;
    if (errors !== undefined) {
      this.errors = errors;
    }
  }
}

function classifyHeaderSchemaErrorCode(errors) {
  if (!Array.isArray(errors) || errors.length === 0) {
    return 'KB_HEADER_SCHEMA_INVALID';
  }
  const firstPath = String(errors[0]?.path ?? '');
  if (
    firstPath === '$.evidenceTier' ||
    firstPath.startsWith('$.evidenceTier.') ||
    firstPath.startsWith('$.evidenceTier[') ||
    firstPath === '/evidenceTier' ||
    firstPath.startsWith('/evidenceTier/')
  ) {
    return 'KB_EVIDENCE_TIER_INVALID';
  }
  if (
    firstPath === '$.provenance' ||
    firstPath.startsWith('$.provenance.') ||
    firstPath.startsWith('$.provenance[') ||
    firstPath === '/provenance' ||
    firstPath.startsWith('/provenance/')
  ) {
    return 'KB_PROVENANCE_SCHEMA_INVALID';
  }
  return 'KB_HEADER_SCHEMA_INVALID';
}

function assertPackPrefix(id, packId) {
  if (packId === undefined) return;
  if (typeof packId !== 'string' || packId.length === 0) {
    throw new HeaderValidationError('options.packId must be a non-empty string', {
      code: 'KB_HEADER_INVALID_PACK_ID',
    });
  }
  const requiredPrefix = `${packId}/`;
  if (!id.startsWith(requiredPrefix)) {
    throw new HeaderValidationError(
      `Header id '${id}' must start with pack namespace '${requiredPrefix}'`,
      { code: 'KB_HEADER_PACK_MISMATCH' }
    );
  }
}

export function parseLine1Header(markdownInput, options = {}) {
  let text;
  try {
    text = assertUtf8LfNoBom(markdownInput);
  } catch (err) {
    throw new HeaderValidationError(err.message, {
      code: err.code ?? 'KB_HEADER_ENCODING_INVALID',
      cause: err,
    });
  }

  const newlineIdx = text.indexOf('\n');
  const line1 = newlineIdx === -1 ? text : text.slice(0, newlineIdx);
  const bodyMd = newlineIdx === -1 ? '' : text.slice(newlineIdx + 1);

  const byteLength = Buffer.byteLength(line1, 'utf8');
  if (byteLength > HEADER_MAX_BYTES) {
    throw new HeaderValidationError(
      `Line-1 header exceeds maximum size of ${HEADER_MAX_BYTES} UTF-8 bytes (got ${byteLength} bytes)`,
      { code: 'KB_HEADER_TOO_LARGE' }
    );
  }

  const match = HEADER_LINE_REGEX.exec(line1);
  if (!match) {
    throw new HeaderValidationError(
      'Line 1 must match exact header comment format: <!-- kb: {...} -->',
      { code: 'KB_HEADER_MALFORMED' }
    );
  }

  const rawJson = match[1];
  if (rawJson.includes('-->')) {
    throw new HeaderValidationError(
      'Line-1 header JSON payload contains unescaped comment terminator (-->); escape as --\\u003e',
      { code: 'KB_HEADER_UNESCAPED_COMMENT_CLOSE' }
    );
  }

  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    throw new HeaderValidationError(`Line-1 header JSON syntax error: ${err.message}`, {
      code: 'KB_HEADER_INVALID_JSON',
      cause: err,
    });
  }

  try {
    assertValidSchema('header', parsed);
  } catch (err) {
    throw new HeaderValidationError(err.message, {
      code: classifyHeaderSchemaErrorCode(err.errors),
      errors: err.errors,
      cause: err,
    });
  }

  assertPackPrefix(parsed.id, options.packId);

  return {
    header: parsed,
    bodyMd,
    byteLength,
  };
}

export function serializeLine1Header(header, bodyMd = '', options = {}) {
  try {
    assertValidSchema('header', header);
  } catch (err) {
    throw new HeaderValidationError(err.message, {
      code: classifyHeaderSchemaErrorCode(err.errors),
      errors: err.errors,
      cause: err,
    });
  }

  assertPackPrefix(header.id, options.packId);

  if (typeof bodyMd !== 'string') {
    throw new HeaderValidationError('bodyMd must be a string', {
      code: 'KB_HEADER_INVALID_BODY',
    });
  }

  if (options.strictBody !== false) {
    try {
      assertUtf8LfNoBom(bodyMd);
    } catch (err) {
      throw new HeaderValidationError(`Invalid Markdown body: ${err.message}`, {
        code: err.code ?? 'KB_HEADER_BODY_ENCODING_INVALID',
        cause: err,
      });
    }
  }

  const escapedJson = JSON.stringify(header).replaceAll('-->', '--\\u003e');
  const line1 = `<!-- kb: ${escapedJson} -->`;

  const byteLength = Buffer.byteLength(line1, 'utf8');
  if (byteLength > HEADER_MAX_BYTES) {
    throw new HeaderValidationError(
      `Serialized line-1 header exceeds maximum size of ${HEADER_MAX_BYTES} UTF-8 bytes (got ${byteLength} bytes)`,
      { code: 'KB_HEADER_TOO_LARGE' }
    );
  }

  return bodyMd ? `${line1}\n${bodyMd}` : `${line1}\n`;
}

const PROHIBITED_META_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function assertNoProhibitedMetaKeys(value, pointer = '$') {
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertNoProhibitedMetaKeys(value[i], `${pointer}[${i}]`);
    }
    return;
  }
  if (value !== null && typeof value === 'object') {
    for (const key of Object.getOwnPropertyNames(value)) {
      if (PROHIBITED_META_KEYS.has(key)) {
        throw new HeaderValidationError(
          `Sidecar metadata contains prohibited key '${key}' at ${pointer}`,
          { code: 'KB_HEADER_PROTOTYPE_KEY' }
        );
      }
      assertNoProhibitedMetaKeys(value[key], `${pointer}.${key}`);
    }
  }
}

export function parseMetaSidecar(metaInput, options = {}) {
  let text;
  try {
    text = assertUtf8LfNoBom(metaInput);
  } catch (err) {
    throw new HeaderValidationError(err.message, {
      code: err.code ?? 'KB_HEADER_ENCODING_INVALID',
      cause: err,
    });
  }

  const byteLength = Buffer.byteLength(text, 'utf8');
  if (byteLength === 0 || text.trim().length === 0) {
    throw new HeaderValidationError('Sidecar .meta file must not be empty', {
      code: 'KB_HEADER_INVALID_JSON',
    });
  }
  if (byteLength > HEADER_MAX_BYTES) {
    throw new HeaderValidationError(
      `Sidecar .meta exceeds maximum size of ${HEADER_MAX_BYTES} UTF-8 bytes (got ${byteLength} bytes)`,
      { code: 'KB_HEADER_TOO_LARGE' }
    );
  }

  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    throw new HeaderValidationError(`Sidecar .meta JSON syntax error: ${err.message}`, {
      code: 'KB_HEADER_INVALID_JSON',
      cause: err,
    });
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new HeaderValidationError('Sidecar .meta payload must be a JSON object', {
      code: 'KB_HEADER_SCHEMA_INVALID',
    });
  }

  assertNoProhibitedMetaKeys(parsed);

  try {
    assertValidSchema('header', parsed);
  } catch (err) {
    throw new HeaderValidationError(err.message, {
      code: classifyHeaderSchemaErrorCode(err.errors),
      errors: err.errors,
      cause: err,
    });
  }

  assertPackPrefix(parsed.id, options.packId);

  return {
    header: parsed,
    byteLength,
  };
}

export function readEntryDocument(markdownInput, options = {}) {
  let mdText;
  try {
    mdText = assertUtf8LfNoBom(markdownInput);
  } catch (err) {
    throw new HeaderValidationError(err.message, {
      code: err.code ?? 'KB_HEADER_ENCODING_INVALID',
      cause: err,
    });
  }

  const newlineIdx = mdText.indexOf('\n');
  const line1 = newlineIdx === -1 ? mdText : mdText.slice(0, newlineIdx);
  const hasInlineHeader = HEADER_LINE_REGEX.test(line1);
  const hasMetaSidecar = options.metaInput !== undefined && options.metaInput !== null;
  const hasSummarySidecar = options.summaryInput !== undefined && options.summaryInput !== null;
  const label = options.relPath ?? 'entry';

  if (hasInlineHeader && hasMetaSidecar) {
    throw new HeaderValidationError(
      `Dual-carrier conflict on '${label}': both inline line-1 header and .meta sidecar are present`,
      { code: 'KB_SIDECAR_CONFLICT' }
    );
  }

  let summaryMd = null;
  if (hasSummarySidecar) {
    try {
      summaryMd = assertUtf8LfNoBom(options.summaryInput);
    } catch (err) {
      throw new HeaderValidationError(`Invalid .summary.md sidecar for '${label}': ${err.message}`, {
        code: err.code ?? 'KB_HEADER_ENCODING_INVALID',
        cause: err,
      });
    }
  }

  if (hasMetaSidecar) {
    const parsedMeta = parseMetaSidecar(options.metaInput, { packId: options.packId });
    const canonicalDoc = serializeLine1Header(parsedMeta.header, mdText, {
      packId: options.packId,
      strictBody: false,
    });
    return {
      header: parsedMeta.header,
      bodyMd: mdText,
      byteLength: parsedMeta.byteLength,
      headerBytes: 0,
      metaMode: 'sidecar',
      summaryMd,
      canonicalDoc,
    };
  }

  const parsedInline = parseLine1Header(mdText, { packId: options.packId });
  const headerBytes = Buffer.byteLength(line1, 'utf8') + (newlineIdx === -1 ? 0 : 1);
  const canonicalDoc = serializeLine1Header(parsedInline.header, parsedInline.bodyMd, {
    packId: options.packId,
    strictBody: false,
  });
  return {
    header: parsedInline.header,
    bodyMd: parsedInline.bodyMd,
    byteLength: parsedInline.byteLength,
    headerBytes,
    metaMode: 'inline',
    summaryMd,
    canonicalDoc,
  };
}
