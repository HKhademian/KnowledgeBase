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
