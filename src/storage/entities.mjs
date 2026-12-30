import { TRUST_NAMES } from '../core/schemas.mjs';
import { StorageError, isPlainObject } from './contract.mjs';

export { isPlainObject };

export const MAX_FIELD_NAME_LENGTH = 22;

export const SQL_RESERVED_WORDS = Object.freeze(
  new Set([
    'ADD',
    'ALL',
    'ALTER',
    'AND',
    'ANY',
    'AS',
    'ASC',
    'AUTHORIZATION',
    'BEGIN',
    'BETWEEN',
    'BINARY',
    'BOTH',
    'BY',
    'CASE',
    'CAST',
    'CHECK',
    'COLLATE',
    'COLUMN',
    'COMMIT',
    'CONSTRAINT',
    'CREATE',
    'CROSS',
    'CURRENT',
    'CURRENT_DATE',
    'CURRENT_TIME',
    'CURRENT_TIMESTAMP',
    'CURRENT_USER',
    'CURSOR',
    'DATABASE',
    'DATE',
    'DECIMAL',
    'DECLARE',
    'DEFAULT',
    'DELETE',
    'DESC',
    'DISTINCT',
    'DO',
    'DROP',
    'ELSE',
    'END',
    'ESCAPE',
    'EXCEPT',
    'EXEC',
    'EXECUTE',
    'EXISTS',
    'EXTERNAL',
    'EXTRACT',
    'FALSE',
    'FETCH',
    'FILTER',
    'FLOAT',
    'FOR',
    'FOREIGN',
    'FROM',
    'FULL',
    'FUNCTION',
    'GRANT',
    'GROUP',
    'HAVING',
    'IF',
    'IN',
    'INDEX',
    'INNER',
    'INSERT',
    'INT',
    'INTEGER',
    'INTERSECT',
    'INTERVAL',
    'INTO',
    'IS',
    'JOIN',
    'KEY',
    'LATERAL',
    'LEADING',
    'LEFT',
    'LIKE',
    'LIMIT',
    'LOCALTIME',
    'LOCALTIMESTAMP',
    'LOOP',
    'MERGE',
    'NATURAL',
    'NOT',
    'NULL',
    'NUMERIC',
    'OFFSET',
    'ON',
    'ONLY',
    'OPEN',
    'OPTION',
    'OR',
    'ORDER',
    'OUTER',
    'OVER',
    'PARTITION',
    'PRECISION',
    'PRIMARY',
    'PROCEDURE',
    'PUBLIC',
    'RANGE',
    'READS',
    'REAL',
    'RECURSIVE',
    'REFERENCES',
    'RELEASE',
    'RETURN',
    'RETURNING',
    'RETURNS',
    'REVOKE',
    'RIGHT',
    'ROLLBACK',
    'ROW',
    'ROWS',
    'SCHEMA',
    'SELECT',
    'SESSION_USER',
    'SET',
    'SMALLINT',
    'SOME',
    'SYMMETRIC',
    'SYSTEM_USER',
    'TABLE',
    'TABLESAMPLE',
    'THEN',
    'TIME',
    'TIMESTAMP',
    'TO',
    'TRAILING',
    'TRANSACTION',
    'TRIGGER',
    'TRUE',
    'TRUNCATE',
    'UNION',
    'UNIQUE',
    'UNKNOWN',
    'UPDATE',
    'USER',
    'USING',
    'VALUE',
    'VALUES',
    'VARCHAR',
    'VARYING',
    'VIEW',
    'WHEN',
    'WHENEVER',
    'WHERE',
    'WHILE',
    'WINDOW',
    'WITH',
  ])
);

const PORTABLE_IDENTIFIER_RE = /^[A-Za-z][A-Za-z0-9_]*$/;
const ULID_RE = /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/;
const ISO_DATETIME_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(Z|([+-])(\d{2}):(\d{2}))$/;
const BUCKET_DAY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

export const CANONICAL_ENTITIES = Object.freeze({
  RepoHead: Object.freeze({
    name: 'RepoHead',
    primaryKey: Object.freeze(['sourceKey']),
    fields: Object.freeze(['sourceKey', 'activeSha', 'trust', 'packJson', 'updatedAt', 'etag']),
  }),
  KbEntryRow: Object.freeze({
    name: 'KbEntryRow',
    primaryKey: Object.freeze(['sourceKey', 'commitSha', 'entryId']),
    fields: Object.freeze(['sourceKey', 'commitSha', 'entryId', 'payloadJson']),
  }),
  RepoEdgeRow: Object.freeze({
    name: 'RepoEdgeRow',
    primaryKey: Object.freeze(['sourceKey', 'commitSha', 'childUri']),
    fields: Object.freeze(['sourceKey', 'commitSha', 'childUri', 'declaredTrust']),
  }),
  UserSubRow: Object.freeze({
    name: 'UserSubRow',
    primaryKey: Object.freeze(['principalId', 'sourceId']),
    fields: Object.freeze(['principalId', 'sourceId', 'enabled', 'pinnedRef', 'updatedAt']),
  }),
  RegPolicyRow: Object.freeze({
    name: 'RegPolicyRow',
    primaryKey: Object.freeze(['scopeKey']),
    fields: Object.freeze(['scopeKey', 'version', 'policyJson', 'updatedAt']),
  }),
  ReceiptRow: Object.freeze({
    name: 'ReceiptRow',
    primaryKey: Object.freeze(['receiptId']),
    fields: Object.freeze(['receiptId', 'scopeKey', 'createdAt', 'payloadJson']),
  }),
  LeaseRow: Object.freeze({
    name: 'LeaseRow',
    primaryKey: Object.freeze(['leaseKey']),
    fields: Object.freeze(['leaseKey', 'holderId', 'fencingToken', 'expiresAt']),
  }),
  ScheduleRow: Object.freeze({
    name: 'ScheduleRow',
    primaryKey: Object.freeze(['scheduleId']),
    fields: Object.freeze(['scheduleId', 'nextRunAt', 'claimedBy', 'fencingToken', 'payloadJson']),
  }),
  QuotaRow: Object.freeze({
    name: 'QuotaRow',
    primaryKey: Object.freeze(['principalId', 'bucketDay']),
    fields: Object.freeze(['principalId', 'bucketDay', 'usedCount', 'limitCount']),
  }),
});

export function isSqlReservedWord(word) {
  if (typeof word !== 'string') return false;
  const normalized = word.trim().toUpperCase();
  if (normalized.length === 0) return false;
  return SQL_RESERVED_WORDS.has(normalized);
}

export function isUlid(value) {
  return typeof value === 'string' && ULID_RE.test(value);
}

function isNonEmptySafeString(value, maxLen = 2048) {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    value.length <= maxLen &&
    !value.includes('\0')
  );
}

export function isValidIsoDateTime(value) {
  if (typeof value !== 'string') return false;
  const match = ISO_DATETIME_RE.exec(value);
  if (!match) return false;

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);

  if (month < 1 || month > 12) return false;
  if (day < 1 || day > 31) return false;
  if (hour < 0 || hour > 23) return false;
  if (minute < 0 || minute > 59) return false;
  if (second < 0 || second > 59) return false;

  if (match[7] !== 'Z') {
    const offsetHour = Number(match[9]);
    const offsetMinute = Number(match[10]);
    if (offsetHour < 0 || offsetHour > 23 || offsetMinute < 0 || offsetMinute > 59) {
      return false;
    }
  }

  const checkDate = new Date(0);
  checkDate.setUTCFullYear(year, month - 1, day);
  checkDate.setUTCHours(hour, minute, second, 0);
  if (
    Number.isNaN(checkDate.getTime()) ||
    checkDate.getUTCFullYear() !== year ||
    checkDate.getUTCMonth() !== month - 1 ||
    checkDate.getUTCDate() !== day ||
    checkDate.getUTCHours() !== hour ||
    checkDate.getUTCMinutes() !== minute ||
    checkDate.getUTCSeconds() !== second
  ) {
    return false;
  }

  return !Number.isNaN(Date.parse(value));
}

export function isValidBucketDay(value) {
  if (typeof value !== 'string') return false;
  const match = BUCKET_DAY_RE.exec(value);
  if (!match) return false;

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;

  const checkDate = new Date(0);
  checkDate.setUTCFullYear(year, month - 1, day);
  checkDate.setUTCHours(0, 0, 0, 0);
  return (
    !Number.isNaN(checkDate.getTime()) &&
    checkDate.getUTCFullYear() === year &&
    checkDate.getUTCMonth() === month - 1 &&
    checkDate.getUTCDate() === day
  );
}

export function hasForbiddenJsonValue(value, seen = new Set()) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') {
    return false;
  }
  if (typeof value === 'number') {
    return !Number.isFinite(value);
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      return true;
    }
    if (
      Object.getOwnPropertySymbols(value).length > 0 ||
      Object.keys(value).length !== value.length
    ) {
      return true;
    }
    seen.add(value);
    try {
      for (let i = 0; i < value.length; i += 1) {
        if (
          !Object.prototype.hasOwnProperty.call(value, i) ||
          hasForbiddenJsonValue(value[i], seen)
        ) {
          return true;
        }
      }
      return false;
    } finally {
      seen.delete(value);
    }
  }
  if (isPlainObject(value)) {
    if (seen.has(value)) {
      return true;
    }
    if (
      Object.prototype.hasOwnProperty.call(value, '__proto__') ||
      Object.getOwnPropertySymbols(value).length > 0
    ) {
      return true;
    }
    seen.add(value);
    try {
      for (const k of Object.keys(value)) {
        const propVal = value[k];
        if (propVal === undefined || hasForbiddenJsonValue(propVal, seen)) {
          return true;
        }
      }
      return false;
    } finally {
      seen.delete(value);
    }
  }
  return true;
}

export function cloneValidatedJsonValue(value, label = 'JSON value') {
  if (hasForbiddenJsonValue(value)) {
    throw new StorageError(`${label} must contain only valid plain JSON values`, {
      code: 'KB_VALIDATION_ERROR',
      statusCode: 400,
    });
  }
  try {
    return structuredClone(value);
  } catch (err) {
    throw new StorageError(`${label} contains non-cloneable value`, {
      code: 'KB_VALIDATION_ERROR',
      statusCode: 400,
      cause: err,
    });
  }
}

export function normalizeJsonObject(value, label, { allowJsonString = true } = {}) {
  if (allowJsonString && typeof value === 'string') {
    let parsed;
    try {
      parsed = JSON.parse(value);
    } catch (err) {
      throw new StorageError(`${label} must be valid JSON when passed as a string`, {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
        cause: err,
      });
    }
    if (!isPlainObject(parsed)) {
      throw new StorageError(`${label} JSON string must decode to a plain object`, {
        code: 'KB_VALIDATION_ERROR',
        statusCode: 400,
      });
    }
    return cloneValidatedJsonValue(parsed, label);
  }
  if (!isPlainObject(value)) {
    throw new StorageError(`${label} must be a plain object`, {
      code: 'KB_VALIDATION_ERROR',
      statusCode: 400,
    });
  }
  return cloneValidatedJsonValue(value, label);
}

function parseJsonObjectField(value, fieldPath, errors) {
  if (typeof value === 'string') {
    try {
      const parsed = JSON.parse(value);
      if (!isPlainObject(parsed) || hasForbiddenJsonValue(parsed)) {
        errors.push({ path: fieldPath, message: 'must encode a valid JSON object' });
        return null;
      }
      return parsed;
    } catch {
      errors.push({ path: fieldPath, message: 'must be valid JSON when passed as a string' });
      return null;
    }
  }
  if (isPlainObject(value) && !hasForbiddenJsonValue(value)) {
    return value;
  }
  errors.push({ path: fieldPath, message: 'must be a plain JSON object or JSON object string' });
  return null;
}

function extractEntityEntries(entities) {
  if (entities instanceof Map) {
    return [...entities.entries()];
  }
  if (isPlainObject(entities)) {
    return Object.entries(entities);
  }
  throw new StorageError('Entities map must be a plain object or Map', {
    code: 'KB_INVALID_ENTITY_MAP',
    statusCode: 400,
  });
}

export function assertEntityFieldPortability(entities = CANONICAL_ENTITIES) {
  const entries = extractEntityEntries(entities);
  if (entries.length === 0) {
    throw new StorageError('Entities map must define at least one entity', {
      code: 'KB_INVALID_ENTITY_MAP',
      statusCode: 400,
    });
  }

  for (const [entityName, rawDef] of entries) {
    if (typeof entityName !== 'string' || !PORTABLE_IDENTIFIER_RE.test(entityName)) {
      throw new StorageError(`Invalid entity identifier: ${String(entityName)}`, {
        code: 'KB_INVALID_ENTITY_NAME',
        statusCode: 400,
      });
    }
    if (entityName.length > MAX_FIELD_NAME_LENGTH) {
      throw new StorageError(
        `Entity name '${entityName}' exceeds ${MAX_FIELD_NAME_LENGTH} characters (${entityName.length})`,
        {
          code: 'KB_ENTITY_NAME_TOO_LONG',
          statusCode: 400,
        }
      );
    }
    if (isSqlReservedWord(entityName)) {
      throw new StorageError(`Entity name '${entityName}' is a reserved SQL keyword`, {
        code: 'KB_RESERVED_SQL_WORD',
        statusCode: 400,
      });
    }

    const fields = Array.isArray(rawDef)
      ? rawDef
      : isPlainObject(rawDef) && Array.isArray(rawDef.fields)
        ? rawDef.fields
        : null;

    if (!fields || fields.length === 0) {
      throw new StorageError(`Entity '${entityName}' must declare a non-empty fields array`, {
        code: 'KB_INVALID_ENTITY_FIELDS',
        statusCode: 400,
      });
    }

    const seenLower = new Set();
    for (const field of fields) {
      if (typeof field !== 'string' || field.length === 0) {
        throw new StorageError(`Entity '${entityName}' contains a non-string or empty field name`, {
          code: 'KB_INVALID_ENTITY_FIELD',
          statusCode: 400,
        });
      }
      if (field.length > MAX_FIELD_NAME_LENGTH) {
        throw new StorageError(
          `Field '${entityName}.${field}' exceeds ${MAX_FIELD_NAME_LENGTH} characters (${field.length})`,
          {
            code: 'KB_FIELD_NAME_TOO_LONG',
            statusCode: 400,
          }
        );
      }
      if (!PORTABLE_IDENTIFIER_RE.test(field)) {
        throw new StorageError(
          `Field '${entityName}.${field}' must match portable identifier pattern ${PORTABLE_IDENTIFIER_RE}`,
          {
            code: 'KB_INVALID_ENTITY_FIELD',
            statusCode: 400,
          }
        );
      }
      if (isSqlReservedWord(field)) {
        throw new StorageError(
          `Field '${entityName}.${field}' is a reserved SQL keyword`,
          {
            code: 'KB_RESERVED_SQL_WORD',
            statusCode: 400,
          }
        );
      }
      const lower = field.toLowerCase();
      if (seenLower.has(lower)) {
        throw new StorageError(
          `Entity '${entityName}' contains case-colliding duplicate field '${field}'`,
          {
            code: 'KB_DUPLICATE_ENTITY_FIELD',
            statusCode: 400,
          }
        );
      }
      seenLower.add(lower);
    }
  }

  return true;
}

export function validateEntityRow(entityName, row) {
  if (
    typeof entityName !== 'string' ||
    !Object.prototype.hasOwnProperty.call(CANONICAL_ENTITIES, entityName)
  ) {
    return {
      ok: false,
      errors: [{ path: '$', message: `unknown canonical entity: ${String(entityName)}` }],
    };
  }

  if (!isPlainObject(row)) {
    return {
      ok: false,
      errors: [{ path: '$', message: 'entity row must be a plain object' }],
    };
  }

  if (Object.getOwnPropertySymbols(row).length > 0) {
    return {
      ok: false,
      errors: [{ path: '$', message: 'symbol properties are not allowed' }],
    };
  }

  const def = CANONICAL_ENTITIES[entityName];
  const allowedFields = new Set(def.fields);
  const errors = [];

  for (const field of def.fields) {
    if (!Object.prototype.hasOwnProperty.call(row, field) || row[field] === undefined) {
      errors.push({ path: `$.${field}`, message: 'is required' });
    }
  }

  for (const key of Object.keys(row)) {
    if (!allowedFields.has(key)) {
      errors.push({ path: `$.${key}`, message: 'additional property is not allowed' });
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  switch (entityName) {
    case 'RepoHead': {
      if (!isNonEmptySafeString(row.sourceKey, 512)) {
        errors.push({ path: '$.sourceKey', message: 'must be a non-empty safe string' });
      }
      if (!isNonEmptySafeString(row.activeSha, 256)) {
        errors.push({ path: '$.activeSha', message: 'must be a non-empty safe string' });
      }
      if (!TRUST_NAMES.includes(row.trust)) {
        errors.push({ path: '$.trust', message: `must be one of: ${TRUST_NAMES.join(', ')}` });
      }
      parseJsonObjectField(row.packJson, '$.packJson', errors);
      if (!isValidIsoDateTime(row.updatedAt)) {
        errors.push({ path: '$.updatedAt', message: 'must be a valid ISO-8601 date-time' });
      }
      if (!isNonEmptySafeString(row.etag, 256)) {
        errors.push({ path: '$.etag', message: 'must be a non-empty safe string' });
      }
      break;
    }

    case 'KbEntryRow': {
      if (!isNonEmptySafeString(row.sourceKey, 512)) {
        errors.push({ path: '$.sourceKey', message: 'must be a non-empty safe string' });
      }
      if (!isNonEmptySafeString(row.commitSha, 256)) {
        errors.push({ path: '$.commitSha', message: 'must be a non-empty safe string' });
      }
      if (!isNonEmptySafeString(row.entryId, 256)) {
        errors.push({ path: '$.entryId', message: 'must be a non-empty safe string' });
      }
      const payload = parseJsonObjectField(row.payloadJson, '$.payloadJson', errors);
      if (payload) {
        const payloadKeys = Object.keys(payload);
        for (const k of payloadKeys) {
          if (k !== 'meta' && k !== 'bodyMd' && k !== 'tombstoned') {
            errors.push({
              path: `$.payloadJson.${k}`,
              message: 'additional property is not allowed in KbEntryRow payloadJson',
            });
          }
        }
        if (!isPlainObject(payload.meta)) {
          errors.push({ path: '$.payloadJson.meta', message: 'must be a plain object' });
        }
        if (typeof payload.bodyMd !== 'string') {
          errors.push({ path: '$.payloadJson.bodyMd', message: 'must be a string' });
        }
        if (typeof payload.tombstoned !== 'boolean') {
          errors.push({ path: '$.payloadJson.tombstoned', message: 'must be a boolean' });
        }
      }
      break;
    }

    case 'RepoEdgeRow': {
      if (!isNonEmptySafeString(row.sourceKey, 512)) {
        errors.push({ path: '$.sourceKey', message: 'must be a non-empty safe string' });
      }
      if (!isNonEmptySafeString(row.commitSha, 256)) {
        errors.push({ path: '$.commitSha', message: 'must be a non-empty safe string' });
      }
      if (!isNonEmptySafeString(row.childUri, 2048)) {
        errors.push({ path: '$.childUri', message: 'must be a non-empty safe URI string' });
      }
      if (!TRUST_NAMES.includes(row.declaredTrust)) {
        errors.push({
          path: '$.declaredTrust',
          message: `must be one of: ${TRUST_NAMES.join(', ')}`,
        });
      }
      break;
    }

    case 'UserSubRow': {
      if (!isNonEmptySafeString(row.principalId, 256)) {
        errors.push({ path: '$.principalId', message: 'must be a non-empty safe string' });
      }
      if (!isNonEmptySafeString(row.sourceId, 256)) {
        errors.push({ path: '$.sourceId', message: 'must be a non-empty safe string' });
      }
      if (typeof row.enabled !== 'boolean') {
        errors.push({ path: '$.enabled', message: 'must be a boolean' });
      }
      if (row.pinnedRef !== null && !isNonEmptySafeString(row.pinnedRef, 256)) {
        errors.push({ path: '$.pinnedRef', message: 'must be null or a non-empty safe string' });
      }
      if (!isValidIsoDateTime(row.updatedAt)) {
        errors.push({ path: '$.updatedAt', message: 'must be a valid ISO-8601 date-time' });
      }
      break;
    }

    case 'RegPolicyRow': {
      if (!isNonEmptySafeString(row.scopeKey, 512)) {
        errors.push({ path: '$.scopeKey', message: 'must be a non-empty safe string' });
      }
      if (!Number.isSafeInteger(row.version) || row.version < 1) {
        errors.push({ path: '$.version', message: 'must be a positive integer >= 1' });
      }
      parseJsonObjectField(row.policyJson, '$.policyJson', errors);
      if (!isValidIsoDateTime(row.updatedAt)) {
        errors.push({ path: '$.updatedAt', message: 'must be a valid ISO-8601 date-time' });
      }
      break;
    }

    case 'ReceiptRow': {
      if (!isUlid(row.receiptId)) {
        errors.push({ path: '$.receiptId', message: 'must be a canonical 26-char Crockford ULID' });
      }
      if (!isNonEmptySafeString(row.scopeKey, 512)) {
        errors.push({ path: '$.scopeKey', message: 'must be a non-empty safe string' });
      }
      if (!isValidIsoDateTime(row.createdAt)) {
        errors.push({ path: '$.createdAt', message: 'must be a valid ISO-8601 date-time' });
      }
      parseJsonObjectField(row.payloadJson, '$.payloadJson', errors);
      break;
    }

    case 'LeaseRow': {
      if (!isNonEmptySafeString(row.leaseKey, 512)) {
        errors.push({ path: '$.leaseKey', message: 'must be a non-empty safe string' });
      }
      if (!isNonEmptySafeString(row.holderId, 256)) {
        errors.push({ path: '$.holderId', message: 'must be a non-empty safe string' });
      }
      if (!Number.isSafeInteger(row.fencingToken) || row.fencingToken < 1) {
        errors.push({ path: '$.fencingToken', message: 'must be a positive safe integer >= 1' });
      }
      if (!isValidIsoDateTime(row.expiresAt)) {
        errors.push({ path: '$.expiresAt', message: 'must be a valid ISO-8601 date-time' });
      }
      break;
    }

    case 'ScheduleRow': {
      if (!isNonEmptySafeString(row.scheduleId, 256)) {
        errors.push({ path: '$.scheduleId', message: 'must be a non-empty safe string' });
      }
      if (!isValidIsoDateTime(row.nextRunAt)) {
        errors.push({ path: '$.nextRunAt', message: 'must be a valid ISO-8601 date-time' });
      }
      if (row.claimedBy !== null && !isNonEmptySafeString(row.claimedBy, 256)) {
        errors.push({ path: '$.claimedBy', message: 'must be null or a non-empty safe string' });
      }
      if (
        row.fencingToken !== null &&
        (!Number.isSafeInteger(row.fencingToken) || row.fencingToken < 0)
      ) {
        errors.push({
          path: '$.fencingToken',
          message: 'must be null or a non-negative safe integer',
        });
      }
      parseJsonObjectField(row.payloadJson, '$.payloadJson', errors);
      break;
    }

    case 'QuotaRow': {
      if (!isNonEmptySafeString(row.principalId, 256)) {
        errors.push({ path: '$.principalId', message: 'must be a non-empty safe string' });
      }
      if (!isValidBucketDay(row.bucketDay)) {
        errors.push({ path: '$.bucketDay', message: 'must be a valid YYYY-MM-DD calendar day' });
      }
      if (!Number.isSafeInteger(row.usedCount) || row.usedCount < 0) {
        errors.push({ path: '$.usedCount', message: 'must be a non-negative safe integer' });
      }
      if (!Number.isSafeInteger(row.limitCount) || row.limitCount < 0) {
        errors.push({ path: '$.limitCount', message: 'must be a non-negative safe integer' });
      }
      break;
    }

    default:
      errors.push({ path: '$', message: `unsupported entity: ${entityName}` });
      break;
  }

  return {
    ok: errors.length === 0,
    errors,
  };
}

export function assertValidEntityRow(entityName, row) {
  const result = validateEntityRow(entityName, row);
  if (!result.ok) {
    const summary = result.errors.map((e) => `${e.path} ${e.message}`).join('; ');
    throw new StorageError(`Entity '${entityName}' validation failed: ${summary}`, {
      code: 'KB_VALIDATION_ERROR',
      statusCode: 400,
      details: { entityName, errors: result.errors },
    });
  }
  return row;
}

// Verify canonical entity definitions at module load time (fail-closed)
assertEntityFieldPortability(CANONICAL_ENTITIES);
