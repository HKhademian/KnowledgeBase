import crypto from 'node:crypto';
import { normalizeTrust } from './trust.mjs';

export const CURSOR_VERSION = 1;

export class CursorError extends Error {
  constructor(message, { code = 'KB_INVALID_TOOL_ARGS' } = {}) {
    super(message);
    this.name = 'CursorError';
    this.code = code;
  }
}

function stableStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableStringify(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  const parts = [];
  for (const key of keys) {
    if (value[key] === undefined) continue;
    parts.push(`${JSON.stringify(key)}:${stableStringify(value[key])}`);
  }
  return `{${parts.join(',')}}`;
}

export function computeIndexRevision(revisionPairs = []) {
  void normalizeTrust;
  const pairs = Array.isArray(revisionPairs)
    ? revisionPairs.map((pair) => {
        if (Array.isArray(pair)) return [String(pair[0] ?? ''), String(pair[1] ?? '')];
        return [String(pair?.packId ?? ''), String(pair?.activeSha ?? '')];
      })
    : [];
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  return pairs.map(([packId, activeSha]) => `${packId}:${activeSha}`).join('\n');
}

export function computeQueryHash(normalizedQuery, indexRevision = '') {
  const canonical = `${stableStringify(normalizedQuery ?? {})}\n${indexRevision}`;
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('base64url');
}

export function encodeCursor({ q, after }) {
  if (typeof q !== 'string' || q.length === 0) {
    throw new CursorError('Cursor query binding is required', { code: 'KB_INVALID_TOOL_ARGS' });
  }
  if (!after || typeof after !== 'object' || after.id === undefined || after.k === undefined) {
    throw new CursorError('Cursor position requires k and id', { code: 'KB_INVALID_TOOL_ARGS' });
  }
  const payload = { v: CURSOR_VERSION, q, after: { k: after.k, id: after.id } };
  return Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
}

export function decodeCursor(rawCursor) {
  if (typeof rawCursor !== 'string' || rawCursor.length === 0 || !/^[A-Za-z0-9_-]+$/.test(rawCursor)) {
    throw new CursorError('Cursor is malformed', { code: 'KB_INVALID_TOOL_ARGS' });
  }
  let parsed;
  try {
    const json = Buffer.from(rawCursor, 'base64url').toString('utf8');
    parsed = JSON.parse(json);
  } catch {
    throw new CursorError('Cursor is malformed', { code: 'KB_INVALID_TOOL_ARGS' });
  }
  if (
    !parsed ||
    typeof parsed !== 'object' ||
    Array.isArray(parsed) ||
    parsed.v !== CURSOR_VERSION ||
    typeof parsed.q !== 'string' ||
    parsed.q.length === 0 ||
    !parsed.after ||
    typeof parsed.after !== 'object' ||
    parsed.after.id === undefined ||
    parsed.after.k === undefined
  ) {
    throw new CursorError('Cursor is malformed', { code: 'KB_INVALID_TOOL_ARGS' });
  }
  return parsed;
}

export function cursorMatchesBinding(decoded, expectedQueryHash) {
  if (!decoded || decoded.q !== expectedQueryHash) {
    throw new CursorError('Cursor is stale for the current query or index revision', {
      code: 'KB_CURSOR_STALE',
    });
  }
  return true;
}
