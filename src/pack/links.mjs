import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import { HEADER_LINE_REGEX, parseLine1Header } from '../core/header.mjs';
import { assertUtf8LfNoBom, parseJsonl, serializeJsonl } from '../core/jsonl.mjs';
import { scanMarkdown } from '../core/markdown-scan.mjs';
import {
  computeQueryHash,
  cursorMatchesBinding,
  decodeCursor,
  encodeCursor,
} from './cursor.mjs';
import { validatePackId } from './trust.mjs';
import {
  EDGE_RELATIONS,
  KB_URI_MALFORMED,
  KB_URI_UNRESOLVABLE_ID,
  KbUriError,
  formatKbUri,
  parseKbUri,
} from './uri.mjs';

export const HEADER_REF_LINE = 1;
export const DEFAULT_BODY_REL = 'see_also';
export const DEFAULT_INSTANCE = 'default';
export const LINK_AVG_MAX_BYTES = 160;
export const LINK_ROW_MAX_BYTES = 256;
export const REDACTED_MARKER = '[redacted]';

export const LINK_STATES = Object.freeze([
  'resolved',
  'tombstoned',
  'unmounted',
  'dangling',
]);

const EDGE_RELATION_SET = new Set(EDGE_RELATIONS);
const MD_LINK_RE = /\[[^\]]*\]\(([^)\s]+)(?:[ \t]+([^)]*))?\)/g;
const BARE_KB_URI_RE = /(?<![A-Za-z0-9+.:/-])([kK][bB]:\/\/[^\s<>]+)/g;
const TRAILING_DELIM_RE = /[.,;:!?)\]}"']+$/;
const KB_SCHEME_PREFIX_RE = /^kb:\/\//i;

function compareCodeUnits(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareLinkRows(a, b) {
  return (
    compareCodeUnits(a.from, b.from) ||
    compareCodeUnits(a.rel, b.rel) ||
    compareCodeUnits(a.to, b.to) ||
    a.line - b.line
  );
}

function stripTrailingDelimiters(rawToken) {
  return String(rawToken ?? '').replace(TRAILING_DELIM_RE, '');
}

function parseHeaderLoose(text, packId) {
  const firstNewline = text.indexOf('\n');
  const line1 = firstNewline === -1 ? text : text.slice(0, firstNewline);
  if (!HEADER_LINE_REGEX.test(line1)) return null;
  try {
    return parseLine1Header(text, packId !== undefined ? { packId } : {}).header;
  } catch {
    const match = HEADER_LINE_REGEX.exec(line1);
    if (!match) return null;
    try {
      return JSON.parse(match[1]);
    } catch {
      return null;
    }
  }
}

function isEscapedAt(text, index) {
  let backslashes = 0;
  for (let i = index - 1; i >= 0 && text[i] === '\\'; i -= 1) {
    backslashes += 1;
  }
  return backslashes % 2 === 1;
}

function findInlineCodeSpans(lineText) {
  const spans = [];
  let i = 0;
  while (i < lineText.length) {
    if (lineText[i] !== '`' || isEscapedAt(lineText, i)) {
      i += 1;
      continue;
    }
    const openStart = i;
    while (i < lineText.length && lineText[i] === '`') {
      i += 1;
    }
    const tickLen = i - openStart;
    let j = i;
    let foundClose = -1;
    while (j < lineText.length) {
      if (lineText[j] !== '`') {
        j += 1;
        continue;
      }
      const closeStart = j;
      while (j < lineText.length && lineText[j] === '`') {
        j += 1;
      }
      if (j - closeStart === tickLen) {
        foundClose = j;
        break;
      }
    }
    if (foundClose !== -1) {
      spans.push([openStart, foundClose]);
      i = foundClose;
    }
  }
  return spans;
}

function collectLineCandidates(lineText, lineNumber) {
  const candidates = [];
  const errors = [];
  const codeSpans = findInlineCodeSpans(lineText);
  const coveredSpans = [...codeSpans];

  MD_LINK_RE.lastIndex = 0;
  let match;
  while ((match = MD_LINK_RE.exec(lineText)) !== null) {
    const start = match.index;
    const end = start + match[0].length;
    if (codeSpans.some(([s, e]) => end > s && start < e)) continue;
    const dest = match[1];
    const titlePart = match[2];
    if (!KB_SCHEME_PREFIX_RE.test(dest)) continue;
    coveredSpans.push([start, end]);
    if (titlePart !== undefined && titlePart.trim().length > 0) {
      errors.push({
        code: KB_URI_MALFORMED,
        raw: dest,
        rel: DEFAULT_BODY_REL,
        line: lineNumber,
        message: `Markdown kb:// link must not include a title part: '${dest}'`,
      });
      continue;
    }
    candidates.push({ raw: dest, rel: DEFAULT_BODY_REL, line: lineNumber });
  }

  BARE_KB_URI_RE.lastIndex = 0;
  while ((match = BARE_KB_URI_RE.exec(lineText)) !== null) {
    const start = match.index;
    const end = start + match[0].length;
    if (coveredSpans.some(([s, e]) => start >= s && start < e)) continue;
    // Also skip if bare token overlaps a covered link or inline code span.
    if (coveredSpans.some(([s, e]) => end > s && start < e)) continue;
    const cleaned = stripTrailingDelimiters(match[1]);
    if (cleaned.length === 0) continue;
    candidates.push({ raw: cleaned, rel: DEFAULT_BODY_REL, line: lineNumber });
  }

  return { candidates, errors };
}

/**
 * Dual extractor for a single Markdown entry.
 * - Line-1 header references (`edges[]`, `refs[]`, `supersedes[]`) carry `line: 1`.
 * - Body references are extracted starting at line 2 via the shared `scanMarkdown`
 *   scanner (fenced and indented code blocks are skipped).
 * - Deduplicates by `(from, rel, to)` keeping the first occurrence (header wins `line: 1`).
 * - Returns sorted lean rows `{ from, rel, to, line }` plus any extraction errors/diagnostics.
 */
export function extractLinks(markdownInput, opts = {}) {
  const text = Buffer.isBuffer(markdownInput)
    ? markdownInput.toString('utf8')
    : String(markdownInput ?? '');
  const scan = scanMarkdown(text);
  const header =
    opts.header !== undefined
      ? opts.header
      : scan.hasHeader
        ? parseHeaderLoose(text, opts.packId)
        : null;

  let from = typeof opts.from === 'string' && opts.from.length > 0 ? opts.from : null;
  const diagnostics = [];
  const errors = [];

  if (from === null && header && typeof header.id === 'string' && header.id.length > 0) {
    try {
      from = formatKbUri({ entityType: 'entry', entityId: header.id });
    } catch (err) {
      if (err instanceof KbUriError && err.code === KB_URI_UNRESOLVABLE_ID) {
        diagnostics.push({
          code: KB_URI_UNRESOLVABLE_ID,
          entryId: header.id,
          line: HEADER_REF_LINE,
          message: err.message,
        });
      } else {
        errors.push({
          code: err?.code ?? KB_URI_MALFORMED,
          raw: header.id,
          line: HEADER_REF_LINE,
          message: String(err?.message ?? err),
        });
      }
    }
  }

  const fromLabel = from ?? header?.id ?? opts.entryId ?? '';
  const dedupe = new Map();

  function recordLink(rel, rawTarget, line) {
    if (!EDGE_RELATION_SET.has(rel)) {
      errors.push({
        code: KB_URI_MALFORMED,
        from: fromLabel,
        rel: String(rel),
        raw: String(rawTarget),
        line,
        message: `Unsupported edge relation '${String(rel)}'`,
      });
      return;
    }

    let parsed;
    try {
      parsed = parseKbUri(rawTarget);
    } catch (err) {
      errors.push({
        code: err?.code ?? KB_URI_MALFORMED,
        from: fromLabel,
        rel,
        raw: String(rawTarget),
        line,
        message: String(err?.message ?? err),
      });
      return;
    }

    if (from === null) {
      return;
    }

    const key = `${from}\0${rel}\0${parsed.uri}`;
    if (dedupe.has(key)) return;
    dedupe.set(key, {
      from,
      rel,
      to: parsed.uri,
      line,
    });
  }

  // 1. Line-1 header references always carry line: 1 and win deduplication.
  if (header && typeof header === 'object') {
    if (Array.isArray(header.edges)) {
      for (const edge of header.edges) {
        if (!edge || typeof edge !== 'object') {
          errors.push({
            code: KB_URI_MALFORMED,
            from: fromLabel,
            rel: DEFAULT_BODY_REL,
            raw: String(edge),
            line: HEADER_REF_LINE,
            message: 'Header edge entry must be an object { rel, target }',
          });
          continue;
        }
        recordLink(edge.rel, edge.target, HEADER_REF_LINE);
      }
    }
    if (Array.isArray(header.refs)) {
      for (const ref of header.refs) {
        recordLink(DEFAULT_BODY_REL, ref, HEADER_REF_LINE);
      }
    }
    if (Array.isArray(header.supersedes)) {
      for (const target of header.supersedes) {
        recordLink('supersedes', target, HEADER_REF_LINE);
      }
    }
  }

  // 2. Body references from line 2 onward via the shared scanMarkdown scanner.
  const bodyLines = Array.isArray(scan.bodyLines) ? scan.bodyLines : [];
  for (const { line: lineNumber, text: lineText } of bodyLines) {
    if (scan.hasHeader && lineNumber === 1) continue;
    const { candidates, errors: lineErrors } = collectLineCandidates(lineText, lineNumber);
    for (const err of lineErrors) {
      errors.push({ ...err, from: fromLabel });
    }
    for (const candidate of candidates) {
      recordLink(candidate.rel, candidate.raw, candidate.line);
    }
  }

  const links = [...dedupe.values()].sort(compareLinkRows);
  return {
    from,
    entryId: header?.id ?? opts.entryId ?? null,
    headings: scan.headings,
    links,
    errors,
    diagnostics,
  };
}

export const extractReferences = extractLinks;

/**
 * Deterministic serializer for lean index/links.jsonl rows: { from, rel, to, line }.
 */
export function serializeLinks(rows = []) {
  const sorted = [...rows]
    .map((row) => ({
      from: row.from,
      rel: row.rel,
      to: row.to,
      line: row.line,
    }))
    .sort(compareLinkRows);
  const text = serializeJsonl(sorted);
  return assertUtf8LfNoBom(text);
}

export function checkLinkDensity(serializedText, rows) {
  const list = Array.isArray(rows) ? rows : [];
  const rawBytes = Buffer.byteLength(serializedText, 'utf8');
  const avg = rawBytes / Math.max(list.length, 1);
  const violations = [];
  if (avg > LINK_AVG_MAX_BYTES) {
    violations.push({
      code: 'link-density',
      message: `average link row size ${avg.toFixed(1)} B exceeds ${LINK_AVG_MAX_BYTES} B`,
    });
  }
  for (const row of list) {
    const rowBytes = Buffer.byteLength(JSON.stringify(row), 'utf8');
    if (rowBytes > LINK_ROW_MAX_BYTES) {
      violations.push({
        code: 'link-row-length',
        message: `link row exceeds ${LINK_ROW_MAX_BYTES} B (${rowBytes} B)`,
      });
    }
  }
  return {
    ok: violations.length === 0,
    avgBytes: avg,
    rowCount: list.length,
    violations,
  };
}

/**
 * Extracts and deduplicates all links across a collection of parsed pack entries.
 */
export function collectLinksFromEntries(entryDocs = []) {
  const dedupe = new Map();
  const errors = [];
  const diagnostics = [];

  for (const doc of entryDocs) {
    const extracted = extractLinks(doc.text ?? '', {
      header: doc.header,
      packId: doc.packId,
      from: doc.from,
      entryId: doc.entryId ?? doc.header?.id,
    });
    for (const err of extracted.errors) {
      errors.push({ ...err, file: doc.path ?? null });
    }
    for (const diag of extracted.diagnostics) {
      diagnostics.push({ ...diag, file: doc.path ?? null });
    }
    for (const row of extracted.links) {
      const key = `${row.from}\0${row.rel}\0${row.to}`;
      if (!dedupe.has(key)) {
        dedupe.set(key, row);
      }
    }
  }

  const links = [...dedupe.values()].sort(compareLinkRows);
  return { links, errors, diagnostics };
}

function buildVisibilityContext(opts = {}) {
  const publicOnly = opts.publicOnly === true;
  const publicIds =
    opts.publicIds instanceof Set
      ? opts.publicIds
      : Array.isArray(opts.publicIds)
        ? new Set(opts.publicIds)
        : null;
  const privateIds =
    opts.privateIds instanceof Set
      ? opts.privateIds
      : Array.isArray(opts.privateIds)
        ? new Set(opts.privateIds)
        : new Set();
  const titleMap =
    opts.titleMap instanceof Map
      ? opts.titleMap
      : opts.titleMap && typeof opts.titleMap === 'object'
        ? new Map(Object.entries(opts.titleMap))
        : new Map();
  const isPublicIdFn = typeof opts.isPublicId === 'function' ? opts.isPublicId : null;

  function normalizeCandidateId(value) {
    if (typeof value !== 'string' || value.length === 0) return '';
    if (KB_SCHEME_PREFIX_RE.test(value)) {
      try {
        const parsed = parseKbUri(value);
        if (parsed.entityType === 'entry') return parsed.entityId;
        return parsed.entityId;
      } catch {
        const withoutScheme = value.replace(KB_SCHEME_PREFIX_RE, '');
        if (withoutScheme.startsWith('entry/')) {
          return withoutScheme.slice('entry/'.length).split(/[@#?]/)[0];
        }
        return withoutScheme.split(/[@#?]/)[0];
      }
    }
    return value;
  }

  function isPrivateId(rawIdOrUri) {
    if (typeof rawIdOrUri !== 'string' || rawIdOrUri.length === 0) return false;
    if (rawIdOrUri === REDACTED_MARKER) return false;
    const candidateId = normalizeCandidateId(rawIdOrUri);
    if (!candidateId) return false;

    if (privateIds.has(rawIdOrUri) || privateIds.has(candidateId)) return true;
    if (isPublicIdFn) {
      return !isPublicIdFn(candidateId);
    }
    if (publicIds) {
      if (KB_SCHEME_PREFIX_RE.test(rawIdOrUri)) {
        try {
          const parsed = parseKbUri(rawIdOrUri);
          if (parsed.entityType !== 'entry') return false;
        } catch {
          return !publicIds.has(candidateId);
        }
      }
      return !publicIds.has(candidateId) && !publicIds.has(rawIdOrUri);
    }
    return false;
  }

  const secretTokens = new Set();
  for (const privId of privateIds) {
    if (typeof privId === 'string' && privId.length > 0) {
      secretTokens.add(privId);
      try {
        secretTokens.add(formatKbUri({ entityType: 'entry', entityId: privId }));
      } catch {
        // Legacy or non-canonical id; raw id is already added.
      }
      const title = titleMap.get(privId);
      if (typeof title === 'string' && title.length > 0) {
        secretTokens.add(title);
      }
    }
  }
  const sortedTokens = [...secretTokens].sort((a, b) => b.length - a.length);

  return {
    publicOnly,
    publicIds,
    privateIds,
    titleMap,
    isPrivateId,
    secretTokens: sortedTokens,
    normalizeCandidateId,
  };
}

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function replacePrivateTokensInString(text, vis) {
  if (typeof text !== 'string' || text.length === 0 || !vis.publicOnly) return text;
  let out = text;

  // Replace any known private id, URI, or title (longest first).
  for (const token of vis.secretTokens) {
    if (!token) continue;
    if (out.includes(token)) {
      out = out.split(token).join(REDACTED_MARKER);
    }
  }

  // Also scrub any kb:// URI token whose entryId resolves as private under isPublicId / publicIds.
  out = out.replace(/[kK][bB]:\/\/[^\s"'<>)\]]+/g, (match) => {
    const cleaned = stripTrailingDelimiters(match);
    const suffix = match.slice(cleaned.length);
    if (vis.isPrivateId(cleaned)) {
      return `${REDACTED_MARKER}${suffix}`;
    }
    return match;
  });

  // Check for encoded or partial occurrences if caller supplied explicit private slugs via regex.
  for (const privId of vis.privateIds) {
    if (typeof privId !== 'string' || privId.length === 0) continue;
    const re = new RegExp(escapeRegExp(privId), 'gi');
    out = out.replace(re, REDACTED_MARKER);
  }

  return out;
}

function scrubStringsInRow(row, tokens, vis) {
  if (!row || typeof row !== 'object') return;
  const sorted = [...tokens].filter((t) => typeof t === 'string' && t.length > 0).sort((a, b) => b.length - a.length);
  for (const field of ['message', 'error', 'detail', 'reason', 'title', 'targetTitle', 'fromTitle']) {
    if (typeof row[field] !== 'string' || row[field].length === 0) continue;
    let val = row[field];
    for (const token of sorted) {
      if (val.includes(token)) {
        val = val.split(token).join(REDACTED_MARKER);
      }
      const re = new RegExp(escapeRegExp(token), 'gi');
      val = val.replace(re, REDACTED_MARKER);
    }
    row[field] = replacePrivateTokensInString(val, vis);
  }
}

function addCandidateSecrets(set, value, vis) {
  if (typeof value !== 'string' || value.length === 0 || value === REDACTED_MARKER) return;
  set.add(value);
  const candidateId = vis.normalizeCandidateId(value);
  if (candidateId) {
    set.add(candidateId);
    try {
      set.add(formatKbUri({ entityType: 'entry', entityId: candidateId }));
    } catch {
      // Non-canonical or legacy id; raw string and candidateId are already included.
    }
    const title = vis.titleMap.get(candidateId);
    if (typeof title === 'string' && title.length > 0) {
      set.add(title);
    }
  }
}

/**
 * Strips non-public target ids, backlink `from` ids, replacedBy URIs, and titles
 * when `publicOnly` is true. Also scrubs normalized entity ids of any redacted
 * field from error/message fields even when excluded via allowlist (publicIds / isPublicId).
 */
export function redactTargets(rows, opts = {}) {
  const list = Array.isArray(rows) ? rows : [];
  const vis = buildVisibilityContext(opts);
  if (!vis.publicOnly) return list;

  return list.map((row) => {
    if (!row || typeof row !== 'object') return row;
    const next = { ...row };
    const rowSecrets = new Set();
    let redacted = next.redacted === true;

    const toValue = next.to ?? next.target ?? next.raw;
    if (typeof toValue === 'string' && vis.isPrivateId(toValue)) {
      addCandidateSecrets(rowSecrets, next.to, vis);
      addCandidateSecrets(rowSecrets, next.target, vis);
      addCandidateSecrets(rowSecrets, next.raw, vis);
      if ('to' in next) next.to = REDACTED_MARKER;
      if ('target' in next) next.target = REDACTED_MARKER;
      if ('raw' in next) next.raw = REDACTED_MARKER;
      if ('entityId' in next) next.entityId = REDACTED_MARKER;
      if ('packId' in next) delete next.packId;
      delete next.title;
      delete next.targetTitle;
      redacted = true;
    }

    if (typeof next.targetTitle === 'string' && typeof toValue === 'string' && vis.isPrivateId(toValue)) {
      delete next.targetTitle;
      redacted = true;
    }

    if (typeof next.title === 'string') {
      const targetIsPrivate = typeof toValue === 'string' && vis.isPrivateId(toValue);
      const idIsPrivate = typeof next.id === 'string' && vis.isPrivateId(next.id);
      if (targetIsPrivate || idIsPrivate) {
        delete next.title;
        redacted = true;
      } else {
        for (const privId of vis.privateIds) {
          const privTitle = vis.titleMap.get(privId);
          if (privTitle && next.title === privTitle) {
            delete next.title;
            redacted = true;
            break;
          }
        }
      }
    }

    if (typeof next.id === 'string' && vis.isPrivateId(next.id)) {
      addCandidateSecrets(rowSecrets, next.id, vis);
      next.id = REDACTED_MARKER;
      delete next.title;
      redacted = true;
    }

    if (typeof next.from === 'string' && vis.isPrivateId(next.from)) {
      addCandidateSecrets(rowSecrets, next.from, vis);
      next.from = REDACTED_MARKER;
      delete next.fromTitle;
      redacted = true;
    }

    if (typeof next.replacedBy === 'string' && vis.isPrivateId(next.replacedBy)) {
      addCandidateSecrets(rowSecrets, next.replacedBy, vis);
      next.replacedBy = REDACTED_MARKER;
      redacted = true;
    }

    if (rowSecrets.size > 0) {
      scrubStringsInRow(next, rowSecrets, vis);
    }

    if (redacted) {
      next.redacted = true;
    }
    return next;
  });
}

function cursorContainsPrivate(cursor, vis) {
  if (typeof cursor !== 'string' || cursor.length === 0) return false;
  try {
    const decoded = decodeCursor(cursor);
    const id = String(decoded?.after?.id ?? '');
    if (vis.isPrivateId(id)) return true;
    const raw = JSON.stringify(decoded);
    return replacePrivateTokensInString(raw, vis) !== raw;
  } catch {
    return false;
  }
}

/**
 * Rewrites error messages (including dangling/malformed-URI echoes), backlink `from` ids,
 * titles, and any paging cursor that would leak a private id under `publicOnly`.
 */
export function redactText(input, opts = {}) {
  const vis = buildVisibilityContext(opts);
  if (!vis.publicOnly) return input;

  if (typeof input === 'string') {
    return replacePrivateTokensInString(input, vis);
  }
  if (Array.isArray(input)) {
    return input.map((item) => redactText(item, opts));
  }
  if (input === null || typeof input !== 'object') {
    return input;
  }

  const out = {};
  const rowSecrets = new Set();
  for (const key of Object.keys(input)) {
    const val = input[key];
    if (key === 'nextCursor' && typeof val === 'string') {
      if (cursorContainsPrivate(val, vis)) {
        out[key] = null;
      } else {
        out[key] = val;
      }
      continue;
    }
    if ((key === 'from' || key === 'to' || key === 'target' || key === 'raw' || key === 'replacedBy' || key === 'id' || key === 'entryId') && typeof val === 'string') {
      if (vis.isPrivateId(val)) {
        addCandidateSecrets(rowSecrets, val, vis);
        out[key] = REDACTED_MARKER;
      } else {
        out[key] = replacePrivateTokensInString(val, vis);
      }
      continue;
    }
    if ((key === 'message' || key === 'error' || key === 'detail' || key === 'reason') && typeof val === 'string') {
      out[key] = replacePrivateTokensInString(val, vis);
      continue;
    }
    if ((key === 'title' || key === 'targetTitle' || key === 'fromTitle') && typeof val === 'string') {
      out[key] = replacePrivateTokensInString(val, vis);
      continue;
    }
    out[key] = redactText(val, opts);
  }
  if (rowSecrets.size > 0) {
    scrubStringsInRow(out, rowSecrets, vis);
  }
  return out;
}

/**
 * Returns a deterministic page of link/backlink rows.
 * Under `publicOnly`, redaction runs BEFORE cursor encoding so `nextCursor`
 * is built strictly from the redacted page and never contains a private id.
 */
export function pageLinkRows(rows, opts = {}) {
  const vis = buildVisibilityContext(opts);
  const prepared = vis.publicOnly ? redactText(redactTargets(rows, opts), opts) : [...rows];
  const limit = Number.isInteger(opts.limit) && opts.limit > 0 ? opts.limit : 20;
  const queryHash = computeQueryHash(
    {
      kind: opts.kind ?? 'links',
      publicOnly: vis.publicOnly,
      target: opts.target ?? null,
      limit,
    },
    String(opts.indexRevision ?? '')
  );

  let startIndex = 0;
  if (typeof opts.cursor === 'string' && opts.cursor.length > 0) {
    const decoded = decodeCursor(opts.cursor);
    cursorMatchesBinding(decoded, queryHash);
    const k = Number(decoded.after?.k);
    if (Number.isInteger(k) && k >= 0) {
      startIndex = k;
    }
  }

  const page = prepared.slice(startIndex, startIndex + limit);
  const nextIndex = startIndex + page.length;
  const truncated = nextIndex < prepared.length;

  let nextCursor = null;
  if (truncated && page.length > 0) {
    const lastRow = page[page.length - 1];
    const safeIdCandidate =
      lastRow.redacted === true
        ? REDACTED_MARKER
        : lastRow.from && lastRow.from !== REDACTED_MARKER
          ? lastRow.from
          : lastRow.to && lastRow.to !== REDACTED_MARKER
            ? lastRow.to
            : REDACTED_MARKER;
    const safeId = vis.publicOnly && vis.isPrivateId(safeIdCandidate) ? REDACTED_MARKER : safeIdCandidate;
    nextCursor = encodeCursor({
      q: queryHash,
      after: { k: nextIndex, id: safeId },
    });
  }

  return {
    rows: page,
    totalMatches: prepared.length,
    truncated,
    ...(nextCursor !== null ? { nextCursor } : {}),
  };
}

export function getBacklinks(links = [], targetUri, opts = {}) {
  const matches = links.filter((row) => row.to === targetUri);
  return pageLinkRows(matches, { ...opts, kind: 'backlinks', target: targetUri });
}

export function getOutboundLinks(links = [], sourceUri, opts = {}) {
  const matches = links.filter((row) => row.from === sourceUri);
  return pageLinkRows(matches, { ...opts, kind: 'outbound', target: sourceUri });
}

function collectPackState(packDir, fsImpl = fs) {
  const canonicalRoot = fsImpl.realpathSync(path.resolve(packDir));
  const manifestPath = path.join(canonicalRoot, 'pack.jsonl');
  const manifestRows = parseJsonl(fsImpl.readFileSync(manifestPath), { schema: 'pack' });
  if (manifestRows.length !== 1) {
    throw new Error(`pack.jsonl must contain exactly 1 record in ${packDir}`);
  }
  const manifest = manifestRows[0];
  const packId = validatePackId(manifest.packId);
  const visibility = manifest.visibility ?? 'public';

  const entries = new Map();
  const files = new Set();
  const entryDocs = [];
  const privateIds = new Set();
  const titleMap = new Map();

  function walk(dir, prefix) {
    const names = fsImpl.readdirSync(dir).sort(compareCodeUnits);
    for (const name of names) {
      if (name === '.git' || name === 'node_modules') continue;
      const abs = path.join(dir, name);
      const rel = prefix ? `${prefix}/${name}` : name;
      const stat = fsImpl.lstatSync(abs);
      if (stat.isSymbolicLink()) continue;
      if (stat.isDirectory() && prefix === '' && name === 'index') continue;
      if (stat.isDirectory()) {
        walk(abs, rel);
      } else if (stat.isFile()) {
        files.add(rel);
        if (/\.md$/i.test(name)) {
          const buf = fsImpl.readFileSync(abs);
          const text = buf.toString('utf8');
          const header = parseHeaderLoose(text, packId);
          if (!header || typeof header.id !== 'string') continue;
          const scan = scanMarkdown(text);
          const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
          const headingSet = new Set(scan.headings.map((h) => h.slug));
          const entryVisibility =
            header.visibility ?? (visibility === 'private' ? 'private' : 'public');
          entries.set(header.id, {
            id: header.id,
            packId,
            title: header.title ?? '',
            path: rel,
            sha256,
            version: header.version ?? null,
            headings: headingSet,
            visibility: entryVisibility,
          });
          titleMap.set(header.id, header.title ?? '');
          if (entryVisibility !== 'public') {
            privateIds.add(header.id);
          }
          entryDocs.push({
            packId,
            path: rel,
            entryId: header.id,
            header,
            text,
          });
        }
      }
    }
  }

  walk(canonicalRoot, '');

  const tombstones = new Map();
  const tombstonesPath = path.join(canonicalRoot, 'tombstones.jsonl');
  if (fsImpl.existsSync(tombstonesPath)) {
    const stat = fsImpl.lstatSync(tombstonesPath);
    if (!stat.isSymbolicLink() && stat.isFile()) {
      const rows = parseJsonl(fsImpl.readFileSync(tombstonesPath), { schema: 'tombstone' });
      for (const row of rows) {
        tombstones.set(row.id, row);
      }
    }
  }

  return {
    packId,
    visibility,
    packDir: canonicalRoot,
    manifest,
    entries,
    files,
    tombstones,
    entryDocs,
    privateIds,
    titleMap,
  };
}

function formatReplacedByUri(replacedBy) {
  if (typeof replacedBy !== 'string' || replacedBy.length === 0) return undefined;
  if (KB_SCHEME_PREFIX_RE.test(replacedBy)) {
    return replacedBy;
  }
  try {
    return formatKbUri({ entityType: 'entry', entityId: replacedBy });
  } catch {
    return replacedBy;
  }
}

/**
 * Verifies links for one or more mounted packs.
 * Every reference is assigned exactly one state: resolved, tombstoned, unmounted, or dangling.
 * Legacy multi-segment entry IDs are reported separately under KB_URI_UNRESOLVABLE_ID (never dangling).
 */
export function verifyLinks(packDirsOrContext, opts = {}) {
  const fsImpl = opts.fs ?? fs;
  const currentInstance = opts.currentInstance ?? DEFAULT_INSTANCE;
  const strict = opts.strict === true;
  const publicOnly = opts.publicOnly === true;

  const packMap = new Map();
  const allDocs = [];
  const privateIds = new Set(opts.privateIds ?? []);
  const titleMap = new Map(
    opts.titleMap instanceof Map
      ? opts.titleMap
      : opts.titleMap && typeof opts.titleMap === 'object'
        ? Object.entries(opts.titleMap)
        : []
  );

  if (Array.isArray(packDirsOrContext) || typeof packDirsOrContext === 'string') {
    const dirs = Array.isArray(packDirsOrContext) ? packDirsOrContext : [packDirsOrContext];
    for (const dir of dirs) {
      const state = collectPackState(dir, fsImpl);
      packMap.set(state.packId, state);
      allDocs.push(...state.entryDocs);
      for (const pid of state.privateIds) privateIds.add(pid);
      for (const [id, title] of state.titleMap) titleMap.set(id, title);
    }
  } else if (packDirsOrContext && typeof packDirsOrContext === 'object') {
    for (const pack of packDirsOrContext.packs ?? []) {
      const entries = new Map();
      const files = new Set(pack.files ?? []);
      const tombstones = new Map();
      for (const entry of pack.entries ?? []) {
        const headingSet =
          entry.headings instanceof Set
            ? entry.headings
            : new Set(Array.isArray(entry.headings) ? entry.headings : []);
        const entryVisibility =
          entry.visibility ?? (pack.visibility === 'private' ? 'private' : 'public');
        entries.set(entry.id, {
          ...entry,
          headings: headingSet,
          visibility: entryVisibility,
        });
        if (entry.title !== undefined) titleMap.set(entry.id, entry.title);
        if (entryVisibility !== 'public') privateIds.add(entry.id);
      }
      for (const ts of pack.tombstones ?? []) {
        tombstones.set(ts.id, ts);
      }
      packMap.set(pack.packId, {
        packId: pack.packId,
        visibility: pack.visibility ?? 'public',
        entries,
        files,
        tombstones,
      });
      if (Array.isArray(pack.entryDocs)) {
        allDocs.push(...pack.entryDocs);
      }
    }
  }

  const collected = Array.isArray(opts.links)
    ? {
        links: [...opts.links].sort(compareLinkRows),
        errors: [...(opts.errors ?? [])],
        diagnostics: [...(opts.diagnostics ?? [])],
      }
    : collectLinksFromEntries(allDocs);

  const sourceIds = opts.sourceIds ? new Set(opts.sourceIds) : null;
  const catalogIds = opts.catalogIds ? new Set(opts.catalogIds) : null;
  const results = [];

  for (const row of collected.links) {
    let parsed;
    try {
      parsed = parseKbUri(row.to);
    } catch (err) {
      results.push({
        from: row.from,
        rel: row.rel,
        to: row.to,
        line: row.line,
        state: 'dangling',
        code: err?.code ?? KB_URI_MALFORMED,
        message: String(err?.message ?? err),
      });
      continue;
    }

    if (parsed.entityType === 'instance') {
      if (parsed.instanceSlug !== currentInstance) {
        results.push({
          from: row.from,
          rel: row.rel,
          to: row.to,
          line: row.line,
          state: 'unmounted',
          instanceSlug: parsed.instanceSlug,
        });
      } else {
        results.push({
          from: row.from,
          rel: row.rel,
          to: row.to,
          line: row.line,
          state: 'resolved',
        });
      }
      continue;
    }

    if (parsed.entityType === 'source') {
      results.push({
        from: row.from,
        rel: row.rel,
        to: row.to,
        line: row.line,
        state: sourceIds && sourceIds.has(parsed.sourceId) ? 'resolved' : 'unmounted',
        sourceId: parsed.sourceId,
      });
      continue;
    }

    if (parsed.entityType === 'catalog') {
      results.push({
        from: row.from,
        rel: row.rel,
        to: row.to,
        line: row.line,
        state: catalogIds && catalogIds.has(parsed.catalogId) ? 'resolved' : 'unmounted',
        catalogId: parsed.catalogId,
      });
      continue;
    }

    if (parsed.entityType === 'pack') {
      const pack = packMap.get(parsed.packId);
      if (!pack) {
        results.push({
          from: row.from,
          rel: row.rel,
          to: row.to,
          line: row.line,
          state: 'unmounted',
          packId: parsed.packId,
        });
        continue;
      }
      if (parsed.path && !pack.files.has(parsed.path)) {
        results.push({
          from: row.from,
          rel: row.rel,
          to: row.to,
          line: row.line,
          state: 'dangling',
          code: 'KB_LINK_MISSING_PATH',
          message: `Pack path '${parsed.path}' not found in '${parsed.packId}'`,
        });
        continue;
      }
      results.push({
        from: row.from,
        rel: row.rel,
        to: row.to,
        line: row.line,
        state: 'resolved',
      });
      continue;
    }

    // entry
    const pack = packMap.get(parsed.packId);
    if (!pack) {
      results.push({
        from: row.from,
        rel: row.rel,
        to: row.to,
        line: row.line,
        state: 'unmounted',
        packId: parsed.packId,
      });
      continue;
    }

    const tombstone = pack.tombstones.get(parsed.entityId);
    if (tombstone) {
      const item = {
        from: row.from,
        rel: row.rel,
        to: row.to,
        line: row.line,
        state: 'tombstoned',
        reasonCode: tombstone.reasonCode,
      };
      if (tombstone.reasonCode === 'superseded' && tombstone.replacedBy) {
        item.replacedBy = formatReplacedByUri(tombstone.replacedBy);
      }
      results.push(item);
      continue;
    }

    const target = pack.entries.get(parsed.entityId);
    if (!target) {
      results.push({
        from: row.from,
        rel: row.rel,
        to: row.to,
        line: row.line,
        state: 'dangling',
        code: 'KB_LINK_MISSING_ENTRY',
        message: `Target entry '${parsed.entityId}' does not exist in pack '${parsed.packId}'`,
      });
      continue;
    }

    if (parsed.rev) {
      if (parsed.rev.startsWith('sha:')) {
        const prefix = parsed.rev.slice(4);
        if (!target.sha256 || !target.sha256.startsWith(prefix)) {
          results.push({
            from: row.from,
            rel: row.rel,
            to: row.to,
            line: row.line,
            state: 'dangling',
            code: 'KB_LINK_REV_MISMATCH',
            message: `Revision mismatch for '${parsed.entityId}' (${parsed.rev})`,
          });
          continue;
        }
      } else if (parsed.rev.startsWith('ver:')) {
        const ver = parsed.rev.slice(4);
        if (target.version !== ver) {
          results.push({
            from: row.from,
            rel: row.rel,
            to: row.to,
            line: row.line,
            state: 'dangling',
            code: 'KB_LINK_REV_MISMATCH',
            message: `Version mismatch for '${parsed.entityId}' (${parsed.rev})`,
          });
          continue;
        }
      }
    }

    if (parsed.fragment && !target.headings.has(parsed.fragment)) {
      results.push({
        from: row.from,
        rel: row.rel,
        to: row.to,
        line: row.line,
        state: 'dangling',
        code: 'KB_LINK_MISSING_HEADING',
        message: `Heading '#${parsed.fragment}' not found in '${parsed.entityId}'`,
      });
      continue;
    }

    const rowOut = {
      from: row.from,
      rel: row.rel,
      to: row.to,
      line: row.line,
      state: 'resolved',
    };
    if (opts.includeTitles === true && target.title) {
      rowOut.title = target.title;
    }
    results.push(rowOut);
  }

  for (const err of collected.errors) {
    results.push({
      from: err.from ?? '',
      rel: err.rel ?? DEFAULT_BODY_REL,
      to: err.raw ?? '',
      line: err.line ?? HEADER_REF_LINE,
      state: 'dangling',
      code: err.code ?? KB_URI_MALFORMED,
      message: err.message,
    });
  }

  const unresolvable = collected.diagnostics.filter((d) => d.code === KB_URI_UNRESOLVABLE_ID);

  if (publicOnly) {
    const preVis = buildVisibilityContext({
      publicOnly: true,
      privateIds,
      publicIds: opts.publicIds,
      isPublicId: opts.isPublicId,
      titleMap,
    });
    const trackIfPrivate = (candidate) => {
      if (typeof candidate !== 'string' || candidate.length === 0) return;
      if (preVis.isPrivateId(candidate)) {
        const normalized = preVis.normalizeCandidateId(candidate);
        if (normalized) privateIds.add(normalized);
        privateIds.add(candidate);
      }
    };
    for (const pack of packMap.values()) {
      for (const entryId of pack.entries.keys()) {
        trackIfPrivate(entryId);
      }
      for (const tsId of pack.tombstones.keys()) {
        trackIfPrivate(tsId);
      }
    }
    for (const item of results) {
      trackIfPrivate(item.from);
      trackIfPrivate(item.to);
      trackIfPrivate(item.replacedBy);
    }
    for (const diag of unresolvable) {
      trackIfPrivate(diag.entryId);
    }
  }

  const visOpts = {
    publicOnly,
    privateIds,
    publicIds: opts.publicIds,
    isPublicId: opts.isPublicId,
    titleMap,
  };

  const finalResults = publicOnly ? redactText(redactTargets(results, visOpts), visOpts) : results;
  const finalDiagnostics = publicOnly
    ? redactText(unresolvable, visOpts)
    : unresolvable;
  const finalLinks = publicOnly
    ? redactText(redactTargets(collected.links, visOpts), visOpts)
    : collected.links;

  const counts = {
    resolved: 0,
    tombstoned: 0,
    unmounted: 0,
    dangling: 0,
    unresolvable: finalDiagnostics.length,
  };
  for (const item of finalResults) {
    if (Object.prototype.hasOwnProperty.call(counts, item.state)) {
      counts[item.state] += 1;
    }
  }

  const ok = strict ? counts.dangling === 0 : true;
  const paged = opts.limit !== undefined || opts.cursor !== undefined
    ? pageLinkRows(finalResults, { ...visOpts, limit: opts.limit, cursor: opts.cursor })
    : null;

  return {
    ok,
    strict,
    publicOnly,
    counts,
    links: finalLinks,
    results: paged ? paged.rows : finalResults,
    ...(paged ? { totalMatches: paged.totalMatches, truncated: paged.truncated } : {}),
    ...(paged && paged.nextCursor ? { nextCursor: paged.nextCursor } : {}),
    diagnostics: finalDiagnostics,
  };
}
