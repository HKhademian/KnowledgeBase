import { validatePackId } from './trust.mjs';

export const KB_URI_SCHEME = 'kb://';
export const KB_URI_MAX_LENGTH = 512;
export const KB_URI_SEGMENT_MAX_LENGTH = 128;
export const KB_URI_ENTRY_ID_MAX_LENGTH = 256;

export const KB_URI_MALFORMED = 'KB_URI_MALFORMED';
export const KB_URI_UNRESOLVABLE_ID = 'KB_URI_UNRESOLVABLE_ID';

export const ENTITY_TYPES = Object.freeze([
  'entry',
  'pack',
  'source',
  'instance',
  'catalog',
]);

export const EDGE_RELATIONS = Object.freeze([
  'supersedes',
  'depends_on',
  'relates_to',
  'cites',
  'see_also',
]);

export const REL_TYPES = EDGE_RELATIONS;

const ENTITY_TYPE_SET = new Set(ENTITY_TYPES);
const SEGMENT_RE = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const INSTANCE_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const FRAGMENT_RE = /^[a-z0-9][a-z0-9-]*$/;
const REV_SHA_RE = /^sha:[0-9a-f]{12,64}$/;
const REV_VER_RE = /^ver:[0-9a-z.+-]{1,64}$/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const UPPERCASE_RE = /[A-Z]/;

const INSTANCE_DENYLIST = Object.freeze(
  new Set([
    '__proto__',
    'constructor',
    'prototype',
    'con',
    'prn',
    'aux',
    'nul',
    'com1',
    'com2',
    'com3',
    'com4',
    'com5',
    'com6',
    'com7',
    'com8',
    'com9',
    'lpt1',
    'lpt2',
    'lpt3',
    'lpt4',
    'lpt5',
    'lpt6',
    'lpt7',
    'lpt8',
    'lpt9',
  ])
);

export class KbUriError extends Error {
  constructor(message, { code = KB_URI_MALFORMED, uri = undefined } = {}) {
    super(message);
    this.name = 'KbUriError';
    this.code = code;
    if (uri !== undefined) {
      this.uri = uri;
    }
  }
}

function malformed(rawUri, message) {
  return new KbUriError(message, { code: KB_URI_MALFORMED, uri: rawUri });
}

function unresolvable(rawId, message) {
  return new KbUriError(message, { code: KB_URI_UNRESOLVABLE_ID, uri: rawId });
}

/**
 * Validates an instance slug using the ADR-0002 pattern and denylist.
 */
export function validateInstanceSlug(slug, rawUri = slug) {
  if (typeof slug !== 'string' || !INSTANCE_SLUG_RE.test(slug)) {
    throw malformed(rawUri, `Invalid instance slug '${String(slug)}'`);
  }
  if (INSTANCE_DENYLIST.has(slug.toLowerCase())) {
    throw malformed(rawUri, `Reserved instance slug '${slug}' is prohibited`);
  }
  return slug;
}

function validateSegment(segment, label, rawUri) {
  if (typeof segment !== 'string' || segment.length === 0) {
    throw malformed(rawUri, `Empty ${label} segment in kb URI`);
  }
  if (segment === '.' || segment === '..') {
    throw malformed(rawUri, `Dot segment '${segment}' is prohibited in kb URI`);
  }
  if (segment.length > KB_URI_SEGMENT_MAX_LENGTH) {
    throw malformed(rawUri, `${label} segment exceeds ${KB_URI_SEGMENT_MAX_LENGTH} characters`);
  }
  if (!SEGMENT_RE.test(segment)) {
    throw malformed(rawUri, `Invalid ${label} segment '${segment}' in kb URI`);
  }
  if (label === 'packId') {
    try {
      validatePackId(segment);
    } catch {
      throw malformed(rawUri, `Invalid packId '${segment}' in kb URI`);
    }
  }
  return segment;
}

function validateRev(rev, rawUri) {
  if (typeof rev !== 'string' || rev.length === 0) {
    throw malformed(rawUri, 'Empty revision in kb URI');
  }
  if (UPPERCASE_RE.test(rev)) {
    throw malformed(rawUri, 'Upper-case characters are prohibited in kb URI revision');
  }
  if (REV_SHA_RE.test(rev) || REV_VER_RE.test(rev)) {
    return rev;
  }
  throw malformed(rawUri, `Invalid revision '${rev}' in kb URI`);
}

function validateFragment(fragment, rawUri) {
  if (typeof fragment !== 'string' || fragment.length === 0) {
    throw malformed(rawUri, 'Empty fragment in kb URI');
  }
  if (fragment.includes('@')) {
    throw malformed(rawUri, 'Revision (@) cannot follow fragment (#) in kb URI');
  }
  if (!FRAGMENT_RE.test(fragment)) {
    throw malformed(rawUri, `Invalid fragment '${fragment}' in kb URI`);
  }
  return fragment;
}

/**
 * Strictly parses a canonical kb://<entityType>/<entityId>[/<path>][@<rev>][#<fragment>] URI.
 * Performs pure syntactic validation with zero I/O.
 */
export function parseKbUri(rawUri) {
  if (typeof rawUri !== 'string' || rawUri.length === 0) {
    throw malformed(rawUri, 'kb URI must be a non-empty string');
  }
  if (rawUri.length > KB_URI_MAX_LENGTH) {
    throw malformed(rawUri, `kb URI exceeds maximum length of ${KB_URI_MAX_LENGTH} characters`);
  }
  if (CONTROL_CHAR_RE.test(rawUri)) {
    throw malformed(rawUri, 'Control characters and NUL bytes are prohibited in kb URI');
  }
  if (rawUri.includes('\\')) {
    throw malformed(rawUri, 'Backslash is prohibited in kb URI');
  }
  if (rawUri.includes('?')) {
    throw malformed(rawUri, 'Query strings (?) are prohibited in kb URI');
  }
  if (rawUri.includes('%')) {
    throw malformed(rawUri, 'All percent-encoded sequences are rejected without decoding');
  }
  if (UPPERCASE_RE.test(rawUri)) {
    throw malformed(rawUri, 'Upper-case characters are prohibited in kb URI');
  }
  if (!rawUri.startsWith(KB_URI_SCHEME)) {
    throw malformed(rawUri, `kb URI must start with exact lower-case '${KB_URI_SCHEME}'`);
  }

  const remainder = rawUri.slice(KB_URI_SCHEME.length);
  if (remainder.length === 0) {
    throw malformed(rawUri, 'kb URI remainder cannot be empty');
  }
  if (remainder.startsWith('/')) {
    throw malformed(rawUri, 'Leading slash after kb:// delimiter is prohibited');
  }

  const firstHash = remainder.indexOf('#');
  let beforeHash = remainder;
  let fragment = null;
  if (firstHash !== -1) {
    if (remainder.indexOf('#', firstHash + 1) !== -1) {
      throw malformed(rawUri, 'Multiple # delimiters are prohibited in kb URI');
    }
    beforeHash = remainder.slice(0, firstHash);
    fragment = validateFragment(remainder.slice(firstHash + 1), rawUri);
  }

  const firstAt = beforeHash.indexOf('@');
  let pathPart = beforeHash;
  let rev = null;
  if (firstAt !== -1) {
    if (beforeHash.indexOf('@', firstAt + 1) !== -1) {
      throw malformed(rawUri, 'Multiple @ delimiters are prohibited in kb URI');
    }
    const firstSlash = beforeHash.indexOf('/');
    if (firstSlash === -1 || firstAt < firstSlash) {
      throw malformed(rawUri, 'Userinfo (@) is prohibited in kb URI authority');
    }
    pathPart = beforeHash.slice(0, firstAt);
    rev = validateRev(beforeHash.slice(firstAt + 1), rawUri);
  }

  if (pathPart.length === 0) {
    throw malformed(rawUri, 'Empty entity path in kb URI');
  }
  if (pathPart.includes('//')) {
    throw malformed(rawUri, 'Empty segment (//) is prohibited after kb:// delimiter');
  }
  if (pathPart.endsWith('/')) {
    throw malformed(rawUri, 'Trailing slash (empty segment) is prohibited in kb URI');
  }

  const segments = pathPart.split('/');
  const authority = segments[0];
  if (authority.includes(':') || authority.includes('@')) {
    throw malformed(rawUri, 'Port (:) and userinfo (@) are prohibited in kb URI authority');
  }
  for (const seg of segments) {
    if (seg.length === 0 || seg === '.' || seg === '..') {
      throw malformed(rawUri, `Invalid path segment '${seg}' in kb URI`);
    }
  }

  const entityType = authority;
  if (!ENTITY_TYPE_SET.has(entityType)) {
    throw malformed(rawUri, `Unsupported kb URI entityType '${entityType}'`);
  }

  if (entityType === 'entry') {
    if (segments.length !== 3) {
      throw malformed(
        rawUri,
        `entry URI must have exactly 3 segments after kb:// (entry/<packId>/<slug>), got ${segments.length}`
      );
    }
    const packId = validateSegment(segments[1], 'packId', rawUri);
    const slug = validateSegment(segments[2], 'slug', rawUri);
    const entityId = `${packId}/${slug}`;
    if (entityId.length > KB_URI_ENTRY_ID_MAX_LENGTH) {
      throw malformed(
        rawUri,
        `entry id exceeds ${KB_URI_ENTRY_ID_MAX_LENGTH} characters`
      );
    }
    return {
      uri: rawUri,
      entityType: 'entry',
      entityId,
      packId,
      slug,
      path: null,
      rev,
      fragment,
    };
  }

  if (entityType === 'pack') {
    if (segments.length < 2 || segments.length > 9) {
      throw malformed(
        rawUri,
        `pack URI must have between 2 and 9 segments after kb:// (pack/<packId>[/<path>]), got ${segments.length}`
      );
    }
    const packId = validateSegment(segments[1], 'packId', rawUri);
    const pathSegments = segments.slice(2).map((seg) => validateSegment(seg, 'path', rawUri));
    const relPath = pathSegments.length > 0 ? pathSegments.join('/') : null;
    return {
      uri: rawUri,
      entityType: 'pack',
      entityId: packId,
      packId,
      path: relPath,
      rev,
      fragment,
    };
  }

  if (entityType === 'source') {
    if (segments.length !== 2) {
      throw malformed(
        rawUri,
        `source URI must have exactly 2 segments after kb:// (source/<sourceId>), got ${segments.length}`
      );
    }
    const sourceId = validateSegment(segments[1], 'sourceId', rawUri);
    return {
      uri: rawUri,
      entityType: 'source',
      entityId: sourceId,
      sourceId,
      path: null,
      rev,
      fragment,
    };
  }

  if (entityType === 'instance') {
    if (segments.length !== 2) {
      throw malformed(
        rawUri,
        `instance URI must have exactly 2 segments after kb:// (instance/<instanceSlug>), got ${segments.length}`
      );
    }
    const instanceSlug = validateInstanceSlug(segments[1], rawUri);
    return {
      uri: rawUri,
      entityType: 'instance',
      entityId: instanceSlug,
      instanceSlug,
      path: null,
      rev,
      fragment,
    };
  }

  // catalog
  if (segments.length !== 2) {
    throw malformed(
      rawUri,
      `catalog URI must have exactly 2 segments after kb:// (catalog/<catalogId>), got ${segments.length}`
    );
  }
  const catalogId = validateSegment(segments[1], 'catalogId', rawUri);
  return {
    uri: rawUri,
    entityType: 'catalog',
    entityId: catalogId,
    catalogId,
    path: null,
    rev,
    fragment,
  };
}

/**
 * Formats structured URI components into the single canonical kb:// spelling.
 * Throws KB_URI_UNRESOLVABLE_ID for legacy multi-segment entry IDs or segments over 128 chars.
 */
export function formatKbUri(parts) {
  if (!parts || typeof parts !== 'object' || Array.isArray(parts)) {
    throw malformed('', 'formatKbUri expects a descriptor object');
  }
  const { entityType, rev = null, fragment = null } = parts;
  if (!ENTITY_TYPE_SET.has(entityType)) {
    throw malformed(String(entityType ?? ''), `Unsupported entityType '${String(entityType)}'`);
  }

  let body;
  if (entityType === 'entry') {
    let packId = parts.packId;
    let slug = parts.slug;
    if (typeof parts.entityId === 'string' && parts.entityId.length > 0 && (packId === undefined || slug === undefined)) {
      const segs = parts.entityId.split('/');
      if (segs.length > 2) {
        throw unresolvable(
          parts.entityId,
          `Legacy multi-segment entry id '${parts.entityId}' has no canonical kb:// spelling`
        );
      }
      if (segs.length !== 2) {
        throw malformed(parts.entityId, `Entry id '${parts.entityId}' must have <packId>/<slug>`);
      }
      for (const seg of segs) {
        if (seg.length > KB_URI_SEGMENT_MAX_LENGTH) {
          throw unresolvable(
            parts.entityId,
            `Entry id segment exceeds ${KB_URI_SEGMENT_MAX_LENGTH} characters`
          );
        }
      }
      if (parts.entityId.length > KB_URI_ENTRY_ID_MAX_LENGTH) {
        throw unresolvable(
          parts.entityId,
          `Entry id exceeds ${KB_URI_ENTRY_ID_MAX_LENGTH} characters`
        );
      }
      [packId, slug] = segs;
    } else if (typeof packId === 'string' && typeof slug === 'string') {
      if (slug.includes('/')) {
        throw unresolvable(
          `${packId}/${slug}`,
          `Legacy multi-segment entry id '${packId}/${slug}' has no canonical kb:// spelling`
        );
      }
      if (packId.length > KB_URI_SEGMENT_MAX_LENGTH || slug.length > KB_URI_SEGMENT_MAX_LENGTH) {
        throw unresolvable(
          `${packId}/${slug}`,
          `Entry id segment exceeds ${KB_URI_SEGMENT_MAX_LENGTH} characters`
        );
      }
      if (`${packId}/${slug}`.length > KB_URI_ENTRY_ID_MAX_LENGTH) {
        throw unresolvable(
          `${packId}/${slug}`,
          `Entry id exceeds ${KB_URI_ENTRY_ID_MAX_LENGTH} characters`
        );
      }
    } else {
      throw malformed('', 'entry URI requires entityId or both packId and slug');
    }
    if (parts.path !== undefined && parts.path !== null && parts.path !== '') {
      throw malformed('', 'entry URI must not include a <path> segment');
    }
    body = `entry/${packId}/${slug}`;
  } else if (entityType === 'pack') {
    const packId = parts.packId ?? parts.entityId;
    if (typeof packId !== 'string' || packId.length === 0) {
      throw malformed('', 'pack URI requires packId or entityId');
    }
    const relPath =
      typeof parts.path === 'string' && parts.path.length > 0 ? `/${parts.path}` : '';
    body = `pack/${packId}${relPath}`;
  } else if (entityType === 'source') {
    const sourceId = parts.sourceId ?? parts.entityId;
    if (typeof sourceId !== 'string' || sourceId.length === 0) {
      throw malformed('', 'source URI requires sourceId or entityId');
    }
    body = `source/${sourceId}`;
  } else if (entityType === 'instance') {
    const instanceSlug = parts.instanceSlug ?? parts.entityId;
    if (typeof instanceSlug !== 'string' || instanceSlug.length === 0) {
      throw malformed('', 'instance URI requires instanceSlug or entityId');
    }
    body = `instance/${instanceSlug}`;
  } else {
    const catalogId = parts.catalogId ?? parts.entityId;
    if (typeof catalogId !== 'string' || catalogId.length === 0) {
      throw malformed('', 'catalog URI requires catalogId or entityId');
    }
    body = `catalog/${catalogId}`;
  }

  let out = `${KB_URI_SCHEME}${body}`;
  if (rev !== null && rev !== undefined && rev !== '') {
    out += `@${rev}`;
  }
  if (fragment !== null && fragment !== undefined && fragment !== '') {
    out += `#${fragment}`;
  }
  return parseKbUri(out).uri;
}

export function isCanonicalKbUri(rawUri) {
  try {
    parseKbUri(rawUri);
    return true;
  } catch {
    return false;
  }
}

export function entryIdToKbUri(entryId, opts = {}) {
  return formatKbUri({
    entityType: 'entry',
    entityId: entryId,
    rev: opts.rev ?? null,
    fragment: opts.fragment ?? null,
  });
}
