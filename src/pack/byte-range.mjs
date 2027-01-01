import crypto from 'node:crypto';
import fs from 'node:fs';
import { HEADER_LINE_REGEX, parseLine1Header } from '../core/header.mjs';
import { deriveSummary } from '../core/markdown-scan.mjs';
import { validateEntryId } from './trust.mjs';

const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const FENCE_OPEN_RE = /^ {0,3}(`{3,}|~{3,})/;
const SUMMARY_HEADING_RE = /^ {0,3}##[ \t]+summary(?:[ \t]+#+)?[ \t]*$/i;
const SECTION_END_HEADING_RE = /^ {0,3}#{1,2}(?:[ \t]+|$)/;

export class ByteRangeError extends Error {
  constructor(
    message,
    {
      code = 'KB_BYTE_RANGE_ERROR',
      statusCode = 400,
      expected = undefined,
      actual = undefined,
      cause = undefined,
    } = {}
  ) {
    super(message, cause ? { cause } : undefined);
    this.name = 'ByteRangeError';
    this.code = code;
    this.statusCode = statusCode;
    if (expected !== undefined) this.expected = expected;
    if (actual !== undefined) this.actual = actual;
  }
}

export function computeHeaderBytes(bufInput) {
  const buf = Buffer.isBuffer(bufInput) ? bufInput : Buffer.from(bufInput ?? '', 'utf8');
  if (buf.byteLength === 0) return 0;
  const lfIdx = buf.indexOf(0x0a);
  const line1Buf = lfIdx === -1 ? buf : buf.subarray(0, lfIdx);
  const line1 = line1Buf.toString('utf8');
  if (!HEADER_LINE_REGEX.test(line1)) {
    return 0;
  }
  return lfIdx === -1 ? buf.byteLength : lfIdx + 1;
}

/**
 * Compute byte range [start, end) covering the leading `## Summary` section
 * within a UTF-8 LF Markdown buffer. Returns null when absent or empty.
 */
export function computeSummaryRange(bufInput) {
  const buf = Buffer.isBuffer(bufInput) ? bufInput : Buffer.from(bufInput ?? '', 'utf8');
  if (buf.byteLength === 0) return null;

  const headerBytes = computeHeaderBytes(buf);
  let pos = headerBytes;
  let fence = null;
  let summaryStart = -1;
  let summaryEnd = -1;

  while (pos < buf.byteLength) {
    const nextLf = buf.indexOf(0x0a, pos);
    const lineEnd = nextLf === -1 ? buf.byteLength : nextLf;
    const line = buf.subarray(pos, lineEnd).toString('utf8');

    const fenceMatch = FENCE_OPEN_RE.exec(line);
    if (fence !== null) {
      if (fenceMatch && fenceMatch[1][0] === fence.char && fenceMatch[1].length >= fence.length) {
        const rest = line.slice(fenceMatch[0].length).trim();
        if (rest.length === 0) {
          fence = null;
        }
      }
    } else if (fenceMatch) {
      const marker = fenceMatch[1];
      const rest = line.slice(fenceMatch[0].length).trim();
      if (!(marker[0] === '`' && rest.includes('`'))) {
        fence = { char: marker[0], length: marker.length };
      }
    } else if (summaryStart === -1) {
      if (SUMMARY_HEADING_RE.test(line)) {
        summaryStart = pos;
      }
    } else if (SECTION_END_HEADING_RE.test(line)) {
      summaryEnd = pos;
      break;
    }

    if (nextLf === -1) {
      break;
    }
    pos = nextLf + 1;
  }

  if (summaryStart === -1) {
    return null;
  }
  if (summaryEnd === -1) {
    summaryEnd = buf.byteLength;
  }

  // Trim trailing blank lines / LF bytes while preserving a valid non-empty range.
  while (summaryEnd > summaryStart && buf[summaryEnd - 1] === 0x0a) {
    summaryEnd -= 1;
  }

  if (summaryEnd <= summaryStart || summaryEnd > buf.byteLength) {
    return null;
  }
  return [summaryStart, summaryEnd];
}

export function verifyEntryDigest(bufInput, expectedSha256, label = 'entry') {
  if (expectedSha256 === undefined || expectedSha256 === null || expectedSha256 === '') {
    return true;
  }
  if (typeof expectedSha256 !== 'string' || !SHA256_HEX_RE.test(expectedSha256)) {
    throw new ByteRangeError(`Invalid expected sha256 digest for '${label}'`, {
      code: 'KB_ENTRY_DIGEST_MISMATCH',
      statusCode: 502,
      expected: String(expectedSha256),
    });
  }
  const buf = Buffer.isBuffer(bufInput) ? bufInput : Buffer.from(bufInput);
  const actual = crypto.createHash('sha256').update(buf).digest('hex');
  const expected = expectedSha256.toLowerCase();
  const actualBuf = Buffer.from(actual, 'hex');
  const expectedBuf = Buffer.from(expected, 'hex');
  if (actualBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(actualBuf, expectedBuf)) {
    throw new ByteRangeError(
      `Entry digest mismatch for '${label}': expected ${expected}, got ${actual}`,
      {
        code: 'KB_ENTRY_DIGEST_MISMATCH',
        statusCode: 502,
        expected,
        actual,
      }
    );
  }
  return true;
}

export function parseHttpRangeHeader(rangeHeader, totalBytes) {
  if (typeof rangeHeader !== 'string' || rangeHeader.trim().length === 0) {
    return null;
  }
  const match = /^bytes=(\d*)-(\d*)$/i.exec(rangeHeader.trim());
  if (!match) {
    return null;
  }
  const [, rawStart, rawEnd] = match;
  if (rawStart === '' && rawEnd === '') {
    return null;
  }
  if (!Number.isInteger(totalBytes) || totalBytes <= 0) {
    return { unsatisfiable: true };
  }

  if (rawStart === '') {
    const suffixLen = Number(rawEnd);
    if (!Number.isSafeInteger(suffixLen) || suffixLen <= 0) {
      return { unsatisfiable: true };
    }
    const start = Math.max(0, totalBytes - suffixLen);
    return { start, end: totalBytes - 1 };
  }

  const start = Number(rawStart);
  if (!Number.isSafeInteger(start) || start < 0 || start >= totalBytes) {
    return { unsatisfiable: true };
  }

  if (rawEnd === '') {
    return { start, end: totalBytes - 1 };
  }

  const requestedEnd = Number(rawEnd);
  if (!Number.isSafeInteger(requestedEnd) || requestedEnd < start) {
    return { unsatisfiable: true };
  }

  return { start, end: Math.min(requestedEnd, totalBytes - 1) };
}

export function formatContentRange(start, end, totalBytes) {
  return `bytes ${start}-${end}/${totalBytes}`;
}

export function parseContentRangeHeader(headerValue) {
  if (typeof headerValue !== 'string') return null;
  const match = /^bytes[ \t]+(\d+)-(\d+)\/(\d+|\*)$/i.exec(headerValue.trim());
  if (!match) return null;
  const start = Number(match[1]);
  const end = Number(match[2]);
  const total = match[3] === '*' ? null : Number(match[3]);
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || end < start) {
    return null;
  }
  if (total !== null && (!Number.isSafeInteger(total) || end >= total)) {
    return null;
  }
  return { start, end, total };
}

export function readFileRange(filePath, start, end, opts = {}) {
  if (typeof filePath !== 'string' || filePath.length === 0 || filePath.includes('\0')) {
    throw new ByteRangeError('filePath must be a non-empty path without null bytes');
  }
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || end < start) {
    throw new ByteRangeError(`Invalid byte range [${start}, ${end})`);
  }

  const fsImpl = opts.fs ?? fs;
  const length = end - start;
  if (length === 0) {
    return { buffer: Buffer.alloc(0), bytesRead: 0, start, end: start };
  }

  const fd = fsImpl.openSync(filePath, 'r');
  try {
    const buffer = Buffer.allocUnsafe(length);
    let offset = 0;
    while (offset < length) {
      const read = fsImpl.readSync(fd, buffer, offset, length - offset, start + offset);
      if (read === 0) break;
      offset += read;
    }
    const sliced = offset === length ? buffer : buffer.subarray(0, offset);
    return {
      buffer: sliced,
      bytesRead: offset,
      start,
      end: start + offset,
    };
  } finally {
    fsImpl.closeSync(fd);
  }
}

async function fetchRangeSlice(source, start, end, opts = {}) {
  if (typeof source === 'string') {
    const res = readFileRange(source, start, end, opts);
    return { ...res, status: 206 };
  }

  if (typeof source === 'function') {
    const rangeHeader = `bytes=${start}-${end - 1}`;
    const response = await source({ start, end, inclusiveEnd: end - 1, rangeHeader });
    if (!response || typeof response.status !== 'number') {
      throw new ByteRangeError('Range fetcher must return an object with numeric status', {
        code: 'KB_BYTE_RANGE_ERROR',
        statusCode: 502,
      });
    }

    const rawBuf = response.buffer
      ? Buffer.from(response.buffer)
      : Buffer.from(await response.arrayBuffer());

    if (response.status === 206) {
      const contentRangeHeader =
        typeof response.headers?.get === 'function'
          ? response.headers.get('content-range')
          : response.headers?.['content-range'] ?? response.headers?.['Content-Range'];
      if (contentRangeHeader) {
        const parsed = parseContentRangeHeader(String(contentRangeHeader));
        if (!parsed || parsed.start !== start) {
          throw new ByteRangeError(
            `Unexpected Content-Range header '${String(contentRangeHeader)}' for ${rangeHeader}`,
            { code: 'KB_BYTE_RANGE_MISMATCH', statusCode: 502 }
          );
        }
      }
      return {
        buffer: rawBuf,
        bytesRead: rawBuf.byteLength,
        start,
        end: start + rawBuf.byteLength,
        status: 206,
      };
    }

    if (response.status === 200) {
      const sliced = rawBuf.subarray(start, Math.min(end, rawBuf.byteLength));
      return {
        buffer: sliced,
        bytesRead: rawBuf.byteLength,
        start,
        end: start + sliced.byteLength,
        status: 200,
      };
    }

    throw new ByteRangeError(`Byte-range request failed with status ${response.status}`, {
      code: 'KB_BYTE_RANGE_HTTP_ERROR',
      statusCode: response.status,
    });
  }

  throw new ByteRangeError('source must be a filesystem path string or async range fetcher');
}

export async function readHeaderSlice(source, hashRow, opts = {}) {
  if (!hashRow || typeof hashRow !== 'object') {
    throw new ByteRangeError('hashRow is required for readHeaderSlice');
  }
  const headerBytes = hashRow.headerBytes;
  if (!Number.isInteger(headerBytes) || headerBytes < 0) {
    throw new ByteRangeError(`Invalid hashRow.headerBytes: ${String(headerBytes)}`);
  }

  if (headerBytes === 0) {
    return {
      header: null,
      buffer: Buffer.alloc(0),
      bytesRead: 0,
      headerBytes: 0,
      status: 0,
      mode: 'sidecar',
    };
  }

  const sliceRes = await fetchRangeSlice(source, 0, headerBytes, opts);
  const parsed = parseLine1Header(sliceRes.buffer, { packId: opts.packId });
  if (opts.packId) {
    validateEntryId(opts.packId, parsed.header.id);
  }
  return {
    header: parsed.header,
    buffer: sliceRes.buffer,
    bytesRead: sliceRes.bytesRead,
    headerBytes,
    status: sliceRes.status,
    mode: 'inline',
  };
}

export async function readSummarySlice(source, hashRow, opts = {}) {
  const range = hashRow?.summaryRange;
  const maxByte = Number.isInteger(hashRow?.byteLength) ? hashRow.byteLength : null;
  if (
    Array.isArray(range) &&
    range.length === 2 &&
    Number.isInteger(range[0]) &&
    Number.isInteger(range[1]) &&
    range[0] >= 0 &&
    range[0] < range[1] &&
    (maxByte === null || range[1] <= maxByte)
  ) {
    const [start, end] = range;
    const sliceRes = await fetchRangeSlice(source, start, end, opts);
    return {
      summaryMd: sliceRes.buffer.toString('utf8'),
      summaryRange: [start, end],
      bytesRead: sliceRes.bytesRead,
      fallback: false,
      status: sliceRes.status,
    };
  }

  let fallbackText = typeof opts.fallbackContent === 'string' ? opts.fallbackContent : null;
  let bytesRead = 0;
  let status = 0;
  if (fallbackText === null && opts.allowFallbackRead !== false) {
    if (typeof source === 'string') {
      const fsImpl = opts.fs ?? fs;
      const fullBuf = fsImpl.readFileSync(source);
      bytesRead = fullBuf.byteLength;
      if (hashRow?.sha256 && opts.verifyDigest !== false) {
        verifyEntryDigest(fullBuf, hashRow.sha256, hashRow.id ?? source);
      }
      fallbackText = fullBuf.toString('utf8');
      status = 200;
    } else if (typeof source === 'function' && Number.isInteger(hashRow?.byteLength) && hashRow.byteLength > 0) {
      const fullRes = await fetchRangeSlice(source, 0, hashRow.byteLength, opts);
      bytesRead = fullRes.bytesRead;
      status = fullRes.status;
      if (hashRow?.sha256 && opts.verifyDigest !== false && fullRes.bytesRead === hashRow.byteLength) {
        verifyEntryDigest(fullRes.buffer, hashRow.sha256, hashRow.id ?? 'entry');
      }
      fallbackText = fullRes.buffer.toString('utf8');
    }
  }

  return {
    summaryMd: fallbackText !== null ? deriveSummary(fallbackText) : '',
    summaryRange: null,
    bytesRead,
    fallback: true,
    status,
  };
}
