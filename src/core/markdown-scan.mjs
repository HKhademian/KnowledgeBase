import { HEADER_LINE_REGEX } from './header.mjs';

const FENCE_OPEN_RE = /^ {0,3}(`{3,}|~{3,})/;
const ATX_HEADING_RE = /^ {0,3}(#{1,6})(?:[ \t]+(.*?))?[ \t]*$/;
const INDENTED_CODE_RE = /^(?: {4}|\t)/;

function slugifyHeading(raw) {
  const base = String(raw ?? '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return base.length > 0 ? base : 'section';
}

function stripHeadingMarks(raw) {
  return String(raw ?? '').replace(/[ \t]+#+[ \t]*$/g, '').trim();
}

/**
 * Shared Markdown scanner. Treats line 1 as the kb header iff it matches the
 * line-1 header pattern, skips fenced and indented code blocks, and records
 * ATX headings with original 1-based file line numbers and deterministic
 * duplicate slugs.
 */
export function scanMarkdown(text) {
  if (typeof text !== 'string') {
    throw new TypeError('scanMarkdown expects a string');
  }
  const lines = text.split('\n');
  const hasHeader = lines.length > 0 && HEADER_LINE_REGEX.test(lines[0]);
  const headings = [];
  const bodyLines = [];
  const slugCounts = new Map();
  let fence = null;
  let inIndentedCode = false;
  let previousBlank = true;

  for (let i = 0; i < lines.length; i += 1) {
    const lineIndex = i;
    const lineNumber = i + 1;
    const line = lines[lineIndex];

    if (lineNumber === 1 && hasHeader) {
      previousBlank = false;
      continue;
    }

    const fenceMatch = FENCE_OPEN_RE.exec(line);
    if (fence !== null) {
      if (fenceMatch) {
        const marker = fenceMatch[1];
        if (marker[0] === fence.char && marker.length >= fence.length) {
          const rest = line.slice(fenceMatch[0].length).trim();
          if (rest.length === 0) {
            fence = null;
          }
        }
      }
      previousBlank = false;
      continue;
    }

    if (fenceMatch) {
      const marker = fenceMatch[1];
      const rest = line.slice(fenceMatch[0].length).trim();
      if (marker[0] === '`' && rest.includes('`')) {
        // Not a valid backtick fence opener when info string contains a backtick.
      } else {
        fence = { char: marker[0], length: marker.length };
        inIndentedCode = false;
        previousBlank = false;
        continue;
      }
    }

    if (inIndentedCode) {
      if (line.trim().length === 0 || INDENTED_CODE_RE.test(line)) {
        previousBlank = line.trim().length === 0;
        continue;
      }
      inIndentedCode = false;
    }

    if (line.trim().length === 0) {
      previousBlank = true;
      continue;
    }

    if (previousBlank && INDENTED_CODE_RE.test(line)) {
      inIndentedCode = true;
      previousBlank = false;
      continue;
    }

    previousBlank = false;
    bodyLines.push({ line: lineNumber, text: line });
    const headingMatch = ATX_HEADING_RE.exec(line);
    if (headingMatch) {
      const level = headingMatch[1].length;
      const title = stripHeadingMarks(headingMatch[2] ?? '');
      const baseSlug = slugifyHeading(title);
      const count = (slugCounts.get(baseSlug) ?? 0) + 1;
      slugCounts.set(baseSlug, count);
      const slug = count === 1 ? baseSlug : `${baseSlug}-${count}`;
      headings.push({ level, slug, line: lineNumber });
    }
  }

  return {
    hasHeader,
    lines,
    headings,
    bodyLines,
  };
}

export function extractSection(text, slug) {
  const scan = scanMarkdown(text);
  const targetIdx = scan.headings.findIndex((h) => h.slug === slug);
  if (targetIdx === -1) return null;
  const target = scan.headings[targetIdx];
  let endLine = scan.lines.length;
  for (let i = targetIdx + 1; i < scan.headings.length; i += 1) {
    if (scan.headings[i].level <= target.level) {
      endLine = scan.headings[i].line - 1;
      break;
    }
  }
  const content = scan.lines.slice(target.line - 1, endLine).join('\n');
  return {
    heading: target,
    startLine: target.line,
    endLine,
    content,
  };
}

export function extractLineRange(text, startLine, endLine) {
  const lines = text.split('\n');
  const start = Math.max(1, Number.isInteger(startLine) ? startLine : 1);
  const end = Math.min(lines.length, Number.isInteger(endLine) ? endLine : lines.length);
  if (end < start) return '';
  return lines.slice(start - 1, end).join('\n');
}

/**
 * Derive a short single-paragraph summary from the first paragraph of the
 * Markdown body. This module is the only place that derives a summary.
 */
export function deriveSummary(text) {
  if (typeof text !== 'string') return '';
  const scan = scanMarkdown(text);
  const startIndex = scan.hasHeader ? 1 : 0;
  const paragraph = [];
  let fence = null;
  let inIndentedCode = false;
  let previousBlank = true;
  for (let i = startIndex; i < scan.lines.length; i += 1) {
    const line = scan.lines[i];
    const fenceMatch = FENCE_OPEN_RE.exec(line);
    if (fence !== null) {
      if (fenceMatch && fenceMatch[1][0] === fence.char && fenceMatch[1].length >= fence.length) {
        fence = null;
      }
      continue;
    }
    if (fenceMatch) {
      if (paragraph.length > 0) break;
      fence = { char: fenceMatch[1][0], length: fenceMatch[1].length };
      previousBlank = false;
      continue;
    }
    if (inIndentedCode) {
      if (line.trim().length === 0 || INDENTED_CODE_RE.test(line)) continue;
      inIndentedCode = false;
      if (paragraph.length > 0) break;
    }
    if (line.trim().length === 0) {
      previousBlank = true;
      if (paragraph.length > 0) break;
      continue;
    }
    if (previousBlank && INDENTED_CODE_RE.test(line)) {
      inIndentedCode = true;
      previousBlank = false;
      continue;
    }
    previousBlank = false;
    if (ATX_HEADING_RE.test(line)) {
      if (paragraph.length > 0) break;
      continue;
    }
    paragraph.push(line.trim());
  }
  return paragraph.join(' ').replace(/\s+/g, ' ').trim();
}

export { HEADER_LINE_REGEX };
