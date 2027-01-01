#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  PHRASES_MAX_ITEMS,
  TITLE_MAX_LENGTH,
  validateSchema,
} from '../src/core/schemas.mjs';

export const PROSE_KEYS = Object.freeze([
  'body',
  'bodyMd',
  'content',
  'description',
  'summary',
  'notes',
  'abstract',
  'excerpt',
  'snippet',
  'text',
  'reason',
]);
export const HEADER_LINE_REGEX = /^<!-- kb: (\{.*\}) -->$/;
export const ENTRY_DENSITY_MAX_BYTES = 250;
export const LINK_ROW_MAX_BYTES = 160;
export const LINK_HARD_MAX_BYTES = 256;
export const PROVENANCE_ROW_MAX_BYTES = 512;
export const TOMBSTONE_MAX_BYTES = 256;
export const ROLLUP_WITHOUT_IDS_MAX_BYTES = 128;

export const PROVENANCE_SCALAR_KEYS = Object.freeze([
  'evidenceTier',
  'sourceRef',
  'observedAt',
  'versionScope',
  'sourceTrust',
  'sha256',
]);
const PROVENANCE_SCALAR_KEY_SET = new Set(PROVENANCE_SCALAR_KEYS);

const PROSE_KEY_SET = new Set(PROSE_KEYS);
const SCHEMA_BY_FILE = Object.freeze({
  'pack.json': 'pack',
  'rom.json': 'rom',
  'bootstrap.json': 'bootstrapManifest',
  'index/entries.jsonl': 'indexEntry',
  'index/categories.jsonl': 'indexCategory',
  'index/tags.jsonl': 'indexTag',
  'index/phrases.jsonl': 'indexPhrase',
  'index/provenance.jsonl': 'provenanceRow',
  'provenance.jsonl': 'provenanceRow',
  'index/tombstones.jsonl': 'tombstone',
  'tombstones.jsonl': 'tombstone',
  'repos.jsonl': 'repoEdge',
  'index/repos.jsonl': 'repoEdge',
  'sources.jsonl': 'source',
  'endpoints.jsonl': 'endpoint',
  'catalog.json': 'catalog',
  'daemon.config.json': 'daemonConfig',
  'daemon.json': 'daemonMetadata',
  'bindings.jsonl': 'instanceBinding',
});

function relPosix(root, abs) {
  return path.relative(root, abs).split(path.sep).join('/');
}

function collectFiles(root, dir = root, out = []) {
  if (!fs.existsSync(dir)) return out;
  const names = fs.readdirSync(dir).sort();
  for (const name of names) {
    if (name === '.git' || name === 'node_modules') continue;
    const abs = path.join(dir, name);
    const stat = fs.lstatSync(abs);
    if (stat.isSymbolicLink()) continue;
    if (stat.isDirectory()) collectFiles(root, abs, out);
    else if (stat.isFile()) out.push(abs);
  }
  return out;
}

function looksLikeProseSentence(value) {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (trimmed.length === 0) return false;
  const words = trimmed.split(/\s+/);
  return words.length >= 4 || (words.length >= 2 && /[.!?]$/.test(trimmed));
}

function scanJsonValue(value, pointer, relFile, findings, prosePaths) {
  if (typeof value === 'string') {
    if (/\r|\n/.test(value)) {
      findings.push({
        rule: 'newline-in-string',
        file: relFile,
        path: pointer,
        message: 'string value must not contain CR or LF',
      });
    }
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      scanJsonValue(value[i], `${pointer}[${i}]`, relFile, findings, prosePaths);
    }
    return;
  }
  if (value === null || typeof value !== 'object') return;
  for (const key of Object.keys(value)) {
    const childPath = `${pointer}.${key}`;
    if (PROSE_KEY_SET.has(key)) {
      prosePaths.add(childPath);
      findings.push({
        rule: 'prose-key',
        file: relFile,
        path: childPath,
        message: `prose key '${key}' is not allowed in persisted JSON`,
      });
    } else if (
      PROVENANCE_SCALAR_KEY_SET.has(key) &&
      typeof value[key] === 'string' &&
      looksLikeProseSentence(value[key])
    ) {
      prosePaths.add(childPath);
      findings.push({
        rule: 'prose-value',
        file: relFile,
        path: childPath,
        message: `prose sentence is not allowed in scalar provenance key '${key}'`,
      });
    }
    scanJsonValue(value[key], childPath, relFile, findings, prosePaths);
  }
}

function schemaRuleFor(error, schemaName) {
  const message = String(error?.message ?? '');
  const errorPath = String(error?.path ?? '');
  if (errorPath.endsWith('.title') && message.includes('length')) return 'title-length';
  if (errorPath.includes('.phrases[') && message.includes('length')) return 'phrase-length';
  if (errorPath.endsWith('.phrases') && message.includes('at most')) return 'phrase-count';
  if (message.includes('additional property')) return 'schema-invalid';
  return 'schema-invalid';
}

function validateRow(schemaName, value, relFile, findings, prosePaths, pointer = '$') {
  if (!schemaName) return;
  const result = validateSchema(schemaName, value);
  if (result.ok) return;
  for (const error of result.errors) {
    if (prosePaths.has(`${pointer === '$' ? '$' : pointer}${String(error.path).slice(1)}`)) continue;
    const fullPath = pointer === '$' ? error.path : `${pointer}${String(error.path).slice(1)}`;
    if (prosePaths.has(fullPath)) continue;
    findings.push({
      rule: schemaRuleFor(error, schemaName),
      file: relFile,
      path: fullPath,
      message: `${schemaName}: ${error.message}`,
    });
  }
}

function parseJsonlRows(text) {
  return text
    .split('\n')
    .filter((line) => line.trim().length > 0)
    .map((line) => JSON.parse(line));
}

function lintMarkdownHeader(absPath, packDir, findings) {
  const relFile = relPosix(packDir, absPath);
  const raw = fs.readFileSync(absPath, 'utf8');
  const firstLine = raw.split('\n', 1)[0];
  const match = HEADER_LINE_REGEX.exec(firstLine);
  if (!match) {
    findings.push({
      rule: 'header-missing',
      file: relFile,
      path: '$',
      message: 'line 1 must be a kb header comment',
    });
    return;
  }
  let parsed;
  try {
    parsed = JSON.parse(match[1]);
  } catch (err) {
    findings.push({
      rule: 'header-invalid',
      file: relFile,
      path: '$',
      message: `header JSON syntax error: ${err.message}`,
    });
    return;
  }
  const prosePaths = new Set();
  scanJsonValue(parsed, '$', relFile, findings, prosePaths);
  if (typeof parsed?.title === 'string' && parsed.title.length > TITLE_MAX_LENGTH) {
    findings.push({
      rule: 'title-length',
      file: relFile,
      path: '$.title',
      message: `title exceeds ${TITLE_MAX_LENGTH} characters`,
    });
  }
  if (Array.isArray(parsed?.phrases) && parsed.phrases.length > PHRASES_MAX_ITEMS) {
    findings.push({
      rule: 'phrase-count',
      file: relFile,
      path: '$.phrases',
      message: `phrases exceeds ${PHRASES_MAX_ITEMS} items`,
    });
  }
  validateRow('header', parsed, relFile, findings, prosePaths);
}

function readJsonRows(absPath) {
  const text = fs.readFileSync(absPath, 'utf8');
  if (absPath.endsWith('.json')) {
    const parsed = JSON.parse(text);
    return Array.isArray(parsed) ? parsed : [parsed];
  }
  return parseJsonlRows(text);
}

function checkDensity(packDir, findings) {
  const entriesPath = path.join(packDir, 'index', 'entries.jsonl');
  if (fs.existsSync(entriesPath)) {
    try {
      const rows = readJsonRows(entriesPath);
      let total = 0;
      for (const row of rows) {
        const copy = { ...row };
        delete copy.sha256;
        delete copy.byteLength;
        total += Buffer.byteLength(JSON.stringify(copy), 'utf8');
      }
      const density = total / Math.max(rows.length, 1);
      if (density > ENTRY_DENSITY_MAX_BYTES) {
        findings.push({
          rule: 'entry-density',
          file: 'index/entries.jsonl',
          path: '$',
          message: `average entry row density ${density.toFixed(1)} B exceeds ${ENTRY_DENSITY_MAX_BYTES} B`,
        });
      }
    } catch {
      // JSON syntax errors are reported by the row scanner.
    }
  }

  for (const kind of ['categories', 'tags', 'phrases']) {
    const rollupPath = path.join(packDir, 'index', `${kind}.jsonl`);
    if (!fs.existsSync(rollupPath)) continue;
    try {
      const rows = readJsonRows(rollupPath);
      for (const row of rows) {
        if (!row || !Array.isArray(row.ids) || row.count !== row.ids.length) {
          findings.push({
            rule: 'rollup-count',
            file: `index/${kind}.jsonl`,
            path: '$',
            message: 'rollup count must equal ids.length',
          });
        }
        const copy = { ...row };
        delete copy.ids;
        if (Buffer.byteLength(JSON.stringify(copy), 'utf8') > ROLLUP_WITHOUT_IDS_MAX_BYTES) {
          findings.push({
            rule: 'rollup-density',
            file: `index/${kind}.jsonl`,
            path: '$',
            message: `rollup row without ids exceeds ${ROLLUP_WITHOUT_IDS_MAX_BYTES} B`,
          });
        }
      }
    } catch {
      // JSON syntax errors are reported by the row scanner.
    }
  }

  const linksPath = path.join(packDir, 'index', 'links.jsonl');
  if (fs.existsSync(linksPath)) {
    try {
      const raw = fs.readFileSync(linksPath);
      const rows = readJsonRows(linksPath);
      const avg = raw.byteLength / Math.max(rows.length, 1);
      if (avg > LINK_ROW_MAX_BYTES) {
        findings.push({
          rule: 'link-density',
          file: 'index/links.jsonl',
          path: '$',
          message: `average link row size ${avg.toFixed(1)} B exceeds ${LINK_ROW_MAX_BYTES} B`,
        });
      }
      for (const row of rows) {
        if (Buffer.byteLength(JSON.stringify(row), 'utf8') > LINK_HARD_MAX_BYTES) {
          findings.push({
            rule: 'link-row-length',
            file: 'index/links.jsonl',
            path: '$',
            message: `link row exceeds ${LINK_HARD_MAX_BYTES} B`,
          });
        }
      }
    } catch {
      // JSON syntax errors are reported by the row scanner.
    }
  }

  for (const rel of ['tombstones.jsonl', 'index/tombstones.jsonl']) {
    const tsPath = path.join(packDir, ...rel.split('/'));
    if (!fs.existsSync(tsPath)) continue;
    try {
      for (const row of readJsonRows(tsPath)) {
        if (Buffer.byteLength(JSON.stringify(row), 'utf8') > TOMBSTONE_MAX_BYTES) {
          findings.push({
            rule: 'tombstone-density',
            file: rel,
            path: '$',
            message: `tombstone row exceeds ${TOMBSTONE_MAX_BYTES} B`,
          });
        }
      }
    } catch {
      // JSON syntax errors are reported by the row scanner.
    }
  }

  for (const rel of ['provenance.jsonl', 'index/provenance.jsonl']) {
    const provPath = path.join(packDir, ...rel.split('/'));
    if (!fs.existsSync(provPath)) continue;
    try {
      for (const row of readJsonRows(provPath)) {
        if (Buffer.byteLength(JSON.stringify(row), 'utf8') > PROVENANCE_ROW_MAX_BYTES) {
          findings.push({
            rule: 'provenance-density',
            file: rel,
            path: '$',
            message: `provenance row exceeds ${PROVENANCE_ROW_MAX_BYTES} B`,
          });
        }
      }
    } catch {
      // JSON syntax errors are reported by the row scanner.
    }
  }
}

export function lintPack(packDir) {
  const root = path.resolve(packDir);
  const findings = [];
  const files = collectFiles(root);
  for (const abs of files) {
    const rel = relPosix(root, abs);
    if (rel.endsWith('.md')) {
      lintMarkdownHeader(abs, root, findings);
      continue;
    }
    if (!rel.endsWith('.json') && !rel.endsWith('.jsonl')) continue;
    let rows;
    try {
      rows = readJsonRows(abs);
    } catch (err) {
      findings.push({
        rule: 'json-syntax',
        file: rel,
        path: '$',
        message: `invalid JSON: ${err.message}`,
      });
      continue;
    }
    const schemaName = SCHEMA_BY_FILE[rel] ?? SCHEMA_BY_FILE[path.basename(rel)] ?? null;
    for (const row of rows) {
      const prosePaths = new Set();
      scanJsonValue(row, '$', rel, findings, prosePaths);
      validateRow(schemaName, row, rel, findings, prosePaths);
    }
  }
  checkDensity(root, findings);
  return { ok: findings.length === 0, packDir: root, filesScanned: files.length, findings };
}

function parseArgs(argv) {
  const args = { dir: null, dogfood: false, json: false };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--dir' && i + 1 < argv.length) {
      args.dir = argv[i + 1];
      i += 1;
    } else if (token === '--dogfood') {
      args.dogfood = true;
    } else if (token === '--json') {
      args.json = true;
    } else if (token === '--help' || token === '-h') {
      args.help = true;
    } else {
      throw new Error(`Unknown argument: ${token}`);
    }
  }
  return args;
}

const REPO_ROOT = fileURLToPath(new URL('../', import.meta.url));
const DEFAULT_TARGET = path.join(REPO_ROOT, 'test', 'fixtures', 'prose-lint', 'clean');

export function runProseLint(argv = process.argv.slice(2), env = process.env) {
  const args = parseArgs(argv);
  if (args.help) return { help: true };
  let target;
  if (args.dogfood) {
    if (typeof env.KB_DOCS_PACK !== 'string' || env.KB_DOCS_PACK.trim().length === 0) {
      throw new Error('--dogfood requires KB_DOCS_PACK=<path>');
    }
    target = path.resolve(env.KB_DOCS_PACK);
  } else {
    target = args.dir !== null ? path.resolve(args.dir) : DEFAULT_TARGET;
  }
  const result = lintPack(target);
  return { ...result, json: args.json === true, target };
}

const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  try {
    const result = runProseLint();
    if (result.help) {
      console.log('Usage: node scripts/check-prose-in-json.mjs [--dir <pack>] [--dogfood] [--json]');
      process.exit(0);
    }
    if (result.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (result.ok) {
      console.log(`check-prose-in-json: OK (${result.filesScanned} files, 0 findings)`);
    } else {
      console.error(`check-prose-in-json: FAILED (${result.findings.length} finding(s))`);
      for (const finding of result.findings) {
        console.error(`  [${finding.rule}] ${finding.file} ${finding.path}: ${finding.message}`);
      }
    }
    process.exit(result.ok ? 0 : 1);
  } catch (err) {
    console.error(`check-prose-in-json: ERROR ${err.message}`);
    process.exit(1);
  }
}
