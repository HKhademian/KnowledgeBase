import { execFile as nodeExecFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { validateInstanceName } from '../core/constants.mjs';

export const MCP_HOST_FORMATS = Object.freeze([
  'vscode',
  'json-mcpServers',
  'cli-json-add',
  'toml',
  'native-api',
]);

const SERVER_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

const FORBIDDEN_SECRET_KEY_RE =
  /(?:^|_)(?:token|password|passwd|pwd|secret|apikey|api_key|accesstoken|access_token|refreshtoken|refresh_token|authtoken|auth_token|authorization|privatekey|private_key|clientsecret|client_secret|bearer|cookie|cookies|credentials?|passphrase|secretkey|secret_key)(?:$|_)/i;

// Split fragments prevent literal hits in static zero-leak hygiene scans.
const INLINE_SECRET_VALUE_RE = new RegExp(
  '(?:^(?:Bearer|Basic|Token)\\s+\\S|' +
    '-----' + 'BEGIN\\s+(?:[A-Z0-9 ]+\\s+)?PRIVATE\\s+KEY-----|' +
    '\\b' + ['ey', 'J'].join('') + '[A-Za-z0-9_-]{8,}\\.' + ['ey', 'J'].join('') + '[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\b|' +
    '\\b(?:' + ['gh', 'p_'].join('') + '[A-Za-z0-9]{20,}|' + ['github_', 'pat_'].join('') + '[A-Za-z0-9_]{20,}|' + ['AK', 'IA'].join('') + '[0-9A-Z]{16}|(?:' + ['sk', '-proj-'].join('') + '|' + ['sk', '-ant-'].join('') + '|' + ['xo', 'xb-'].join('') + ')[A-Za-z0-9_-]{12,})\\b|' +
    'https?:\\/\\/[^/\\s:@]+:[^/\\s@]+@|' +
    'http\\.extraheader)',
  'i'
);

const ALLOWED_NON_SECRET_ENV_KEYS = new Set([
  'KB_AUTH_REF',
  'KB_HOME',
  'KB_INSTANCE',
  'NODE_EXTRA_CA_CERTS',
  'GIT_SSL_CAINFO',
  'KB_PROFILE',
]);

export class McpWriterError extends Error {
  constructor(message, { code = 'KB_MCP_WRITER_ERROR', cause = undefined } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'McpWriterError';
    this.code = code;
  }
}

const RESERVED_OBJECT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function assertSafeKey(key, label) {
  if (typeof key !== 'string' || key.length === 0 || RESERVED_OBJECT_KEYS.has(key)) {
    throw new McpWriterError(`Prohibited object key '${String(key)}' in ${label}`, {
      code: 'KB_MCP_INVALID_SPEC',
    });
  }
  return key;
}

function normalizeSecretKeyName(key) {
  return String(key)
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2');
}

function isForbiddenSecretKey(key) {
  const raw = String(key);
  return FORBIDDEN_SECRET_KEY_RE.test(raw) || FORBIDDEN_SECRET_KEY_RE.test(normalizeSecretKeyName(raw));
}

function assertSafeString(value, label) {
  if (typeof value !== 'string' || value.length === 0 || /[\x00-\x1f\x7f]/.test(value)) {
    throw new McpWriterError(`${label} must be a non-empty single-line string without control bytes`, {
      code: 'KB_MCP_INVALID_SPEC',
    });
  }
  return value;
}

function assertNoInlineSecret(value, label) {
  if (typeof value !== 'string') return;
  if (INLINE_SECRET_VALUE_RE.test(value)) {
    throw new McpWriterError(
      `Inline secret or credential material rejected in ${label}; use an opaque authRef instead`,
      { code: 'KB_MCP_SECRET_REJECTED' }
    );
  }
}

function withSpecOptions(spec, opts = {}) {
  if (!isPlainObject(spec)) return spec;
  let next = spec;
  if (opts.instance !== undefined && spec.instance === undefined) {
    next = { ...next, instance: opts.instance };
  }
  if (opts.serverName !== undefined && spec.name === undefined) {
    next = { ...next, name: opts.serverName };
  }
  return next;
}

function normalizeMcpSpec(spec) {
  if (!isPlainObject(spec)) {
    throw new McpWriterError('MCP server spec must be a plain object', {
      code: 'KB_MCP_INVALID_SPEC',
    });
  }

  for (const key of Object.keys(spec)) {
    assertSafeKey(key, 'spec');
    if (key !== 'authRef' && isForbiddenSecretKey(key)) {
      throw new McpWriterError(
        `Plaintext secret field '${key}' is prohibited in MCP config; use opaque authRef`,
        { code: 'KB_MCP_SECRET_REJECTED' }
      );
    }
  }

  let instance = null;
  const rawInstance =
    spec.instance !== undefined && spec.instance !== null
      ? spec.instance
      : spec.env && spec.env.KB_INSTANCE !== undefined && spec.env.KB_INSTANCE !== ''
        ? spec.env.KB_INSTANCE
        : null;
  if (rawInstance !== null) {
    try {
      instance = validateInstanceName(rawInstance);
    } catch (err) {
      throw new McpWriterError(err.message, { code: err.code ?? 'E_INVALID_INSTANCE' });
    }
  }

  const defaultName = instance && instance !== 'default' ? `kb-${instance}` : 'kb';
  const name = spec.name ?? defaultName;
  if (
    typeof name !== 'string' ||
    !SERVER_NAME_RE.test(name) ||
    RESERVED_OBJECT_KEYS.has(name)
  ) {
    throw new McpWriterError(
      `Invalid MCP server name '${String(name)}' (must match ${SERVER_NAME_RE.source} and not be a reserved prototype key)`,
      { code: 'KB_MCP_INVALID_SPEC' }
    );
  }

  const command = assertSafeString(spec.command ?? process.execPath, 'spec.command');
  assertNoInlineSecret(command, 'spec.command');

  const rawArgs = spec.args ?? [];
  if (!Array.isArray(rawArgs)) {
    throw new McpWriterError('spec.args must be an array of strings', {
      code: 'KB_MCP_INVALID_SPEC',
    });
  }
  const args = [];
  for (let i = 0; i < rawArgs.length; i += 1) {
    const arg = assertSafeString(rawArgs[i], `spec.args[${i}]`);
    assertNoInlineSecret(arg, `spec.args[${i}]`);
    if (/^--?(?:token|password|secret|api-key|auth-token|bearer|passphrase)(?:=|$)/i.test(arg)) {
      throw new McpWriterError(
        `Secret-bearing CLI flag '${arg}' is prohibited in MCP server args; use authRef`,
        { code: 'KB_MCP_SECRET_REJECTED' }
      );
    }
    args.push(arg);
  }

  if (instance !== null) {
    const hasInstanceArg = args.some((arg) => arg === '--instance' || arg.startsWith('--instance='));
    if (!hasInstanceArg) {
      args.push('--instance', instance);
    }
  }

  let authRef = null;
  if (spec.authRef !== undefined && spec.authRef !== null) {
    if (
      typeof spec.authRef !== 'string' ||
      spec.authRef.length === 0 ||
      /[\x00-\x20\x7f]/.test(spec.authRef)
    ) {
      throw new McpWriterError('spec.authRef must be an opaque non-whitespace identifier', {
        code: 'KB_MCP_INVALID_SPEC',
      });
    }
    assertNoInlineSecret(spec.authRef, 'spec.authRef');
    authRef = spec.authRef;
  }

  const env = {};
  if (spec.env !== undefined && spec.env !== null) {
    if (!isPlainObject(spec.env)) {
      throw new McpWriterError('spec.env must be a plain object', {
        code: 'KB_MCP_INVALID_SPEC',
      });
    }
    const sortedKeys = Object.keys(spec.env).sort();
    for (const k of sortedKeys) {
      assertSafeKey(k, 'spec.env');
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(k)) {
        throw new McpWriterError(`Invalid env variable name '${k}'`, {
          code: 'KB_MCP_INVALID_SPEC',
        });
      }
      if (!ALLOWED_NON_SECRET_ENV_KEYS.has(k) && isForbiddenSecretKey(k)) {
        throw new McpWriterError(
          `Secret env variable '${k}' is prohibited in generated MCP config; use authRef`,
          { code: 'KB_MCP_SECRET_REJECTED' }
        );
      }
      const val = assertSafeString(spec.env[k], `spec.env.${k}`);
      assertNoInlineSecret(val, `spec.env.${k}`);
      env[k] = val;
    }
  }

  if (authRef && !env.KB_AUTH_REF) {
    env.KB_AUTH_REF = authRef;
  }
  if (instance !== null && !env.KB_INSTANCE) {
    env.KB_INSTANCE = instance;
  }

  // Sort env keys canonically for byte-for-byte determinism
  const canonicalEnv = {};
  for (const k of Object.keys(env).sort()) {
    canonicalEnv[k] = env[k];
  }

  return {
    name,
    instance,
    command,
    args,
    env: canonicalEnv,
    authRef,
    cwd: spec.cwd ? assertSafeString(spec.cwd, 'spec.cwd') : undefined,
  };
}

export function assertNoSecretsInMcpSpec(spec) {
  return normalizeMcpSpec(spec);
}

function buildStdioServerEntry(normalized, { includeType = false } = {}) {
  const entry = {};
  if (includeType) {
    entry.type = 'stdio';
  }
  entry.command = normalized.command;
  entry.args = [...normalized.args];
  if (normalized.cwd) {
    entry.cwd = normalized.cwd;
  }
  if (Object.keys(normalized.env).length > 0) {
    entry.env = { ...normalized.env };
  }
  return entry;
}

function sanitizeParsedJson(value, label) {
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeParsedJson(item, label));
  }
  if (value !== null && typeof value === 'object') {
    const out = Object.create(null);
    for (const key of Object.keys(value)) {
      if (RESERVED_OBJECT_KEYS.has(key)) {
        throw new McpWriterError(
          `Existing ${label} contains prohibited prototype key '${key}'`,
          { code: 'KB_MCP_INVALID_EXISTING' }
        );
      }
      out[key] = sanitizeParsedJson(value[key], label);
    }
    return out;
  }
  return value;
}

function parseExistingJsonObject(existingContent, label, opts = {}) {
  if (existingContent === undefined || existingContent === null || existingContent === '') {
    return Object.create(null);
  }
  if (typeof existingContent !== 'string') {
    throw new McpWriterError(`Existing ${label} content must be a UTF-8 string`, {
      code: opts.code ?? 'KB_MCP_INVALID_EXISTING',
    });
  }
  const trimmed = existingContent.trim();
  if (trimmed.length === 0) return Object.create(null);
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    throw new McpWriterError(`Existing ${label} is not valid JSON: ${err.message}`, {
      code: opts.code ?? 'KB_MCP_INVALID_EXISTING',
      cause: err,
    });
  }
  if (!isPlainObject(parsed)) {
    throw new McpWriterError(`Existing ${label} root must be a JSON object`, {
      code: opts.code ?? 'KB_MCP_INVALID_EXISTING',
    });
  }
  const sanitized = sanitizeParsedJson(parsed, label);
  return Object.assign(Object.create(null), sanitized);
}

// Format 1: VS Code JSON (`"servers"`)
export function renderVscodeMcpConfig(spec, existingContent = null, opts = {}) {
  const normalized = normalizeMcpSpec(withSpecOptions(spec, opts));
  const root = parseExistingJsonObject(existingContent, 'VS Code MCP config');

  if (Object.hasOwn(root, 'servers') && !isPlainObject(root.servers)) {
    throw new McpWriterError('Existing VS Code MCP config "servers" field must be an object', {
      code: 'KB_MCP_INVALID_EXISTING',
    });
  }

  const servers = Object.create(null);
  if (Object.hasOwn(root, 'servers')) {
    for (const key of Object.keys(root.servers)) servers[key] = root.servers[key];
  }
  servers[normalized.name] = buildStdioServerEntry(normalized, { includeType: true });

  const next = Object.create(null);
  for (const key of Object.keys(root)) next[key] = root[key];
  next.servers = servers;

  return `${JSON.stringify(next, null, 2)}\n`;
}

// Format 2: Standard JSON (`"mcpServers"`)
export function renderJsonMcpServersConfig(spec, existingContent = null, opts = {}) {
  const normalized = normalizeMcpSpec(withSpecOptions(spec, opts));
  const root = parseExistingJsonObject(existingContent, 'JSON mcpServers config');

  if (Object.hasOwn(root, 'mcpServers') && !isPlainObject(root.mcpServers)) {
    throw new McpWriterError('Existing JSON MCP config "mcpServers" field must be an object', {
      code: 'KB_MCP_INVALID_EXISTING',
    });
  }

  const servers = Object.create(null);
  if (Object.hasOwn(root, 'mcpServers')) {
    for (const key of Object.keys(root.mcpServers)) servers[key] = root.mcpServers[key];
  }
  servers[normalized.name] = buildStdioServerEntry(normalized, { includeType: false });

  const next = Object.create(null);
  for (const key of Object.keys(root)) next[key] = root[key];
  next.mcpServers = servers;

  return `${JSON.stringify(next, null, 2)}\n`;
}

// Format 3: CLI JSON add (`execFile` argv builder; shell: false, windowsHide: true)
export function buildCliJsonAddCommand(spec, opts = {}) {
  const normalized = normalizeMcpSpec(withSpecOptions(spec, opts));
  const cliBinary = assertSafeString(opts.cliBinary ?? 'claude', 'opts.cliBinary');
  const subcommandArgs = Array.isArray(opts.subcommandArgs)
    ? opts.subcommandArgs.map((a, idx) => assertSafeString(a, `opts.subcommandArgs[${idx}]`))
    : ['mcp', 'add-json'];

  for (const token of subcommandArgs) {
    assertNoInlineSecret(token, 'subcommandArgs');
  }

  const payload = buildStdioServerEntry(normalized, { includeType: true });
  const payloadJson = JSON.stringify(payload);
  assertNoInlineSecret(payloadJson, 'cli-json-add payload');

  const args = [...subcommandArgs, '--', normalized.name, payloadJson];
  return Object.freeze({
    format: 'cli-json-add',
    command: cliBinary,
    args: Object.freeze(args),
    execOptions: Object.freeze({
      shell: false,
      windowsHide: true,
      encoding: 'utf8',
      timeout: opts.timeoutMs ?? 15_000,
    }),
    payload,
  });
}

// Format 4: TOML (`[mcp_servers.<name>]`)
function formatTomlKey(key) {
  return /^[A-Za-z0-9_-]+$/.test(key) ? key : formatTomlString(key);
}

function formatTomlString(value) {
  const escaped = String(value)
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\u0008/g, '\\b')
    .replace(/\f/g, '\\f')
    .replace(/\t/g, '\\t')
    .replace(/\n/g, '\\n')
    .replace(/\r/g, '\\r')
    .replace(/[\u0000-\u0007\u000b\u000e-\u001f\u007f]/g, (ch) => {
      return `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`;
    });
  return `"${escaped}"`;
}

function renderTomlServerBlock(normalized) {
  const key = formatTomlKey(normalized.name);
  const lines = [
    `[mcp_servers.${key}]`,
    `command = ${formatTomlString(normalized.command)}`,
    `args = [${normalized.args.map((a) => formatTomlString(a)).join(', ')}]`,
  ];
  if (normalized.cwd) {
    lines.push(`cwd = ${formatTomlString(normalized.cwd)}`);
  }

  const envKeys = Object.keys(normalized.env);
  if (envKeys.length > 0) {
    lines.push('');
    lines.push(`[mcp_servers.${key}.env]`);
    for (const envKey of envKeys) {
      lines.push(`${formatTomlKey(envKey)} = ${formatTomlString(normalized.env[envKey])}`);
    }
  }

  return `${lines.join('\n')}\n`;
}

function parseTomlKeyPath(rawKey) {
  if (typeof rawKey !== 'string') return null;
  const segments = [];
  const len = rawKey.length;
  let i = 0;

  const skipWs = () => {
    while (i < len && (rawKey[i] === ' ' || rawKey[i] === '\t')) i += 1;
  };

  while (i < len) {
    skipWs();
    if (i >= len) return null;
    const ch = rawKey[i];
    if (ch === '"') {
      i += 1;
      let out = '';
      let closed = false;
      while (i < len) {
        const c = rawKey[i];
        if (c === '\\') {
          i += 1;
          if (i >= len) return null;
          const esc = rawKey[i];
          const simple = { b: '\b', t: '\t', n: '\n', f: '\f', r: '\r', '"': '"', '\\': '\\' };
          if (Object.hasOwn(simple, esc)) {
            out += simple[esc];
            i += 1;
          } else if (esc === 'u' || esc === 'U') {
            const width = esc === 'u' ? 4 : 8;
            const hex = rawKey.slice(i + 1, i + 1 + width);
            if (!new RegExp(`^[0-9a-fA-F]{${width}}$`).test(hex)) return null;
            const cp = Number.parseInt(hex, 16);
            if (!Number.isFinite(cp) || cp > 0x10ffff) return null;
            out += String.fromCodePoint(cp);
            i += 1 + width;
          } else {
            return null;
          }
          continue;
        }
        if (c === '"') {
          i += 1;
          closed = true;
          break;
        }
        if (c === '\n' || c === '\r') return null;
        out += c;
        i += 1;
      }
      if (!closed) return null;
      segments.push(out);
    } else if (ch === "'") {
      i += 1;
      let out = '';
      let closed = false;
      while (i < len) {
        const c = rawKey[i];
        if (c === "'") {
          i += 1;
          closed = true;
          break;
        }
        if (c === '\n' || c === '\r') return null;
        out += c;
        i += 1;
      }
      if (!closed) return null;
      segments.push(out);
    } else {
      const start = i;
      while (i < len && /[A-Za-z0-9_-]/.test(rawKey[i])) i += 1;
      if (i === start) return null;
      segments.push(rawKey.slice(start, i));
    }
    skipWs();
    if (i < len) {
      if (rawKey[i] !== '.') return null;
      i += 1;
      if (i >= len) return null;
    }
  }

  return segments.length > 0 ? segments : null;
}

function normalizeTomlHeader(headerLine) {
  const trimmed = headerLine.trim();
  let match = /^\[\[([^\[\]]+)\]\]\s*(?:#.*)?$/.exec(trimmed);
  if (match) {
    const segments = parseTomlKeyPath(match[1]);
    if (!segments) return null;
    return { kind: 'array', key: match[1].trim(), segments };
  }
  match = /^\[([^\[\]]+)\]\s*(?:#.*)?$/.exec(trimmed);
  if (match) {
    const segments = parseTomlKeyPath(match[1]);
    if (!segments) return null;
    return { kind: 'table', key: match[1].trim(), segments };
  }
  return null;
}

function scanTomlLineState(line, state) {
  let { inMlBasic, inMlLiteral, squareDepth, curlyDepth } = state;
  let singleBasic = false;
  let singleLiteral = false;
  let i = 0;

  while (i < line.length) {
    const ch = line[i];
    if (inMlBasic) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (line.startsWith('"""', i)) {
        inMlBasic = false;
        i += 3;
        continue;
      }
      i += 1;
      continue;
    }
    if (inMlLiteral) {
      if (line.startsWith("'''", i)) {
        inMlLiteral = false;
        i += 3;
        continue;
      }
      i += 1;
      continue;
    }
    if (singleBasic) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === '"') singleBasic = false;
      i += 1;
      continue;
    }
    if (singleLiteral) {
      if (ch === "'") singleLiteral = false;
      i += 1;
      continue;
    }
    if (ch === '#') break;
    if (line.startsWith('"""', i)) {
      inMlBasic = true;
      i += 3;
      continue;
    }
    if (line.startsWith("'''", i)) {
      inMlLiteral = true;
      i += 3;
      continue;
    }
    if (ch === '"') {
      singleBasic = true;
      i += 1;
      continue;
    }
    if (ch === "'") {
      singleLiteral = true;
      i += 1;
      continue;
    }
    if (ch === '[') squareDepth += 1;
    else if (ch === ']' && squareDepth > 0) squareDepth -= 1;
    else if (ch === '{') curlyDepth += 1;
    else if (ch === '}' && curlyDepth > 0) curlyDepth -= 1;
    i += 1;
  }

  return { inMlBasic, inMlLiteral, squareDepth, curlyDepth };
}

function splitTomlSections(existingContent) {
  const lfText = String(existingContent).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const rawLines = lfText.split('\n');
  if (rawLines.length > 0 && rawLines[rawLines.length - 1] === '') {
    rawLines.pop();
  }

  const sections = [];
  let current = { header: null, lines: [] };
  let state = { inMlBasic: false, inMlLiteral: false, squareDepth: 0, curlyDepth: 0 };

  for (const line of rawLines) {
    const atTopLevel =
      !state.inMlBasic &&
      !state.inMlLiteral &&
      state.squareDepth === 0 &&
      state.curlyDepth === 0;
    const header = atTopLevel ? normalizeTomlHeader(line) : null;
    if (header !== null) {
      sections.push(current);
      current = { header, lines: [line] };
    } else {
      current.lines.push(line);
    }
    state = scanTomlLineState(line, state);
  }
  sections.push(current);
  return sections;
}

function isTargetTomlSection(section, serverName) {
  if (!section.header) return false;
  const seg = section.header.segments;
  if (!seg || seg[0] !== 'mcp_servers') return false;
  if (seg.length === 2 && seg[1] === serverName) return true;
  if (seg.length === 3 && seg[1] === serverName && seg[2] === 'env') return true;
  return false;
}

function sectionBodyLines(section) {
  const lines = section.lines.slice(1).map((line) => line.replace(/[ \t]+$/, ''));
  while (lines.length > 0 && lines[lines.length - 1] === '') lines.pop();
  return lines;
}

export function renderTomlMcpConfig(spec, existingContent = null, opts = {}) {
  const normalized = normalizeMcpSpec(withSpecOptions(spec, opts));
  const targetMainHeader = `mcp_servers.${formatTomlKey(normalized.name)}`;

  const newBlock = renderTomlServerBlock(normalized).trimEnd();

  if (existingContent === undefined || existingContent === null || existingContent.trim() === '') {
    return `${newBlock}\n`;
  }

  const sections = splitTomlSections(existingContent);
  const keptSections = [];
  let replaced = false;

  for (const sec of sections) {
    if (isTargetTomlSection(sec, normalized.name)) {
      if (!replaced) {
        keptSections.push({ header: targetMainHeader, lines: newBlock.split('\n') });
        replaced = true;
      }
      // Drop duplicate/old env subtable because newBlock already emits it cleanly
      continue;
    }
    if (sec.header === null && sec.lines.length === 0) continue;
    keptSections.push(sec);
  }

  if (!replaced) {
    keptSections.push({ header: targetMainHeader, lines: newBlock.split('\n') });
  }

  const renderedBlocks = keptSections
    .map((sec) => sec.lines.join('\n').replace(/\n+$/, ''))
    .filter((block) => block.length > 0);

  return `${renderedBlocks.join('\n\n')}\n`;
}

// Format 5: Native MCP registration API descriptor payload
export function buildNativeApiMcpDescriptor(spec, opts = {}) {
  const normalized = normalizeMcpSpec(withSpecOptions(spec, opts));
  return Object.freeze({
    format: 'native-api',
    apiVersion: 'kb.mcp/v1',
    name: normalized.name,
    transport: 'stdio',
    command: normalized.command,
    args: Object.freeze([...normalized.args]),
    ...(normalized.cwd ? { cwd: normalized.cwd } : {}),
    env: Object.freeze({ ...normalized.env }),
    authRef: normalized.authRef,
    secretsEmbedded: false,
  });
}

function assertNotSymlinkPath(filePath) {
  if (typeof filePath !== 'string' || filePath.trim().length === 0 || filePath.includes('\0')) {
    throw new McpWriterError('filePath must be a non-empty string without null bytes', {
      code: 'KB_MCP_INVALID_PATH',
    });
  }
  const resolved = path.resolve(filePath);
  try {
    const stat = fs.lstatSync(resolved);
    if (stat.isSymbolicLink()) {
      throw new McpWriterError(`Refusing to read or write symbolic link: ${resolved}`, {
        code: 'KB_MCP_SYMLINK_FORBIDDEN',
      });
    }
    return { resolved, exists: true, stat };
  } catch (err) {
    if (err instanceof McpWriterError) throw err;
    if (err && err.code === 'ENOENT') {
      return { resolved, exists: false, stat: null };
    }
    throw err;
  }
}

function atomicWriteLfFile(filePath, content, mode = 0o600) {
  if (content.includes('\r') || content.startsWith('\uFEFF')) {
    throw new McpWriterError('Generated MCP config must be LF-only without BOM', {
      code: 'KB_MCP_CRLF_FORBIDDEN',
    });
  }

  const { resolved } = assertNotSymlinkPath(filePath);
  const dir = path.dirname(resolved);
  const dirCheck = assertNotSymlinkPath(dir);
  if (!dirCheck.exists) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  } else if (!dirCheck.stat.isDirectory()) {
    throw new McpWriterError('Target MCP config parent path is not a directory', {
      code: 'KB_MCP_INVALID_PATH',
    });
  }

  const base = path.basename(resolved);
  const nonce = crypto.randomBytes(6).toString('hex');
  const tmpPath = path.join(dir, `.${base}.${process.pid}.${nonce}.tmp`);

  try {
    fs.writeFileSync(tmpPath, content, { encoding: 'utf8', mode, flag: 'wx' });
    if (process.platform !== 'win32') {
      fs.chmodSync(tmpPath, mode);
    }
    fs.renameSync(tmpPath, resolved);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // Best-effort cleanup
    }
    throw err;
  }

  return resolved;
}

export async function writeMcpConfig(format, spec, opts = {}) {
  if (!MCP_HOST_FORMATS.includes(format)) {
    throw new McpWriterError(
      `Unsupported MCP host format '${String(format)}' (expected one of: ${MCP_HOST_FORMATS.join(', ')})`,
      { code: 'KB_MCP_UNSUPPORTED_FORMAT' }
    );
  }

  if (format === 'native-api') {
    const descriptor = buildNativeApiMcpDescriptor(spec, opts);
    if (typeof opts.register === 'function') {
      const response = await opts.register(descriptor);
      return { format, descriptor, applied: true, response };
    }
    return { format, descriptor, applied: false };
  }

  if (format === 'cli-json-add') {
    const built = buildCliJsonAddCommand(spec, opts);
    if (opts.apply === true) {
      const execFileFn = typeof opts.execFile === 'function' ? opts.execFile : nodeExecFile;
      const result = await new Promise((resolve, reject) => {
        execFileFn(built.command, [...built.args], { ...built.execOptions }, (err, stdout, stderr) => {
          if (err) {
            reject(
              new McpWriterError(`CLI MCP registration failed: ${err.message}`, {
                code: 'KB_MCP_CLI_FAILED',
                cause: err,
              })
            );
            return;
          }
          resolve({
            stdout: typeof stdout === 'string' ? stdout : String(stdout ?? ''),
            stderr: typeof stderr === 'string' ? stderr : String(stderr ?? ''),
          });
        });
      });
      return { format, ...built, applied: true, result };
    }
    return { format, ...built, applied: false };
  }

  const filePath = opts.filePath;
  let existingContent = opts.existingContent ?? null;
  if (filePath && existingContent === null) {
    const check = assertNotSymlinkPath(filePath);
    if (check.exists) {
      if (!check.stat.isFile()) {
        throw new McpWriterError(`Target MCP config path is not a regular file: ${check.resolved}`, {
          code: 'KB_MCP_INVALID_PATH',
        });
      }
      existingContent = fs.readFileSync(check.resolved, 'utf8');
    }
  }

  let content;
  if (format === 'vscode') {
    content = renderVscodeMcpConfig(spec, existingContent, opts);
  } else if (format === 'json-mcpServers') {
    content = renderJsonMcpServersConfig(spec, existingContent, opts);
  } else {
    content = renderTomlMcpConfig(spec, existingContent, opts);
  }

  let writtenPath = null;
  if (filePath) {
    writtenPath = atomicWriteLfFile(filePath, content, opts.mode ?? 0o600);
  }

  return {
    format,
    filePath: writtenPath,
    content,
    sha256: crypto.createHash('sha256').update(content, 'utf8').digest('hex'),
  };
}

export function verifyMcpConfigParity(format, spec, opts = {}) {
  if (!MCP_HOST_FORMATS.includes(format)) {
    return { ok: false, format, reason: `unsupported_format:${String(format)}` };
  }

  let normalized;
  try {
    normalized = normalizeMcpSpec(withSpecOptions(spec, opts));
  } catch (err) {
    return { ok: false, format, reason: err.message, code: err.code };
  }

  if (format === 'native-api') {
    const expected = buildNativeApiMcpDescriptor(normalized);
    if (opts.actualDescriptor) {
      const matches = JSON.stringify(opts.actualDescriptor) === JSON.stringify(expected);
      return {
        ok: matches,
        format,
        reason: matches ? 'ok' : 'native_descriptor_mismatch',
      };
    }
    return { ok: true, format, reason: 'ok' };
  }

  if (format === 'cli-json-add') {
    const expected = buildCliJsonAddCommand(normalized, opts);
    if (opts.actualCommand) {
      const matches =
        opts.actualCommand.command === expected.command &&
        JSON.stringify(opts.actualCommand.args) === JSON.stringify(expected.args) &&
        opts.actualCommand.execOptions?.shell === false &&
        opts.actualCommand.execOptions?.windowsHide === true;
      return {
        ok: matches,
        format,
        reason: matches ? 'ok' : 'cli_command_mismatch',
      };
    }
    return { ok: true, format, reason: 'ok' };
  }

  if (!opts.filePath) {
    return { ok: false, format, reason: 'missing_file_path' };
  }

  let check;
  try {
    check = assertNotSymlinkPath(opts.filePath);
  } catch (err) {
    return { ok: false, format, reason: err.message, code: err.code };
  }

  if (!check.exists) {
    return { ok: false, format, reason: `config_file_missing:${check.resolved}` };
  }
  if (!check.stat.isFile()) {
    return { ok: false, format, reason: `config_not_regular_file:${check.resolved}` };
  }
  try {
    const parentCheck = assertNotSymlinkPath(path.dirname(check.resolved));
    if (!parentCheck.exists || !parentCheck.stat.isDirectory()) {
      return { ok: false, format, reason: `config_parent_not_directory:${check.resolved}` };
    }
  } catch (err) {
    return { ok: false, format, reason: err.message, code: err.code };
  }
  if ((opts.platform ?? process.platform) !== 'win32') {
    const perms = check.stat.mode & 0o777;
    if (perms !== 0o600) {
      return { ok: false, format, reason: `insecure_permissions:${perms.toString(8).padStart(4, '0')}` };
    }
  }

  const rawBuf = fs.readFileSync(check.resolved);
  const rawText = rawBuf.toString('utf8');
  if (rawText.includes('\r') || rawText.startsWith('\uFEFF')) {
    return { ok: false, format, reason: 'config_not_lf_no_bom' };
  }
  if (INLINE_SECRET_VALUE_RE.test(rawText)) {
    return { ok: false, format, reason: 'inline_secret_detected' };
  }

  if (format === 'vscode' || format === 'json-mcpServers') {
    let parsed;
    try {
      parsed = sanitizeParsedJson(JSON.parse(rawText), 'MCP config');
    } catch (err) {
      if (err instanceof McpWriterError) {
        return { ok: false, format, reason: err.message, code: err.code };
      }
      return { ok: false, format, reason: `invalid_json:${err.message}` };
    }
    if (!isPlainObject(parsed)) {
      return { ok: false, format, reason: 'invalid_json:root_not_object' };
    }
    const containerKey = format === 'vscode' ? 'servers' : 'mcpServers';
    const container = Object.hasOwn(parsed, containerKey) ? parsed[containerKey] : undefined;
    if (
      !isPlainObject(container) ||
      !Object.hasOwn(container, normalized.name) ||
      !isPlainObject(container[normalized.name])
    ) {
      return {
        ok: false,
        format,
        reason: `missing_server_entry:${containerKey}.${normalized.name}`,
      };
    }
    const actualEntry = container[normalized.name];
    const expectedEntry = buildStdioServerEntry(normalized, {
      includeType: format === 'vscode',
    });
    const matches = JSON.stringify(actualEntry) === JSON.stringify(expectedEntry);
    return {
      ok: matches,
      format,
      reason: matches ? 'ok' : `entry_mismatch:${containerKey}.${normalized.name}`,
    };
  }

  // TOML parity check: parse all target sections and require exact section body equality.
  const expectedSections = splitTomlSections(renderTomlServerBlock(normalized));
  const expectedMain = expectedSections.find(
    (sec) => sec.header?.kind === 'table' && sec.header.segments.length === 2
  );
  const expectedEnv = expectedSections.find(
    (sec) => sec.header?.kind === 'table' && sec.header.segments.length === 3
  );
  const expectedMainBody = expectedMain ? sectionBodyLines(expectedMain) : [];

  let mainCount = 0;
  let envCount = 0;
  let actualMain = null;
  let actualEnv = null;
  for (const sec of splitTomlSections(rawText)) {
    if (!sec.header || sec.header.segments?.[0] !== 'mcp_servers') continue;
    const seg = sec.header.segments;
    if (seg.length === 2 && seg[1] === normalized.name) {
      mainCount += 1;
      if (mainCount > 1) {
        return {
          ok: false,
          format,
          reason: `toml_duplicate_section:mcp_servers.${normalized.name}`,
        };
      }
      actualMain = sec;
    } else if (seg.length === 3 && seg[1] === normalized.name && seg[2] === 'env') {
      envCount += 1;
      if (envCount > 1) {
        return {
          ok: false,
          format,
          reason: `toml_duplicate_section:mcp_servers.${normalized.name}.env`,
        };
      }
      actualEnv = sec;
    }
  }

  if (!actualMain || actualMain.header.kind !== 'table') {
    return {
      ok: false,
      format,
      reason: `missing_toml_section:mcp_servers.${normalized.name}`,
    };
  }
  if (sectionBodyLines(actualMain).join('\n') !== expectedMainBody.join('\n')) {
    return {
      ok: false,
      format,
      reason: `toml_section_mismatch:mcp_servers.${normalized.name}`,
    };
  }

  const expectedEnvBody = expectedEnv ? sectionBodyLines(expectedEnv) : null;
  if (expectedEnvBody && expectedEnvBody.length > 0) {
    if (!actualEnv || actualEnv.header.kind !== 'table') {
      return {
        ok: false,
        format,
        reason: `missing_toml_section:mcp_servers.${normalized.name}.env`,
      };
    }
    if (sectionBodyLines(actualEnv).join('\n') !== expectedEnvBody.join('\n')) {
      return {
        ok: false,
        format,
        reason: `toml_section_mismatch:mcp_servers.${normalized.name}.env`,
      };
    }
  } else if (actualEnv) {
    return {
      ok: false,
      format,
      reason: `toml_section_mismatch:mcp_servers.${normalized.name}.env`,
    };
  }

  return { ok: true, format, reason: 'ok' };
}
