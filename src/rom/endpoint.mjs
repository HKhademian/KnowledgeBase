import { assertNoRomProseKeys } from './manifest.mjs';

export const TOOLS_LIST_MAX_BYTES = 8_192;
export const CORE_TOOLS_MAX = 14;
export const CORE_TOOL_PREFIX = 'kb_';
const ROM_ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const ROM_TOOL_PREFIX_RE = /^[a-z0-9][a-z0-9_-]{0,63}_$/;

export class RomEndpointError extends Error {
  constructor(message, { code = 'KB_ROM_TOOL_NAMESPACE' } = {}) {
    super(message);
    this.name = 'RomEndpointError';
    this.code = code;
  }
}

export function validateRomToolPrefix(romId, mcpToolPrefix) {
  if (typeof romId !== 'string' || !ROM_ID_RE.test(romId)) {
    throw new RomEndpointError(`Invalid romId '${String(romId)}'`, {
      code: 'KB_ROM_TOOL_NAMESPACE',
    });
  }
  const expected = `${romId}_`;
  const prefix = mcpToolPrefix ?? expected;
  if (typeof prefix !== 'string' || !ROM_TOOL_PREFIX_RE.test(prefix)) {
    throw new RomEndpointError(`Invalid mcpToolPrefix '${String(prefix)}' for ROM '${romId}'`, {
      code: 'KB_ROM_TOOL_NAMESPACE',
    });
  }
  if (prefix.startsWith(CORE_TOOL_PREFIX)) {
    throw new RomEndpointError(`ROM '${romId}' must not use reserved Core prefix '${CORE_TOOL_PREFIX}'`, {
      code: 'KB_ROM_TOOL_NAMESPACE',
    });
  }
  if (prefix !== expected) {
    throw new RomEndpointError(
      `ROM '${romId}' mcpToolPrefix '${prefix}' must match '${expected}'`,
      { code: 'KB_ROM_TOOL_NAMESPACE' }
    );
  }
  return prefix;
}

export function validateRomToolNames(romId, toolNames, mcpToolPrefix = undefined) {
  const prefix = validateRomToolPrefix(romId, mcpToolPrefix);
  if (!Array.isArray(toolNames)) {
    throw new RomEndpointError('toolNames must be an array of strings', {
      code: 'KB_ROM_TOOL_NAMESPACE',
    });
  }
  for (const name of toolNames) {
    if (typeof name !== 'string' || name.length === 0) {
      throw new RomEndpointError('Tool name must be a non-empty string', {
        code: 'KB_ROM_TOOL_NAMESPACE',
      });
    }
    if (name.startsWith(CORE_TOOL_PREFIX)) {
      throw new RomEndpointError(
        `ROM '${romId}' tool '${name}' must not use reserved Core prefix '${CORE_TOOL_PREFIX}'`,
        { code: 'KB_ROM_TOOL_NAMESPACE' }
      );
    }
    if (!name.startsWith(prefix)) {
      throw new RomEndpointError(
        `ROM '${romId}' tool '${name}' must start with namespace prefix '${prefix}'`,
        { code: 'KB_ROM_TOOL_NAMESPACE' }
      );
    }
  }
  return Object.freeze([...toolNames]);
}

export function assertCoreToolBudget(tools, opts = {}) {
  const maxTools = opts.maxTools ?? CORE_TOOLS_MAX;
  const maxBytes = opts.maxBytes ?? TOOLS_LIST_MAX_BYTES;
  if (!Array.isArray(tools)) {
    throw new RomEndpointError('Core tools list must be an array', {
      code: 'KB_TOOLS_LIST_BUDGET',
    });
  }
  if (tools.length > maxTools) {
    throw new RomEndpointError(
      `Core tools/list count ${tools.length} exceeds ceiling ${maxTools}`,
      { code: 'KB_TOOLS_LIST_BUDGET' }
    );
  }
  for (const tool of tools) {
    const name = tool?.name;
    if (typeof name !== 'string' || !name.startsWith(CORE_TOOL_PREFIX)) {
      throw new RomEndpointError(
        `Core tools/list may only expose '${CORE_TOOL_PREFIX}*' primitives (found '${String(name)}')`,
        { code: 'KB_ROM_TOOL_NAMESPACE' }
      );
    }
  }
  const bytes = Buffer.byteLength(JSON.stringify({ tools }), 'utf8');
  if (bytes > maxBytes) {
    throw new RomEndpointError(
      `Core tools/list payload ${bytes} B exceeds ceiling ${maxBytes} B`,
      { code: 'KB_TOOLS_LIST_BUDGET' }
    );
  }
  return Object.freeze({
    ok: true,
    count: tools.length,
    bytes,
    maxTools,
    maxBytes,
  });
}

export function projectRomEndpoints(endpoints, opts = {}) {
  if (!Array.isArray(endpoints)) return Object.freeze([]);
  const romIdFilter = typeof opts.romId === 'string' && opts.romId.length > 0 ? opts.romId : null;
  const profileFilter = typeof opts.profile === 'string' && opts.profile.length > 0 ? opts.profile : null;
  const enabledOnly = opts.enabledOnly === true;

  const projected = [];
  for (const ep of endpoints) {
    if (!ep || typeof ep !== 'object') continue;
    assertNoRomProseKeys(ep);
    if (romIdFilter && ep.romId !== romIdFilter) continue;
    if (profileFilter && ep.profile !== profileFilter) continue;
    if (enabledOnly && ep.enabled !== true) continue;

    let validatedPrefix;
    if (typeof ep.romId === 'string') {
      validatedPrefix = validateRomToolPrefix(ep.romId, ep.mcpToolPrefix);
    } else if (typeof ep.mcpToolPrefix === 'string') {
      if (ep.mcpToolPrefix.startsWith(CORE_TOOL_PREFIX) || !ROM_TOOL_PREFIX_RE.test(ep.mcpToolPrefix)) {
        throw new RomEndpointError(`Invalid mcpToolPrefix '${ep.mcpToolPrefix}'`, {
          code: 'KB_ROM_TOOL_NAMESPACE',
        });
      }
      validatedPrefix = ep.mcpToolPrefix;
    }

    const row = {
      id: ep.id,
      url: ep.url,
      battery: ep.battery,
      profile: ep.profile,
      enabled: ep.enabled === true,
      ...(typeof ep.romId === 'string' ? { romId: ep.romId } : {}),
      ...(typeof ep.transport === 'string' ? { transport: ep.transport } : {}),
      ...(validatedPrefix !== undefined ? { mcpToolPrefix: validatedPrefix } : {}),
      ...(typeof ep.timeoutMs === 'number' ? { timeoutMs: ep.timeoutMs } : {}),
    };
    projected.push(Object.freeze(row));
  }
  return Object.freeze(projected);
}
