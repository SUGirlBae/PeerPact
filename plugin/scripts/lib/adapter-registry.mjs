#!/usr/bin/env node
// Validated single-source adapter registry for PeerPact M3.
//
// This module is the single source of truth for adapter metadata. Everything
// else (agent-dispatch.mjs, coldstart-daemon.mjs, LocalAgentPort) derives from
// the validated registry document at plugin/adapters/registry.json, so there is
// exactly one place where adapter capabilities, aliases, transports, hook
// formats and output modes live — eliminating metadata drift.

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';

export const MAX_REGISTRY_BYTES = 256 * 1024;

export const SUPPORTED_SCHEMA_VERSIONS = Object.freeze([1]);
export const SUPPORTED_PROTOCOL_VERSIONS = Object.freeze([1]);

export const ALLOWED_TRANSPORTS = Object.freeze([
  'http',
  'stdio',
  'rest',
  'conversation-service',
]);

export const ALLOWED_HOOK_FORMATS = Object.freeze([
  'agy',
  'qoder',
  'claude',
  'codex',
  'qwen',
  'hermes',
  'plain',
]);

// Hook events permitted by the adapter registry spec. Every hook_events entry
// in registry.json must be one of these.
export const ALLOWED_HOOK_EVENTS = Object.freeze([
  'SessionStart',
  'PreInvocation',
  'PreToolUse',
  'Stop',
  'UserPromptSubmit',
  'pre_turn_drain',
  'post_loop_handoff',
  'pre_llm_call',
]);

// Forbidden secret / release-channel keys, scanned recursively and
// case-insensitively across every object key in the document.
export const FORBIDDEN_KEYS = Object.freeze([
  'api_key',
  'apikey',
  'token',
  'secret',
  'password',
  'credential',
  'credentials',
  'release_channel',
  'releasechannel',
  'session_secret',
  'cookie',
  'authorization',
]);

const SHELL_META = /[;|&$<>\r\n\0]/;
const FRAMED_PROMPT_TOKEN = '{framed_prompt}';

function canonicalJson(value) {
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(',')}]`;
  }
  if (value && typeof value === 'object') {
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

function sha256Hex(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function lowerKey(key) {
  return String(key).toLowerCase();
}

function isForbiddenKey(key) {
  const k = lowerKey(key);
  return FORBIDDEN_KEYS.some((f) => f === k || k.startsWith(f + '_') || k.includes('_' + f));
}

/**
 * Recursively scan a parsed JSON value for forbidden secret/release-channel
 * keys. Returns an array of { code, path } entries.
 */
function scanForbiddenKeys(value, path, out) {
  if (Array.isArray(value)) {
    value.forEach((item, i) => scanForbiddenKeys(item, `${path}[${i}]`, out));
    return out;
  }
  if (value && typeof value === 'object') {
    for (const [key, val] of Object.entries(value)) {
      const childPath = path === '' ? String(key) : `${path}.${key}`;
      if (isForbiddenKey(key)) {
        out.push({ code: 'forbidden_field', path: childPath });
      }
      scanForbiddenKeys(val, childPath, out);
    }
  }
  return out;
}

function validateAdapterIdUniqueness(adapters, out) {
  const seenIds = new Set();
  const seenAliases = new Set();
  for (const [registryKey, entry] of Object.entries(adapters || {})) {
    const base = `adapters.${registryKey}`;
    if (entry && typeof entry === 'object') {
      const id = entry.id;
      if (typeof id === 'string') {
        if (seenIds.has(id)) out.push({ code: 'duplicate_identity', path: `${base}.id` });
        seenIds.add(id);
      }
      const aliases = entry.aliases;
      if (Array.isArray(aliases)) {
        for (const alias of aliases) {
          if (typeof alias === 'string') {
            if (seenAliases.has(alias)) out.push({ code: 'duplicate_identity', path: `${base}.aliases` });
            seenAliases.add(alias);
          }
        }
      }
    }
  }
  return out;
}

function validateBinaryAndArgs(entry, base, out) {
  const cli = entry.cli;
  if (cli && typeof cli === 'object') {
    const binary = cli.binary;
    if (typeof binary === 'string' && SHELL_META.test(binary)) {
      out.push({ code: 'unsupported', path: `${base}.cli.binary` });
    }
    const argsTemplate = cli.args_template;
    if (Array.isArray(argsTemplate)) {
      let hasFramedPrompt = false;
      for (const arg of argsTemplate) {
        if (typeof arg === 'string') {
          if (arg === FRAMED_PROMPT_TOKEN) hasFramedPrompt = true;
          if (SHELL_META.test(arg)) out.push({ code: 'unsupported', path: `${base}.cli.args_template` });
        }
      }
      if (!hasFramedPrompt) {
        out.push({ code: 'unsupported', path: `${base}.cli.args_template` });
      }
    } else if (argsTemplate !== undefined) {
      out.push({ code: 'unsupported', path: `${base}.cli.args_template` });
    }
  }
  return out;
}

function validateConfigPaths(entry, base, out) {
  const paths = entry.config_paths;
  if (paths && typeof paths === 'object') {
    for (const [key, value] of Object.entries(paths)) {
      if (typeof value !== 'string') continue;
      const segs = value.split(/[/\\]/);
      for (const seg of segs) {
        if (seg === '..') {
          out.push({ code: 'unsupported', path: `${base}.config_paths.${key}` });
          break;
        }
      }
    }
  }
  return out;
}

function validateAdapter(entry, registryKey, out) {
  const base = `adapters.${registryKey}`;
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
    out.push({ code: 'unsupported', path: base });
    return out;
  }

  const transports = entry.transports;
  if (Array.isArray(transports)) {
    for (const t of transports) {
      if (typeof t === 'string' && !ALLOWED_TRANSPORTS.includes(t)) {
        out.push({ code: 'unsupported', path: `${base}.transports` });
        break;
      }
    }
  }

  const hookEvents = entry.hook_events;
  if (Array.isArray(hookEvents)) {
    for (const he of hookEvents) {
      if (typeof he === 'string' && !ALLOWED_HOOK_EVENTS.includes(he)) {
        out.push({ code: 'unsupported', path: `${base}.hook_events` });
        break;
      }
    }
  }

  const hookFormat = entry.hook_format;
  if (typeof hookFormat === 'string' && !ALLOWED_HOOK_FORMATS.includes(hookFormat)) {
    out.push({ code: 'unsupported', path: `${base}.hook_format` });
  }

  const defaultTransport = entry.default_transport;
  if (typeof defaultTransport === 'string' && !ALLOWED_TRANSPORTS.includes(defaultTransport)) {
    out.push({ code: 'unsupported', path: `${base}.default_transport` });
  }

  validateBinaryAndArgs(entry, base, out);
  validateConfigPaths(entry, base, out);
  return out;
}

/**
 * Validate a registry document (raw text or parsed object).
 *
 * @param {string | object} rawTextOrObj
 * @returns {{ ok: boolean, errors: Array<{ code: string, path: string }>, schemaDigest: string | null, compatibilityGeneration: number | null }}
 */
export function validateRegistryDocument(rawTextOrObj) {
  const errors = [];
  let parsed;
  let rawText;

  if (typeof rawTextOrObj === 'string') {
    rawText = rawTextOrObj;
    try {
      parsed = JSON.parse(rawText);
    } catch (err) {
      return {
        ok: false,
        errors: [{ code: 'unsupported', path: '' }],
        schemaDigest: null,
        compatibilityGeneration: null,
      };
    }
  } else if (rawTextOrObj && typeof rawTextOrObj === 'object') {
    parsed = rawTextOrObj;
    rawText = canonicalJson(parsed);
  } else {
    return {
      ok: false,
      errors: [{ code: 'unsupported', path: '' }],
      schemaDigest: null,
      compatibilityGeneration: null,
    };
  }

  // Size cap
  if (Buffer.byteLength(rawText, 'utf8') > MAX_REGISTRY_BYTES) {
    errors.push({ code: 'unsupported', path: '' });
  }

  // Schema / protocol version allowlist
  const schema = parsed && typeof parsed === 'object' ? parsed.schema : undefined;
  const protocolVersion = parsed && typeof parsed === 'object' ? parsed.protocol_version : undefined;
  if (!SUPPORTED_SCHEMA_VERSIONS.includes(schema)) {
    errors.push({ code: 'unsupported', path: 'schema' });
  }
  if (!SUPPORTED_PROTOCOL_VERSIONS.includes(protocolVersion)) {
    errors.push({ code: 'unsupported', path: 'protocol_version' });
  }

  const adapters = parsed && typeof parsed === 'object' && parsed.adapters
    ? parsed.adapters
    : null;
  if (adapters && typeof adapters === 'object' && !Array.isArray(adapters)) {
    validateAdapterIdUniqueness(adapters, errors);
    for (const [registryKey, entry] of Object.entries(adapters)) {
      validateAdapter(entry, registryKey, errors);
    }
  }

  // Recursive forbidden-key scan
  scanForbiddenKeys(parsed, '', errors);

  const schemaDigest = errors.length === 0 ? sha256Hex(rawText) : null;
  const compatibilityGeneration = errors.length === 0
    ? (parsed && typeof parsed === 'object' ? parsed.compatibility_generation : null)
    : null;

  return {
    ok: errors.length === 0,
    errors,
    schemaDigest,
    compatibilityGeneration,
  };
}

/**
 * Load and validate the registry file, returning a frozen snapshot.
 *
 * @param {string} registryPath
 * @returns {{ registry: object, schemaDigest: string, compatibilityGeneration: number, adapterOrder: string[], adapterMetaById: Map<string, object>, supportedAdapterIds: string[], aliasMap: Map<string, string> }}
 */
export function loadValidatedRegistry(registryPath) {
  const rawText = readFileSync(registryPath, 'utf8');
  const result = validateRegistryDocument(rawText);
  if (!result.ok) {
    const detail = result.errors.map((e) => `${e.code}@${e.path}`).join(', ');
    throw new Error(`Invalid registry document ${registryPath}: ${detail}`);
  }

  const parsed = JSON.parse(rawText);
  const adapters = parsed.adapters;
  const adapterOrder = (parsed.registry_order || Object.keys(adapters)).slice();
  const adapterMetaById = new Map();
  const supportedAdapterIds = [];
  const aliasMap = new Map();

  for (const [registryKey, entry] of Object.entries(adapters)) {
    const id = entry.id;
    const meta = {
      id,
      agentKey: registryKey,
      displayName: entry.display_name,
      consumer: entry.consumer,
      transport: entry.default_transport,
      binary: entry.cli && typeof entry.cli === 'object' ? entry.cli.binary : undefined,
      hookEvents: entry.hook_events || [],
      hookFormat: entry.hook_format,
      supportsRoles: !!entry.supports_roles,
      supportsCheckpoints: !!entry.supports_checkpoints,
      outputMode: entry.output_mode,
      authSurface: entry.auth_surface,
      acpSupport: entry.acp_support,
      capabilities: entry.capabilities,
      transports: entry.transports,
      configPaths: entry.config_paths,
      cli: entry.cli,
    };
    adapterMetaById.set(id, meta);
    supportedAdapterIds.push(id);
    for (const alias of (entry.aliases || [])) {
      aliasMap.set(alias, id);
    }
  }

  return Object.freeze({
    registry: Object.freeze(parsed),
    schemaDigest: result.schemaDigest,
    compatibilityGeneration: result.compatibilityGeneration,
    adapterOrder: Object.freeze(adapterOrder),
    adapterMetaById: Object.freeze(adapterMetaById),
    supportedAdapterIds: Object.freeze(supportedAdapterIds),
    aliasMap: Object.freeze(aliasMap),
  });
}

/**
 * Resolve a capability for an adapter or alias. Unknown provider/capability
 * never returns supported.
 *
 * @param {object} validated Result of loadValidatedRegistry.
 * @param {string} adapterOrAlias Adapter id or alias.
 * @param {string} capability Capability name (e.g. 'session_open', 'prompt_start').
 * @param {object} [options] { version?: number }
 * @returns {{ supported: boolean, status: string, reason?: string }}
 */
export function resolveAdapterCapability(validated, adapterOrAlias, capability, options = {}) {
  const id = validated.aliasMap.get(adapterOrAlias) ?? adapterOrAlias;
  const meta = validated.adapterMetaById.get(id);
  if (!meta) {
    return { supported: false, status: 'unsupported', reason: `unknown-adapter:${adapterOrAlias}` };
  }
  const capabilities = meta.capabilities || {};
  if (!(capability in capabilities)) {
    return { supported: false, status: 'unsupported', reason: `unknown-capability:${capability}` };
  }
  const version = options.version;
  if (version !== undefined && !SUPPORTED_PROTOCOL_VERSIONS.includes(version)) {
    return { supported: false, status: 'unsupported', reason: `unsupported-protocol-version:${version}` };
  }
  return {
    supported: !!capabilities[capability],
    status: capabilities[capability] ? 'supported' : 'unsupported',
  };
}

/**
 * Check registry compatibility against expected generation and digest.
 *
 * @param {object} validated Result of loadValidatedRegistry.
 * @param {number} expectedGen
 * @param {string} expectedDigest
 * @returns {boolean}
 */
export function checkRegistryCompatibility(validated, expectedGen, expectedDigest) {
  return validated.compatibilityGeneration === expectedGen
    && validated.schemaDigest === expectedDigest;
}
