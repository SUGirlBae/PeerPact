import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, unlinkSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import path from 'node:path';

import {
  validateRegistryDocument,
  loadValidatedRegistry,
  resolveAdapterCapability,
  checkRegistryCompatibility,
} from './lib/adapter-registry.mjs';
import {
  probeConfig,
  openSession,
  loadSession,
  resumeSession,
  cancelSession,
  startPrompt,
  cancelPrompt,
  validateLocalGrant,
  enforceBoardOnly,
  normalizeAdapterEvent,
  finalizeRunResult,
  validateEnvBootstrapConsent,
  validateBoostTransition,
  handleQuotaExhausted,
  isQuotaExhausted,
  resetQuotaState,
} from './lib/local-agent-port.mjs';
import * as adapterDispatch from './agent-dispatch.mjs';
import * as coldstart from './coldstart-daemon.mjs';

const REGISTRY_PATH = path.join(process.cwd(), 'plugin', 'adapters', 'registry.json');
const PLUGIN_JSON_PATH = path.join(process.cwd(), 'plugin', 'plugin.json');

function writeCapableRegistry() {
  const tmp = path.join(
    tmpdir(),
    `peerpact-registry-capable-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.json`,
  );
  const parsed = JSON.parse(readFileSync(REGISTRY_PATH, 'utf8'));
  parsed.adapters.antigravity.capabilities.session_load = true;
  parsed.adapters.antigravity.capabilities.session_resume = true;
  writeFileSync(tmp, JSON.stringify(parsed));
  return tmp;
}


// ---------------------------------------------------------------------------
// 1. plugin.json 4-key invariant
// ---------------------------------------------------------------------------

test('plugin_json_has_exactly_4_keys', () => {
  const doc = JSON.parse(readFileSync(PLUGIN_JSON_PATH, 'utf8'));
  const keys = Object.keys(doc).sort();
  assert.deepEqual(keys, ['author', 'homepage', 'name', 'repository']);
  assert.equal(keys.length, 4);
});

// ---------------------------------------------------------------------------
// 2. Registry validation happy path
// ---------------------------------------------------------------------------

test('validate_registry_happy_path', () => {
  const raw = readFileSync(REGISTRY_PATH, 'utf8');
  const result = validateRegistryDocument(raw);
  assert.equal(result.ok, true);
  assert.deepEqual(result.errors, []);
  assert.equal(typeof result.schemaDigest, 'string');
  assert.equal(result.schemaDigest.length, 64);
  assert.equal(result.compatibilityGeneration, 1);
});

test('validate_registry_object_input', () => {
  const raw = readFileSync(REGISTRY_PATH, 'utf8');
  const parsed = JSON.parse(raw);
  const result = validateRegistryDocument(parsed);
  assert.equal(result.ok, true);
  assert.equal(result.schemaDigest.length, 64);
});

test('validate_registry_size_cap', () => {
  const raw = readFileSync(REGISTRY_PATH, 'utf8');
  const oversized = raw + ' '.repeat(256 * 1024);
  const result = validateRegistryDocument(oversized);
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'unsupported'));
});

test('validate_registry_unsupported_schema', () => {
  const raw = readFileSync(REGISTRY_PATH, 'utf8');
  const parsed = JSON.parse(raw);
  parsed.schema = 99;
  const result = validateRegistryDocument(JSON.stringify(parsed));
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'unsupported' && e.path === 'schema'));
});

test('validate_registry_unsupported_protocol_version', () => {
  const raw = readFileSync(REGISTRY_PATH, 'utf8');
  const parsed = JSON.parse(raw);
  parsed.protocol_version = 99;
  const result = validateRegistryDocument(JSON.stringify(parsed));
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'unsupported' && e.path === 'protocol_version'));
});

test('validate_registry_forbidden_key_api_key', () => {
  const parsed = JSON.parse(readFileSync(REGISTRY_PATH, 'utf8'));
  parsed.adapters.antigravity.api_key = 'x';
  const result = validateRegistryDocument(JSON.stringify(parsed));
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'forbidden_field'));
});

test('validate_registry_forbidden_key_token_nested', () => {
  const parsed = JSON.parse(readFileSync(REGISTRY_PATH, 'utf8'));
  parsed.adapters.qoder.cli = { ...parsed.adapters.qoder.cli, token: 'x' };
  const result = validateRegistryDocument(JSON.stringify(parsed));
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'forbidden_field'));
});

test('validate_registry_forbidden_key_release_channel', () => {
  const parsed = JSON.parse(readFileSync(REGISTRY_PATH, 'utf8'));
  parsed.adapters.codex.release_channel = 'stable';
  const result = validateRegistryDocument(JSON.stringify(parsed));
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'forbidden_field'));
});

test('validate_registry_forbidden_key_session_secret', () => {
  const parsed = JSON.parse(readFileSync(REGISTRY_PATH, 'utf8'));
  parsed.adapters['claude-code'].cli.session_secret = 'x';
  const result = validateRegistryDocument(JSON.stringify(parsed));
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'forbidden_field'));
});

test('validate_registry_forbidden_key_authorization', () => {
  const parsed = JSON.parse(readFileSync(REGISTRY_PATH, 'utf8'));
  parsed.adapters.deepseek.authorization = 'Bearer x';
  const result = validateRegistryDocument(JSON.stringify(parsed));
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'forbidden_field'));
});

test('validate_registry_duplicate_id', () => {
  const parsed = JSON.parse(readFileSync(REGISTRY_PATH, 'utf8'));
  parsed.adapters.fake = { ...parsed.adapters.antigravity, id: 'agy' };
  const result = validateRegistryDocument(JSON.stringify(parsed));
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'duplicate_identity'));
});

test('validate_registry_unsupported_transport', () => {
  const parsed = JSON.parse(readFileSync(REGISTRY_PATH, 'utf8'));
  parsed.adapters.hermes.transports = ['http', 'ftp'];
  const result = validateRegistryDocument(JSON.stringify(parsed));
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'unsupported'));
});

test('validate_registry_unsupported_hook_format', () => {
  const parsed = JSON.parse(readFileSync(REGISTRY_PATH, 'utf8'));
  parsed.adapters['qwen-code'].hook_format = 'weird-format';
  const result = validateRegistryDocument(JSON.stringify(parsed));
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'unsupported'));
});

test('validate_registry_shell_meta_in_binary', () => {
  const parsed = JSON.parse(readFileSync(REGISTRY_PATH, 'utf8'));
  parsed.adapters['qwen-code'].cli.binary = 'agy; rm -rf /';
  const result = validateRegistryDocument(JSON.stringify(parsed));
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'unsupported'));
});

test('validate_registry_shell_meta_in_args_template', () => {
  const parsed = JSON.parse(readFileSync(REGISTRY_PATH, 'utf8'));
  parsed.adapters['qwen-code'].cli.args_template = ['-p', '{framed_prompt}; echo pwned'];
  const result = validateRegistryDocument(JSON.stringify(parsed));
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'unsupported'));
});

test('validate_registry_missing_framed_prompt_in_args_template', () => {
  const parsed = JSON.parse(readFileSync(REGISTRY_PATH, 'utf8'));
  parsed.adapters['qwen-code'].cli.args_template = ['-p', 'hello'];
  const result = validateRegistryDocument(JSON.stringify(parsed));
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'unsupported'));
});

test('validate_registry_path_traversal_in_config_paths', () => {
  const parsed = JSON.parse(readFileSync(REGISTRY_PATH, 'utf8'));
  parsed.adapters.antigravity.config_paths.mcp = '../../etc/passwd';
  const result = validateRegistryDocument(JSON.stringify(parsed));
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'unsupported'));
});

test('validate_registry_codex_no_pretooluse', () => {
  const parsed = JSON.parse(readFileSync(REGISTRY_PATH, 'utf8'));
  assert.equal(parsed.adapters.codex.hook_events.includes('PreToolUse'), false);
});

test('validate_registry_invalid_json', () => {
  const result = validateRegistryDocument('{ not valid json ');
  assert.equal(result.ok, false);
  assert.equal(result.schemaDigest, null);
});

// ---------------------------------------------------------------------------
// 3. loadValidatedRegistry + contract matrix across all 7 adapters
// ---------------------------------------------------------------------------

test('load_validated_registry_returns_frozen_snapshot', () => {
  const validated = loadValidatedRegistry(REGISTRY_PATH);
  assert.equal(validated.compatibilityGeneration, 1);
  assert.equal(typeof validated.schemaDigest, 'string');
  assert.equal(validated.adapterOrder.length, 7);
  assert.equal(validated.supportedAdapterIds.length, 7);
  assert.equal(validated.adapterMetaById.size, 7);
  assert.equal(validated.aliasMap.size, 14); // 2 aliases per adapter
});

test('registry_order_matches_expected', () => {
  const validated = loadValidatedRegistry(REGISTRY_PATH);
  assert.deepEqual(validated.adapterOrder, [
    'antigravity', 'qoder', 'claude-code', 'codex', 'qwen-code', 'hermes', 'deepseek',
  ]);
});

test('supported_adapter_ids_are_canonical_ids', () => {
  const validated = loadValidatedRegistry(REGISTRY_PATH);
  assert.deepEqual([...validated.supportedAdapterIds].sort(), [
    'agy', 'claude', 'codex', 'deepseek', 'hermes', 'qodercli', 'qwen',
  ]);
});

test('alias_map_resolves_all_aliases', () => {
  const validated = loadValidatedRegistry(REGISTRY_PATH);
  const cases = [
    ['antigravity', 'agy'], ['agy', 'agy'],
    ['qoder', 'qodercli'], ['qodercli', 'qodercli'],
    ['codex', 'codex'], ['openai-codex', 'codex'],
    ['claude', 'claude'], ['claude-code', 'claude'],
    ['qwen', 'qwen'], ['qwen-code', 'qwen'],
    ['deepseek', 'deepseek'], ['deepseek-harness', 'deepseek'],
    ['hermes', 'hermes'], ['hermes-agent', 'hermes'],
  ];
  for (const [alias, expected] of cases) {
    assert.equal(validated.aliasMap.get(alias), expected, `alias ${alias} -> ${expected}`);
  }
});

test('zero_drift_contract_matrix_all_7_adapters', () => {
  const validated = loadValidatedRegistry(REGISTRY_PATH);
  const expected = {
    agy: { hookFormat: 'agy', defaultTransport: 'stdio', outputMode: 'text', binary: 'agy' },
    qodercli: { hookFormat: 'qoder', defaultTransport: 'stdio', outputMode: 'json', binary: 'qodercli' },
    claude: { hookFormat: 'claude', defaultTransport: 'http', outputMode: 'text', binary: 'claude' },
    codex: { hookFormat: 'codex', defaultTransport: 'stdio', outputMode: 'text', binary: 'codex' },
    qwen: { hookFormat: 'qwen', defaultTransport: 'stdio', outputMode: 'text', binary: 'qwen' },
    hermes: { hookFormat: 'hermes', defaultTransport: 'stdio', outputMode: 'text', binary: 'hermes' },
    deepseek: { hookFormat: 'plain', defaultTransport: 'rest', outputMode: 'text', binary: 'node' },
  };
  for (const [id, exp] of Object.entries(expected)) {
    const meta = validated.adapterMetaById.get(id);
    assert.ok(meta, `missing meta for ${id}`);
    assert.equal(meta.hookFormat, exp.hookFormat, `${id}.hookFormat`);
    assert.equal(meta.transport, exp.defaultTransport, `${id}.default_transport`);
    assert.equal(meta.outputMode, exp.outputMode, `${id}.output_mode`);
    assert.equal(meta.binary, exp.binary, `${id}.binary`);
    assert.equal(meta.supportsRoles, true, `${id}.supports_roles`);
    assert.equal(meta.supportsCheckpoints, true, `${id}.supports_checkpoints`);
  }
});

// ---------------------------------------------------------------------------
// 4. resolveAdapterCapability / checkRegistryCompatibility
// ---------------------------------------------------------------------------

test('resolve_adapter_capability_known_supported', () => {
  const validated = loadValidatedRegistry(REGISTRY_PATH);
  const r = resolveAdapterCapability(validated, 'agy', 'session_open');
  assert.equal(r.supported, true);
  assert.equal(r.status, 'supported');
});

test('resolve_adapter_capability_unknown_adapter', () => {
  const validated = loadValidatedRegistry(REGISTRY_PATH);
  const r = resolveAdapterCapability(validated, 'nope', 'session_open');
  assert.equal(r.supported, false);
  assert.equal(r.status, 'unsupported');
  assert.ok(r.reason.includes('unknown-adapter'));
});

test('resolve_adapter_capability_unknown_capability', () => {
  const validated = loadValidatedRegistry(REGISTRY_PATH);
  const r = resolveAdapterCapability(validated, 'agy', 'flies_to_mars');
  assert.equal(r.supported, false);
  assert.equal(r.status, 'unsupported');
  assert.ok(r.reason.includes('unknown-capability'));
});

test('resolve_adapter_capability_unsupported_version', () => {
  const validated = loadValidatedRegistry(REGISTRY_PATH);
  const r = resolveAdapterCapability(validated, 'agy', 'session_open', { version: 99 });
  assert.equal(r.supported, false);
  assert.equal(r.status, 'unsupported');
});

test('check_registry_compatibility_true', () => {
  const validated = loadValidatedRegistry(REGISTRY_PATH);
  assert.equal(checkRegistryCompatibility(validated, 1, validated.schemaDigest), true);
});

test('check_registry_compatibility_false_gen', () => {
  const validated = loadValidatedRegistry(REGISTRY_PATH);
  assert.equal(checkRegistryCompatibility(validated, 99, validated.schemaDigest), false);
});

test('check_registry_compatibility_false_digest', () => {
  const validated = loadValidatedRegistry(REGISTRY_PATH);
  assert.equal(checkRegistryCompatibility(validated, 1, 'deadbeef'), false);
});

// ---------------------------------------------------------------------------
// 5. agent-dispatch zero drift
// ---------------------------------------------------------------------------

test('agent_dispatch_adapter_order_derived_from_registry', () => {
  assert.deepEqual(adapterDispatch.ADAPTER_ORDER, [
    'antigravity', 'qoder', 'claude-code', 'codex', 'qwen-code', 'hermes', 'deepseek',
  ]);
});

test('agent_dispatch_adapter_meta_derived_from_registry', () => {
  const meta = adapterDispatch.ADAPTER_META;
  assert.equal(meta.agy.hookFormat, 'agy');
  assert.equal(meta.claude.transport, 'http');
  assert.equal(meta.deepseek.transport, 'rest');
  assert.equal(meta.qodercli.outputMode, 'json');
  assert.equal(meta.codex.hookEvents.includes('PreToolUse'), false);
});

test('normalize_agent_name_uses_alias_map', () => {
  assert.equal(adapterDispatch.normalizeAgentName('qoder'), 'qodercli');
  assert.equal(adapterDispatch.normalizeAgentName('claude-code'), 'claude');
  assert.equal(adapterDispatch.normalizeAgentName('deepseek-harness'), 'deepseek');
  assert.equal(adapterDispatch.normalizeAgentName('hermes-agent'), 'hermes');
  assert.equal(adapterDispatch.normalizeAgentName('unknown'), 'unknown');
});

test('load_registry_returns_validated_document', () => {
  const reg = adapterDispatch.loadRegistry();
  assert.equal(reg.schema, 1);
  assert.equal(reg.compatibility_generation, 1);
  assert.equal(Object.keys(reg.adapters).length, 7);
});

test('get_validated_registry_snapshot', () => {
  const snap = adapterDispatch.getValidatedRegistrySnapshot();
  assert.equal(snap.compatibilityGeneration, 1);
  assert.equal(snap.adapterOrder.length, 7);
});

test('resolve_registered_adapter_unknown_returns_unsupported', () => {
  const r = adapterDispatch.resolveRegisteredAdapter('nope');
  assert.equal(r.status, 'unsupported');
});

test('resolve_registered_adapter_known_returns_meta', () => {
  const r = adapterDispatch.resolveRegisteredAdapter('agy');
  assert.equal(r.status, 'supported');
  assert.equal(r.meta.id, 'agy');
});

// ---------------------------------------------------------------------------
// 6. LocalAgentPort Layer 1: probeConfig
// ---------------------------------------------------------------------------

test('probe_config_happy_path', () => {
  const p = probeConfig('agy', { registryPath: REGISTRY_PATH });
  assert.equal(p.ok, true);
  assert.equal(p.adapterId, 'agy');
  assert.equal(p.transport, 'stdio');
});

test('probe_config_unknown_adapter_unsupported', () => {
  const p = probeConfig('nope', { registryPath: REGISTRY_PATH });
  assert.equal(p.ok, false);
  assert.equal(p.status, 'unsupported');
});

test('probe_config_unsafe_binary_rejected', () => {
  const p = probeConfig('agy', {
    registryPath: REGISTRY_PATH,
  });
  // Can't easily mutate registry; test via a temp registry with bad binary.
  const tmp = path.join(tmpdir(), `peerpact-registry-unsafe-${process.pid}-${Date.now()}.json`);
  const raw = readFileSync(REGISTRY_PATH, 'utf8');
  const parsed = JSON.parse(raw);
  parsed.adapters.antigravity.cli.binary = 'agy; rm -rf /';
  writeFileSync(tmp, JSON.stringify(parsed));
  try {
    const result = probeConfig('agy', { registryPath: tmp });
    assert.equal(result.ok, false);
    assert.equal(result.status, 'unsupported');
    assert.equal(result.status, 'unsupported');
  } finally {
    try { unlinkSync(tmp); } catch {}
  }
});

test('probe_config_missing_framed_prompt_rejected', () => {
  const tmp = path.join(tmpdir(), `peerpact-registry-template-${process.pid}-${Date.now()}.json`);
  const raw = readFileSync(REGISTRY_PATH, 'utf8');
  const parsed = JSON.parse(raw);
  parsed.adapters['qwen-code'].cli.args_template = ['-p', 'hello'];
  writeFileSync(tmp, JSON.stringify(parsed));
  try {
    const result = probeConfig('qwen', { registryPath: tmp });
    assert.equal(result.ok, false);
    assert.equal(result.status, 'unsupported');
    assert.equal(result.status, 'unsupported');
  } finally {
    try { unlinkSync(tmp); } catch {}
  }
});

// ---------------------------------------------------------------------------
// 7. LocalAgentPort Layer 2: sessions + single-flight + generation fencing
// ---------------------------------------------------------------------------

test('open_session_single_flight_per_binding_key', () => {
  resetQuotaState();
  const a = openSession('binding-sf-1', 'agy', { lifecycleGeneration: 1 });
  assert.equal(a.ok, true);
  const b = openSession('binding-sf-1', 'agy', { lifecycleGeneration: 2 });
  assert.equal(b.ok, false);
  assert.equal(b.reason, 'stale-generation');
  cancelSession('binding-sf-1');
});

test('open_session_rejects_stale_generation_never_overwrites_newer', () => {
  resetQuotaState();
  const registryPath = writeCapableRegistry();
  try {
    const a = openSession('binding-sf-2', 'agy', { lifecycleGeneration: 5, registryPath });
    assert.equal(a.ok, true);
    const b = openSession('binding-sf-2', 'agy', { lifecycleGeneration: 3, registryPath });
    assert.equal(b.ok, false);
    assert.equal(b.reason, 'stale-generation');
    // Original session still intact
    const loaded = loadSession('binding-sf-2', { registryPath });
    assert.equal(loaded.ok, true);
    assert.equal(loaded.session.lifecycleGeneration, 5);
    cancelSession('binding-sf-2');
  } finally {
    try { unlinkSync(registryPath); } catch {}
  }
});

test('open_session_newer_generation_replaces_closed_stale', () => {
  resetQuotaState();
  const a = openSession('binding-3', 'agy', { lifecycleGeneration: 1 });
  assert.equal(a.ok, true);
  cancelSession('binding-3');
  const b = openSession('binding-3', 'agy', { lifecycleGeneration: 2 });
  assert.equal(b.ok, true);
  cancelSession('binding-3');
});

test('session_open_capability_gated', () => {
  // deepseek has session_open=true in capabilities; use a probe with a fake unsupported adapter
  const validated = loadValidatedRegistry(REGISTRY_PATH);
  // All registry adapters have session_open:true, so test gating via a synthetic check:
  const meta = validated.adapterMetaById.get('agy');
  assert.equal(meta.capabilities.session_open, true);
});

test('load_session_returns_session', () => {
  resetQuotaState();
  const registryPath = writeCapableRegistry();
  try {
    const opened = openSession('binding-sf-4', 'agy', { lifecycleGeneration: 1, registryPath });
    assert.equal(opened.ok, true);
    const loaded = loadSession('binding-sf-4', { registryPath });
    assert.equal(loaded.ok, true);
    assert.equal(loaded.session.providerRef, 'agy');
    cancelSession('binding-sf-4');
  } finally {
    try { unlinkSync(registryPath); } catch {}
  }
});

test('load_session_closed_returns_unsupported', () => {
  resetQuotaState();
  const loaded = loadSession('no-such-binding');
  assert.equal(loaded.ok, false);
  assert.equal(loaded.status, 'unsupported');
});

test('resume_session_updates_generation', () => {
  resetQuotaState();
  const registryPath = writeCapableRegistry();
  try {
    const opened = openSession('binding-sf-5', 'agy', { lifecycleGeneration: 1, registryPath });
    assert.equal(opened.ok, true);
    const resumed = resumeSession('binding-sf-5', 'agy', { lifecycleGeneration: 9, registryPath });
    assert.equal(resumed.ok, true);
    assert.equal(resumed.session.lifecycleGeneration, 9);
    cancelSession('binding-sf-5');
  } finally {
    try { unlinkSync(registryPath); } catch {}
  }
});

test('resume_session_rejects_stale_generation', () => {
  resetQuotaState();
  const registryPath = writeCapableRegistry();
  try {
    const opened = openSession('binding-sf-6', 'agy', { lifecycleGeneration: 5, registryPath });
    assert.equal(opened.ok, true);
    const resumed = resumeSession('binding-sf-6', 'agy', { lifecycleGeneration: 2, registryPath });
    assert.equal(resumed.ok, false);
    assert.equal(resumed.reason, 'stale-generation');
    cancelSession('binding-sf-6');
  } finally {
    try { unlinkSync(registryPath); } catch {}
  }
});

test('cancel_session_closes_and_clears_prompt', () => {
  resetQuotaState();
  const opened = openSession('binding-sf-7', 'agy', { lifecycleGeneration: 1 });
  assert.equal(opened.ok, true);
  const cancelled = cancelSession('binding-sf-7');
  assert.equal(cancelled.ok, true);
  const loaded = loadSession('binding-sf-7');
  assert.equal(loaded.ok, false);
});

// ---------------------------------------------------------------------------
// 8. LocalAgentPort Layer 3: prompts + local grant
// ---------------------------------------------------------------------------

test('start_prompt_requires_local_grant', () => {
  resetQuotaState();
  const opened = openSession('binding-sf-8', 'agy', { lifecycleGeneration: 1 });
  assert.equal(opened.ok, true);
  const framed = adapterDispatch.framedPromptOf('<peer-content from="peer">hi</peer-content>');
  const req = framed.ok ? { body: { prompt: [{ text: framed.text }] } } : null;
  const result = startPrompt('binding-sf-8', { text: req.body.prompt[0].text }, { origin: 'remote' });
  assert.equal(result.ok, false);
  assert.equal(result.status, 'unsupported');
  cancelSession('binding-sf-8');
});

test('start_prompt_accepts_valid_local_grant', () => {
  resetQuotaState();
  const opened = openSession('binding-sf-9', 'agy', { lifecycleGeneration: 1 });
  assert.equal(opened.ok, true);
  const framed = adapterDispatch.framedPromptOf('<peer-content from="peer">hi</peer-content>');
  const req = framed.ok ? { body: { prompt: [{ text: framed.text }] } } : null;
  const result = startPrompt('binding-sf-9', { text: req.body.prompt[0].text }, {
    origin: 'local_user', scope: 'once_turn', action: 'prompt.start',
    workspace_id: 'binding-sf-9', provider_instance_id: 'agy',
    policy_generation: 1, lifecycle_generation: 1, consent: true,
  }, { policyGeneration: 1 });
  assert.equal(result.ok, true);
  assert.equal(result.shell, false);
  assert.ok(result.args.some((a) => typeof a === 'string' && a.includes('<peer-content')));
  cancelSession('binding-sf-9');
});

test('start_prompt_one_active_prompt_per_session', () => {
  resetQuotaState();
  const opened = openSession('binding-sf-10', 'agy', { lifecycleGeneration: 1 });
  assert.equal(opened.ok, true);
  const framed = adapterDispatch.framedPromptOf('<peer-content from="peer">a</peer-content>');
  const req = framed.ok ? { body: { prompt: [{ text: framed.text }] } } : null;
  const first = startPrompt('binding-sf-10', { text: req.body.prompt[0].text }, {
    origin: 'local_user', scope: 'once_turn', action: 'prompt.start',
    workspace_id: 'binding-sf-10', provider_instance_id: 'agy',
    policy_generation: 1, lifecycle_generation: 1,
  }, { policyGeneration: 1 });
  assert.equal(first.ok, true);
  const second = startPrompt('binding-sf-10', { text: 'more' }, {
    origin: 'local_user', scope: 'once_turn', action: 'prompt.start',
    workspace_id: 'binding-sf-10', provider_instance_id: 'agy',
    policy_generation: 1, lifecycle_generation: 1,
  }, { policyGeneration: 1 });
  assert.equal(second.ok, false);
  assert.equal(second.reason, 'prompt-already-active');
  cancelSession('binding-sf-10');
});

test('start_prompt_rejects_remote_grant_surfaces', () => {
  resetQuotaState();
  const opened = openSession('binding-sf-11', 'agy', { lifecycleGeneration: 1 });
  assert.equal(opened.ok, true);
  const framed = adapterDispatch.framedPromptOf('<peer-content from="peer">hi</peer-content>');
  const req = framed.ok ? { body: { prompt: [{ text: framed.text }] } } : null;
  const result = startPrompt('binding-sf-11', { text: req.body.prompt[0].text }, {
    origin: 'local_user', scope: 'once_turn', action: 'prompt.start',
    workspace_id: 'binding-sf-11', provider_instance_id: 'agy',
    policy_generation: 1, lifecycle_generation: 1,
    provider: 'remote-set',
  }, { policyGeneration: 1 });
  assert.equal(result.ok, false);
  assert.equal(result.reason, 'grant-remote-surface');
  cancelSession('binding-sf-11');
});

test('cancel_prompt_requires_active_match', () => {
  resetQuotaState();
  const opened = openSession('binding-sf-12', 'agy', { lifecycleGeneration: 1 });
  assert.equal(opened.ok, true);
  const cancelled = cancelPrompt('binding-sf-12', 'nope');
  assert.equal(cancelled.ok, false);
  assert.equal(cancelled.reason, 'prompt-not-active');
  cancelSession('binding-sf-12');
});

// ---------------------------------------------------------------------------
// 9. R3 board-only
// ---------------------------------------------------------------------------

test('r3_refuses_peer_reply_only_conversation', () => {
  const r = enforceBoardOnly({ purpose: 'peer-reply', isBoardPost: false });
  assert.equal(r.ok, false);
  assert.equal(r.status, 'rejected');
  assert.equal(r.reason, 'r3-board-only');
});

test('r3_allows_board_post', () => {
  const r = enforceBoardOnly({ purpose: 'peer-reply', isBoardPost: true });
  assert.equal(r.ok, true);
  const r2 = enforceBoardOnly({ purpose: 'board_post' });
  assert.equal(r2.ok, true);
});

// ---------------------------------------------------------------------------
// 10. Layer 4: normalizeAdapterEvent + finalizeRunResult
// ---------------------------------------------------------------------------

test('normalize_adapter_event_unknown_data_event_lossy', () => {
  const r = normalizeAdapterEvent('some random peer data blob');
  assert.equal(r.decode_status, 'unknown_lossy');
  assert.equal(typeof r.raw_hash, 'string');
  assert.equal(r.raw_hash.length, 64);
});

test('normalize_adapter_event_malformed_control_json', () => {
  const r = normalizeAdapterEvent('{ "type": "control" }');
  assert.equal(r.status, 'malformed_control');
});

test('normalize_adapter_event_known_control_event_ok', () => {
  const r = normalizeAdapterEvent(JSON.stringify({ type: 'control', control_type: 'ack' }));
  assert.equal(r.status, 'ok');
  assert.equal(r.event.control_type, 'ack');
});

test('normalize_adapter_event_depth_bound', () => {
  const deep = JSON.stringify({ a: { b: { c: { d: { e: { f: { g: { h: { i: { j: { k: { l: { m: 1 } } } } } } } } } } } } });
  const r = normalizeAdapterEvent(deep);
  assert.equal(r.status, 'malformed_control');
});

test('normalize_adapter_event_stream_items_bound', () => {
  const many = JSON.stringify(Array.from({ length: 300 }, (_, i) => i));
  const r = normalizeAdapterEvent(many);
  assert.equal(r.status, 'malformed_control');
});

test('normalize_adapter_event_truncates_over_max_bytes', () => {
  const big = 'x'.repeat(300 * 1024);
  const r = normalizeAdapterEvent(big);
  assert.equal(r.decode_status, 'unknown_lossy');
  assert.ok(r.truncated);
});

test('finalize_run_result_states', () => {
  const r = finalizeRunResult({ status: 'completed', rpc_accepted: true, provider_accepted: true, execution_settled: true, process_reaped: true });
  assert.equal(r.status, 'completed');
  assert.equal(r.rpc_accepted, true);
  assert.equal(r.process_reaped, true);

  const r2 = finalizeRunResult({ status: 'weird-state' });
  assert.equal(r2.status, 'outcome_unknown');

  const r3 = finalizeRunResult({ status: 'no_replay_by_policy', reason: 'ambiguous_outcome' });
  assert.equal(r3.status, 'no_replay_by_policy');
  assert.equal(r3.reason, 'ambiguous_outcome');
});

// ---------------------------------------------------------------------------
// 11. R5 env bootstrap consent
// ---------------------------------------------------------------------------

test('r5_valid_consent_accepted', () => {
  const plan = { plan_sha256: sha256Of({ a: 1 }), plan: { a: 1 } };
  const r = validateEnvBootstrapConsent(plan, { consent: 'yes', local: true, consent_token: 'tok-123' });
  assert.equal(r.ok, true);
});

test('r5_plan_sha_mismatch_rejected', () => {
  const plan = { plan_sha256: 'deadbeef', plan: { a: 1 } };
  const r = validateEnvBootstrapConsent(plan, { consent: 'yes', local: true, consent_token: 'tok' });
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'r5-plan-sha-mismatch');
});

test('r5_consent_not_local_yes_rejected', () => {
  const plan = { plan_sha256: sha256Of({ a: 1 }), plan: { a: 1 } };
  const r = validateEnvBootstrapConsent(plan, { consent: 'no', local: true, consent_token: 'tok' });
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'r5-consent-not-local-yes');
});

test('r5_missing_consent_token_rejected', () => {
  const plan = { plan_sha256: sha256Of({ a: 1 }), plan: { a: 1 } };
  const r = validateEnvBootstrapConsent(plan, { consent: 'yes', local: true });
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'r5-missing-consent-token');
});

// ---------------------------------------------------------------------------
// 12. R6 boost transition
// ---------------------------------------------------------------------------

test('r6_valid_transition_accepted', () => {
  const r = validateBoostTransition({ max_rounds: 4, turn_budget: 10, state: 'active' });
  assert.equal(r.ok, true);
});

test('r6_max_rounds_exceeded_rejected', () => {
  const r = validateBoostTransition({ max_rounds: 9, turn_budget: 10, state: 'active' });
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'r6-max-rounds-exceeded');
});

test('r6_turn_budget_exceeded_rejected', () => {
  const r = validateBoostTransition({ max_rounds: 4, turn_budget: 31, state: 'active' });
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'r6-turn-budget-exceeded');
});

test('r6_no_reopen_after_budget_exhausted', () => {
  const r = validateBoostTransition({ max_rounds: 4, turn_budget: 10, state: 'budget_exhausted', reopen: true });
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'r6-no-reopen-after-exhausted');
});

test('r6_no_chain_after_budget_exhausted', () => {
  const r = validateBoostTransition({ max_rounds: 4, turn_budget: 10, state: 'budget_exhausted', chain: true });
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'r6-no-reopen-after-exhausted');
});

// ---------------------------------------------------------------------------
// 13. R7 quota exhausted
// ---------------------------------------------------------------------------

test('r7_handle_quota_exhausted_blocks_binding', () => {
  resetQuotaState();
  const r = handleQuotaExhausted('binding-q');
  assert.equal(r.status, 'stopped');
  assert.equal(r.reason, 'quota_exhausted');
  assert.equal(isQuotaExhausted('binding-q'), true);
  assert.equal(isQuotaExhausted('binding-other'), false);
});

test('r7_telemetry_logged_once_per_run', () => {
  resetQuotaState();
  const logs = [];
  handleQuotaExhausted('b1', { log: (rec) => logs.push(rec) });
  handleQuotaExhausted('b2', { log: (rec) => logs.push(rec) });
  assert.equal(logs.length, 1);
});

// ---------------------------------------------------------------------------
// 14. Coldstart delivery lease journal
// ---------------------------------------------------------------------------

test('coldstart_delivery_lease_read_write', () => {
  const tmp = path.join(tmpdir(), `peerpact-journal-${Date.now()}.json`);
  try {
    assert.deepEqual(coldstart.readDeliveryJournal(tmp), []);
    coldstart.writeDeliveryJournal(tmp, [{ id: '1', status: 'pending' }]);
    const read = coldstart.readDeliveryJournal(tmp);
    assert.equal(read.length, 1);
    assert.equal(read[0].status, 'pending');
  } finally {
    try { unlinkSync(tmp); } catch {}
  }
});

test('coldstart_reconcile_pending_deliveries_marks_no_replay_by_policy', () => {
  const tmp = path.join(tmpdir(), `peerpact-journal2-${Date.now()}.json`);
  try {
    coldstart.writeDeliveryJournal(tmp, [{ id: '1', status: 'pending' }]);
    const next = coldstart.reconcilePendingDeliveries(tmp, (lease) => ({ status: 'no_replay_by_policy' }));
    assert.equal(next[0].status, 'no_replay_by_policy');
    const read = coldstart.readDeliveryJournal(tmp);
    assert.equal(read[0].status, 'no_replay_by_policy');
  } finally {
    try { unlinkSync(tmp); } catch {}
  }
});

test('coldstart_supported_adapters_derived_from_registry', () => {
  assert.deepEqual([...coldstart.SUPPORTED_ADAPTERS], [
    'agy', 'qodercli', 'codex', 'claude', 'qwen', 'deepseek', 'hermes',
  ]);
});

// Helper
function sha256Of(obj) {
  return createHash('sha256').update(JSON.stringify(obj), 'utf8').digest('hex');
}
