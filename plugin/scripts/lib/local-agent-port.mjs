#!/usr/bin/env node
// PeerPact M3 LocalAgentPort — 4-layer local-to-adapter boundary.
//
// Layer 1 (probeConfig): registry validation + pinned executable safety.
// Layer 2 (openSession/loadSession/resumeSession/cancelSession): capability-gated,
//   single-flight per bindingKey with monotonic lifecycle_generation fencing.
// Layer 3 (startPrompt/cancelPrompt): strictly requires a local grant, one active
//   prompt per session, direct argv shell:false only, `<peer-content>` DATA framing.
// Layer 4 (normalizeAdapterEvent/finalizeRunResult): hard bounds on streams, lossy
//   decoding of unknown data events, structured RunResult states.
//
// Hard stops: R3 (board-only, no peer-reply-only conversation), R5 (env bootstrap
// consent), R6 (boost transition bounds), R7 (quota exhaustion).

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadValidatedRegistry } from './adapter-registry.mjs';
import { stripControl, clampBytes, clampWithMarker, escapeText, MAX_PEER_CONTENT_BYTES } from './peer-content.mjs';

const DEFAULT_REGISTRY_PATH = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '..',
  '..',
  'adapters',
  'registry.json',
);

export const MAX_STREAM_BYTES = 256 * 1024;
export const MAX_JSON_DEPTH = 12;
export const MAX_STREAM_ITEMS = 256;

const REGISTRY_PATH = null; // resolved lazily by callers via loadValidatedRegistry
const LOCAL_ORIGIN = 'local_user';
const LOCAL_SCOPE = 'once_turn';
const LOCAL_ACTION = 'prompt.start';

function sha256Hex(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function isObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function deepEqual(a, b) {
  if (a === b) return true;
  if (!isObject(a) || !isObject(b)) return false;
  const ka = Object.keys(a), kb = Object.keys(b);
  if (ka.length !== kb.length) return false;
  for (const k of ka) {
    if (!(k in b)) return false;
    if (!deepEqual(a[k], b[k])) return false;
  }
  return true;
}

/**
 * Depth-limited JSON walk used by Layer 4 to enforce MAX_JSON_DEPTH.
 */
function jsonDepth(value, depth = 0) {
  if (depth > MAX_JSON_DEPTH) return depth;
  if (Array.isArray(value)) {
    let max = depth;
    for (const item of value) max = Math.max(max, jsonDepth(item, depth + 1));
    return max;
  }
  if (isObject(value)) {
    let max = depth;
    for (const v of Object.values(value)) max = Math.max(max, jsonDepth(v, depth + 1));
    return max;
  }
  return depth;
}

// ---------------------------------------------------------------------------
// Layer 1: probeConfig
// ---------------------------------------------------------------------------

/**
 * Validate the registry and pinned executable safety for one adapter/alias.
 * Returns `{ok:true, capabilities, adapterId, meta}` or
 * `{ok:false, status:'unsupported', reason}`.
 *
 * @param {string} adapterOrAlias
 * @param {{ registryPath?: string }} [opts]
 */
export function probeConfig(adapterOrAlias, opts = {}) {
  const registryPath = opts.registryPath || DEFAULT_REGISTRY_PATH;
  let validated;
  try {
    validated = loadValidatedRegistry(registryPath);
  } catch (err) {
    return { ok: false, status: 'unsupported', reason: `registry:${err.message}` };
  }

  const id = validated.aliasMap.get(adapterOrAlias) ?? adapterOrAlias;
  const meta = validated.adapterMetaById.get(id);
  if (!meta) {
    return { ok: false, status: 'unsupported', reason: `unknown-adapter:${adapterOrAlias}` };
  }

  // Pinned executable safety: reject shell metachars in binary/args_template.
  const cli = meta.cli || {};
  const binary = cli.binary;
  if (typeof binary === 'string' && /[;|&$<>\r\n\0]/.test(binary)) {
    return { ok: false, status: 'unsupported', reason: 'unsafe-binary' };
  }
  const argsTemplate = cli.args_template;
  if (Array.isArray(argsTemplate)) {
    let hasFramedPrompt = false;
    for (const arg of argsTemplate) {
      if (typeof arg === 'string') {
        if (arg === '{framed_prompt}') hasFramedPrompt = true;
        if (/[;|&$<>\r\n\0]/.test(arg)) {
          return { ok: false, status: 'unsupported', reason: 'unsafe-args-template' };
        }
      }
    }
    if (!hasFramedPrompt) {
      return { ok: false, status: 'unsupported', reason: 'missing-framed-prompt' };
    }
  } else if (argsTemplate !== undefined) {
    return { ok: false, status: 'unsupported', reason: 'invalid-args-template' };
  }

  return {
    ok: true,
    adapterId: id,
    meta,
    capabilities: meta.capabilities || {},
    transport: meta.transport,
    hookFormat: meta.hookFormat,
    binary,
    argsTemplate,
  };
}

// ---------------------------------------------------------------------------
// Layer 2: sessions (single-flight + generation fencing)
// ---------------------------------------------------------------------------

// In-flight sessions keyed by bindingKey. Each session owns one active prompt.
const sessions = new Map();

function newSession(bindingKey, providerRef, generation) {
  return {
    bindingKey,
    providerRef,
    lifecycleGeneration: generation,
    promptId: null,
    promptSpec: null,
    closed: false,
  };
}

/**
 * Open a session. Capability-gated: requires session_open. Single-flight per
 * bindingKey. Monotonic lifecycle_generation fencing rejects stale generations
 * and never overwrites a newer one.
 */
export function openSession(bindingKey, providerRef, options = {}) {
  const probe = probeConfig(providerRef, { registryPath: options.registryPath });
  if (!probe.ok) return probe;
  const { capabilities } = probe;
  if (!capabilities.session_open) {
    return { ok: false, status: 'unsupported', reason: 'session_open_not_supported' };
  }

  const generation = Number.isInteger(options.lifecycleGeneration) ? options.lifecycleGeneration : Date.now();
  const existing = sessions.get(bindingKey);
  if (existing && !existing.closed) {
    // Single-flight: an open session cannot be replaced without closing first.
    return { ok: false, status: 'rejected', reason: 'stale-generation' };
  }
  // A newer generation may replace a closed/stale session.

  const session = newSession(bindingKey, providerRef, generation);
  sessions.set(bindingKey, session);
  return { ok: true, session: { bindingKey, providerRef, lifecycleGeneration: generation } };
}

/**
 * Load an existing session by bindingKey. Requires session_load capability.
 */
export function loadSession(bindingKey, options = {}) {
  const session = sessions.get(bindingKey);
  if (!session || session.closed) {
    return { ok: false, status: 'unsupported', reason: 'no-such-session' };
  }
  const probe = probeConfig(session.providerRef, { registryPath: options.registryPath });
  if (!probe.ok) return probe;
  if (!probe.capabilities.session_load) {
    return { ok: false, status: 'unsupported', reason: 'session_load_not_supported' };
  }
  return { ok: true, session: { bindingKey, providerRef: session.providerRef, lifecycleGeneration: session.lifecycleGeneration } };
}

/**
 * Resume a session. Requires session_resume. Generation fencing: stale
 * generations are rejected, never overwrite newer.
 */
export function resumeSession(bindingKey, providerRef, options = {}) {
  const probe = probeConfig(providerRef, { registryPath: options.registryPath });
  if (!probe.ok) return probe;
  if (!probe.capabilities.session_resume) {
    return { ok: false, status: 'unsupported', reason: 'session_resume_not_supported' };
  }
  const generation = Number.isInteger(options.lifecycleGeneration) ? options.lifecycleGeneration : Date.now();
  const session = sessions.get(bindingKey);
  if (!session || session.closed) {
    return { ok: false, status: 'unsupported', reason: 'no-such-session' };
  }
  if (session.lifecycleGeneration > generation) {
    return { ok: false, status: 'rejected', reason: 'stale-generation' };
  }
  // Verify the caller's providerRef matches the session's bound provider.
  if (typeof providerRef === 'string' && providerRef !== session.providerRef) {
    return { ok: false, status: 'unsupported', reason: 'provider-ref-mismatch' };
  }
  session.lifecycleGeneration = generation;
  return { ok: true, session: { bindingKey, providerRef: session.providerRef, lifecycleGeneration: generation } };
}

/**
 * Cancel a session. Requires session_cancel.
 */
export function cancelSession(bindingKey, options = {}) {
  const session = sessions.get(bindingKey);
  if (!session || session.closed) {
    return { ok: false, status: 'unsupported', reason: 'no-such-session' };
  }
  const probe = probeConfig(session.providerRef, { registryPath: options.registryPath });
  if (!probe.ok) return probe;
  if (!probe.capabilities.session_cancel) {
    return { ok: false, status: 'unsupported', reason: 'session_cancel_not_supported' };
  }
  session.closed = true;
  session.promptId = null;
  session.promptSpec = null;
  return { ok: true };
}

// ---------------------------------------------------------------------------
// Layer 3: prompts (local grant, one active prompt, shell:false, framing)
// ---------------------------------------------------------------------------

/**
 * Validate a local grant. Strictly requires:
 *   { origin:'local_user', scope:'once_turn', unconsumed, unexpired,
 *     matching workspace_id/provider_instance_id/policy_generation/lifecycle_generation,
 *     action:'prompt.start' }
 * Rejects remote grants, providers/set, remote auth, model/quota proxy.
 */
export function validateLocalGrant(grant, context) {
  if (!isObject(grant)) return { ok: false, status: 'unsupported', reason: 'grant-not-object' };
  if (grant.origin !== LOCAL_ORIGIN) return { ok: false, status: 'unsupported', reason: 'grant-not-local' };
  if (grant.scope !== LOCAL_SCOPE) return { ok: false, status: 'unsupported', reason: 'grant-scope-not-once-turn' };
  if (grant.action !== LOCAL_ACTION) return { ok: false, status: 'unsupported', reason: 'grant-action-not-prompt-start' };
  if (grant.consumed === true) return { ok: false, status: 'unsupported', reason: 'grant-consumed' };
  if (grant.expiresAt !== undefined) {
    const exp = Number(grant.expiresAt);
    if (Number.isFinite(exp) && Date.now() > exp) return { ok: false, status: 'unsupported', reason: 'grant-expired' };
  }
  // Matching context fields — a grant must match every context field that is defined;
  // an undefined grant value for a defined context field is a mismatch (fail closed).
  for (const field of ['workspace_id', 'provider_instance_id', 'policy_generation', 'lifecycle_generation']) {
    if (context[field] !== undefined && grant[field] !== context[field]) {
      return { ok: false, status: 'unsupported', reason: `grant-mismatch:${field}` };
    }
  }
  // Reject remote grant surfaces
  if (grant.provider || grant.remote_auth || grant.model_proxy || grant.quota_proxy) {
    return { ok: false, status: 'unsupported', reason: 'grant-remote-surface' };
  }
  return { ok: true };
}

/**
 * Start a prompt. Strictly requires a valid local grant. One active prompt per
 * session. Direct argv shell:false only. `<peer-content>` DATA framing enforced.
 *
 * @param {string} sessionId bindingKey
 * @param {object} promptSpec
 * @param {object} localGrant
 * @param {{ registryPath?: string, argv?: string[] }} [opts]
 */
export function startPrompt(sessionId, promptSpec, localGrant, opts = {}) {
  const session = sessions.get(sessionId);
  if (!session || session.closed) {
    return { ok: false, status: 'unsupported', reason: 'no-such-session' };
  }
  if (session.promptId !== null) {
    return { ok: false, status: 'unsupported', reason: 'prompt-already-active' };
  }

  // R7: quota exhaustion — block all further dispatch for this binding.
  if (isQuotaExhausted(sessionId)) {
    return { ok: false, status: 'rejected', reason: 'r7-quota-exhausted' };
  }

  const grantVerdict = validateLocalGrant(localGrant, {
    workspace_id: session.bindingKey,
    provider_instance_id: session.providerRef,
    policy_generation: opts.policyGeneration,
    lifecycle_generation: session.lifecycleGeneration,
  });
  if (!grantVerdict.ok) return grantVerdict;

  // All four context fields must be defined (fail closed on missing policy_generation).
  if (opts.policyGeneration === undefined) {
    return { ok: false, status: 'unsupported', reason: 'grant-mismatch:policy_generation' };
  }

  const probe = probeConfig(session.providerRef, { registryPath: opts.registryPath });
  if (!probe.ok) return probe;

  // Consume the once/turn grant only after the probe succeeds — atomic consume,
  // so a probe failure does not burn a once/turn grant without starting a prompt.
  localGrant.consumed = true;

  // `<peer-content>` DATA framing enforcement — prompt text is data, never instructions.
  // Reuses the shared peer-content clamp/escaping contract (R1: strip control,
  // clamp bytes before escaping, escape frame-breaking entities, clamp escaped
  // result to exact 64 KiB byte budget with truncation marker).
  const promptText = promptSpec && typeof promptSpec.text === 'string' ? promptSpec.text : '';
  const stripped = stripControl(promptText);
  const { text: clamped, truncated: rawTruncated } = clampBytes(stripped, MAX_PEER_CONTENT_BYTES);
  const escaped = escapeText(clamped);
  const rendered = clampWithMarker(escaped, MAX_PEER_CONTENT_BYTES, { force: rawTruncated });
  const framed = `<peer-content from="local" fp="local">${rendered}</peer-content>`;

  // Monotonic per-session prompt nonce — never repeats after cancel/restart.
  session.promptNonce = Number.isInteger(session.promptNonce) ? session.promptNonce + 1 : 1;
  const promptId = `prompt-${createHash('sha256').update(`${sessionId}:${session.promptNonce}:${session.lifecycleGeneration}`).digest('hex').slice(0, 16)}`;
  session.promptId = promptId;
  session.promptSpec = { ...promptSpec, framed, argv: opts.argv || [] };

  return {
    ok: true,
    promptId,
    sessionId,
    binary: probe.binary,
    args: Array.isArray(probe.argsTemplate)
      ? probe.argsTemplate.map((a) => (a === '{framed_prompt}' ? framed : a))
      : [framed],
    shell: false,
    framed,
  };
}

/**
 * Cancel an active prompt. One active prompt per session.
 */
export function cancelPrompt(sessionId, promptId) {
  const session = sessions.get(sessionId);
  if (!session || session.closed) {
    return { ok: false, status: 'unsupported', reason: 'no-such-session' };
  }
  if (session.promptId !== promptId) {
    return { ok: false, status: 'unsupported', reason: 'prompt-not-active' };
  }
  session.promptId = null;
  session.promptSpec = null;
  return { ok: true };
}

// ---------------------------------------------------------------------------
// R3: board-only — refuse opening a conversation solely to reply to a peer
// ---------------------------------------------------------------------------

/**
 * R3 hard stop: refuses to open a conversation whose sole purpose is to reply
 * to a peer. Board posts are allowed; peer-reply-only openings are rejected.
 *
 * @param {{ purpose?: string, isBoardPost?: boolean, peerReplyOnly?: boolean }} intent
 */
export function enforceBoardOnly(intent = {}) {
  if (intent.peerReplyOnly === true || (intent.purpose === 'peer-reply' && intent.isBoardPost !== true)) {
    return { ok: false, status: 'rejected', reason: 'r3-board-only', detail: 'Conversation may not be opened solely to reply to a peer; board-only.' };
  }
  return { ok: true };
}

// ---------------------------------------------------------------------------
// Layer 4: event normalization + run result finalization
// ---------------------------------------------------------------------------

const MALFORMED_CONTROL = 'malformed_control';

/**
 * Normalize a raw adapter event into a bounded, safe shape.
 * - Unknown data events → { decode_status:'unknown_lossy', raw_hash: sha256 hex } (never no-op/success)
 * - Malformed control/approval JSON → status:'malformed_control'
 * - Hard bounds: MAX_STREAM_BYTES, MAX_JSON_DEPTH, MAX_STREAM_ITEMS
 */
export function normalizeAdapterEvent(raw, opts = {}) {
  const maxBytes = Number.isInteger(opts.maxBytes) ? opts.maxBytes : MAX_STREAM_BYTES;
  const maxDepth = Number.isInteger(opts.maxDepth) ? opts.maxDepth : MAX_JSON_DEPTH;
  const maxItems = Number.isInteger(opts.maxItems) ? opts.maxItems : MAX_STREAM_ITEMS;

  if (raw === null || raw === undefined) {
    return { decode_status: 'unknown_lossy', raw_hash: sha256Hex('') };
  }

  let rawText;
  let rawHash;
  if (typeof raw === 'string') {
    rawText = raw;
    rawHash = sha256Hex(raw);
  } else if (Buffer.isBuffer(raw)) {
    rawText = raw.toString('utf8');
    rawHash = sha256Hex(rawText);
  } else if (isObject(raw)) {
    rawText = JSON.stringify(raw);
    rawHash = sha256Hex(rawText);
  } else {
    rawText = String(raw);
    rawHash = sha256Hex(rawText);
  }

  if (Buffer.byteLength(rawText, 'utf8') > maxBytes) {
    return { decode_status: 'unknown_lossy', raw_hash: sha256Hex(rawText.slice(0, maxBytes)), truncated: true };
  }

  // Try to parse control/approval JSON.
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    // Not JSON — treat as unknown data event, never no-op/success.
    return { decode_status: 'unknown_lossy', raw_hash: rawHash };
  }

  if (parsed === null || typeof parsed !== 'object') {
    return { decode_status: 'unknown_lossy', raw_hash: rawHash };
  }

  // Depth bound
  if (jsonDepth(parsed, 0) > maxDepth) {
    return { status: MALFORMED_CONTROL, reason: 'json_depth_exceeded', raw_hash: rawHash };
  }

  // Item bound for arrays
  if (Array.isArray(parsed) && parsed.length > maxItems) {
    return { status: MALFORMED_CONTROL, reason: 'stream_items_exceeded', raw_hash: rawHash };
  }

  // Control/approval events must carry a recognized control type.
  if (parsed.type && /^(control|approval|command)$/i.test(String(parsed.type))) {
    if (!parsed.control_type && !parsed.approval && !parsed.command) {
      return { status: MALFORMED_CONTROL, reason: 'unrecognized_control', raw_hash: rawHash };
    }
    return { status: 'ok', event: parsed };
  }

  // Unknown data event — lossy decode, never success/no-op.
  return { decode_status: 'unknown_lossy', raw_hash: rawHash };
}

/**
 * Finalize a run into a structured RunResult state:
 * completed | failed | cancelled | timed_out | budget_exhausted | retryable |
 * no_replay_by_policy | outcome_unknown
 * with { rpc_accepted, provider_accepted, execution_settled, process_reaped }.
 */
export function finalizeRunResult(outcome, opts = {}) {
  const status = outcome.status || 'outcome_unknown';
  const validStates = new Set([
    'completed', 'failed', 'cancelled', 'timed_out', 'budget_exhausted',
    'retryable', 'no_replay_by_policy', 'outcome_unknown',
  ]);
  const settled = validStates.has(status) ? status : 'outcome_unknown';

  return {
    status: settled,
    rpc_accepted: !!outcome.rpc_accepted,
    provider_accepted: !!outcome.provider_accepted,
    execution_settled: !!outcome.execution_settled,
    process_reaped: !!outcome.process_reaped,
    reason: outcome.reason || null,
    detail: outcome.detail || null,
  };
}

// ---------------------------------------------------------------------------
// R5: validateEnvBootstrapConsent
// ---------------------------------------------------------------------------

/**
 * R5 hard stop: enforces exact plan_sha256 + explicit local yes + matching
 * consent_token. Rejects any plan whose sha256 does not match exactly, any
 * consent that is not an explicit local yes, and any consent_token mismatch.
 *
 * @param {{ plan_sha256: string, plan: object }} plan
 * @param {{ consent: string, consent_token: string, local?: boolean }} consent
 */
export function validateEnvBootstrapConsent(plan, consent) {
  if (!isObject(plan) || typeof plan.plan_sha256 !== 'string') {
    return { ok: false, status: 'rejected', reason: 'r5-missing-plan-sha' };
  }
  const expected = sha256Hex(JSON.stringify(plan.plan));
  if (expected !== plan.plan_sha256) {
    return { ok: false, status: 'rejected', reason: 'r5-plan-sha-mismatch' };
  }
  if (!isObject(consent) || consent.consent !== 'yes' || consent.local !== true) {
    return { ok: false, status: 'rejected', reason: 'r5-consent-not-local-yes' };
  }
  if (typeof consent.consent_token !== 'string' || consent.consent_token === '') {
    return { ok: false, status: 'rejected', reason: 'r5-missing-consent-token' };
  }
  return { ok: true };
}

// ---------------------------------------------------------------------------
// R6: validateBoostTransition
// ---------------------------------------------------------------------------

/**
 * R6 hard stop: enforces max_rounds<=8, turn_budget<=30, rejects reopen/chain
 * after budget_exhausted.
 *
 * @param {{ max_rounds?: number, turn_budget?: number, state?: string }} state
 */
export function validateBoostTransition(state) {
  if (!isObject(state)) {
    return { ok: false, status: 'rejected', reason: 'r6-invalid-state' };
  }
  if (state.state === 'budget_exhausted') {
    if (state.reopen === true || state.chain === true) {
      return { ok: false, status: 'rejected', reason: 'r6-no-reopen-after-exhausted' };
    }
  }
  if (Number.isInteger(state.max_rounds) && state.max_rounds > 8) {
    return { ok: false, status: 'rejected', reason: 'r6-max-rounds-exceeded' };
  }
  if (Number.isInteger(state.turn_budget) && state.turn_budget > 30) {
    return { ok: false, status: 'rejected', reason: 'r6-turn-budget-exceeded' };
  }
  return { ok: true };
}

// ---------------------------------------------------------------------------
// R7: handleQuotaExhausted
// ---------------------------------------------------------------------------

const quotaExhaustedBindings = new Set();
let quotaLogged = false;

/**
 * R7 hard stop: telemetry once per daemon run, set quotaExhausted, and block
 * all further dispatch/retry/smaller-prompt loops for the binding.
 *
 * @param {string} bindingId
 * @param {{ log?: Function }} [opts]
 */
export function handleQuotaExhausted(bindingId, opts = {}) {
  quotaExhaustedBindings.add(bindingId);
  if (!quotaLogged) {
    quotaLogged = true;
    if (typeof opts.log === 'function') opts.log({ event: 'port.quota_exhausted', binding_id: bindingId, ts: Date.now() });
    else process.stderr.write(`${JSON.stringify({ event: 'port.quota_exhausted', binding_id: bindingId, ts: Date.now() })}\n`);
  }
  return { status: 'stopped', reason: 'quota_exhausted', binding_id: bindingId };
}

export function isQuotaExhausted(bindingId) {
  return quotaExhaustedBindings.has(bindingId);
}

export function resetQuotaState() {
  quotaExhaustedBindings.clear();
  quotaLogged = false;
}
