// SessionStart reads trusted local state, but all peer-authored text stays framed.
import { createHash } from 'node:crypto';
import { acquireConversationLock, readConversationState, writeConversationState } from './hook-state.mjs';

const ACTIVE_GOALS = new Set(['open', 'active', 'blocked']);
const ACTIVE_TASKS = new Set(['proposed', 'accepted', 'active', 'blocked', 'submitted', 'rejected']);

function objectOf(value) {
  return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
}

function text(value, max = 120) {
  return typeof value === 'string' ? value.slice(0, max) : '';
}

function list(value) {
  return Array.isArray(value) ? value.filter((entry) => entry !== null && entry !== undefined) : [];
}

function anchorField(value, max = 160) {
  return typeof value === 'string' ? value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}<>]+/gu, ' ').trim().slice(0, max) : '';
}

/** Build a trusted local role anchor, or null when no valid callsign is configured. */
export function buildRoleAnchor(env = {}) {
  const callsign = env?.PEERPACT_ROLE_CALLSIGN;
  if (typeof callsign !== 'string') return null;
  const match = /^@[a-z0-9][a-z0-9_-]{0,31}\(([^\p{Cc}\p{Cf}\p{Zl}\p{Zp}@()\[\]{}<>]{1,128})\)$/u.exec(callsign);
  if (!match || !match[1].trim()) return null;
  const project = anchorField(env?.PEERPACT_PROJECT_ID, 256) || 'default';
  const rawPaths = anchorField(env?.PEERPACT_OWNED_PATHS, 4096);
  let paths = [];
  if (rawPaths.startsWith('[')) {
    try {
      const parsed = JSON.parse(rawPaths);
      if (Array.isArray(parsed)) paths = parsed;
    } catch { /* A malformed optional path list must not break a hook. */ }
  } else if (rawPaths) {
    paths = rawPaths.split(',');
  }
  const owned = paths.map((entry) => anchorField(entry)).filter(Boolean).slice(0, 16).join(', ') || 'none declared';
  return `[PeerPact Role Anchor] Active Callsign: ${callsign} | Project: ${project} | Owned Paths: ${owned}`;
}

export function roleAnchorEvent(env = {}) {
  const anchor = buildRoleAnchor(env);
  return anchor ? { kind: 'peerpact.role_anchor', text: anchor } : null;
}

export function buildSessionDigestEvent(payload) {
  const deck = objectOf(objectOf(payload).data ?? payload);
  const overview = objectOf(deck.overview);
  const lines = [];
  const goals = list(deck.goals).filter((g) => ACTIVE_GOALS.has(g?.state));
  const tasks = list(deck.tasks).filter((task) => ACTIVE_TASKS.has(task?.state));
  const summarize = (items, idKey) => items.slice(0, 5)
    .map((item) => `${text(item?.[idKey], 64)}(${text(item?.state, 24)}): ${text(item?.title, 60)}`).join('; ');
  if (goals.length) lines.push(`active_goals: ${summarize(goals, 'goal_id')}`);
  if (tasks.length) lines.push(`active_tasks: ${summarize(tasks, 'task_id')}`);
  const attention = list(overview.attention).slice(0, 3);
  if (attention.length) lines.push(`attention: ${attention.map((a) => `${text(a?.kind, 24)}: ${text(a?.title || a?.detail, 80)}`).join('; ')}`);
  const stalls = list(deck.workflows).filter((w) => list(w?.stall_markers).length > 0).slice(0, 3);
  if (!attention.length && stalls.length) lines.push(`stalled_workflows: ${stalls.map((w) => text(w?.goal_id, 64)).join('; ')}`);
  const risks = list(overview.residual_risks).slice(0, 3);
  if (risks.length) lines.push(`residual_risks: ${risks.map((r) => text(typeof r === 'string' ? r : (r?.title || r?.reason), 80)).join('; ')}`);
  if (!lines.length) return null;
  return { kind: 'session.digest', peer_display_name: 'local-node', peer_fp: text(deck.device_fp, 128) || 'local', peer_role: 'local', text: lines.join('\n') };
}

function providerOf(parsed) {
  const value = text(parsed?.consumer || parsed?.format || 'agy', 64).toLowerCase();
  return ({ antigravity: 'agy', 'claude-code': 'claude', 'qwen-code': 'qwen', 'hermes-agent': 'hermes' })[value] || value;
}

function capsuleOf(message, provider) {
  const msg = objectOf(message);
  let body = objectOf(msg.body);
  if (typeof msg.body === 'string') {
    try { body = objectOf(JSON.parse(msg.body)); } catch { body = {}; }
  }
  const tags = [...list(msg.tags), ...list(body.tags)].filter((tag) => typeof tag === 'string');
  const markers = [...list(msg.markers), ...list(body.markers)];
  const isCapsule = tags.includes('context_handoff') || markers.some((m) => m === 'context_handoff' || m?.kind === 'context_handoff');
  if (!isCapsule || tags.includes(`src-${provider}`)) return null;
  // Handoffs are consumed locally once, never forwarded to another provider.
  const hop = body.hop_count ?? msg.hop_count ?? 1;
  if (!Number.isInteger(hop) || hop < 0 || hop > 1 || tags.some((tag) => {
    if (!tag.startsWith('hop-')) return false;
    const match = /^hop-(\d+)$/.exec(tag);
    return !match || !Number.isSafeInteger(Number(match[1])) || Number(match[1]) > 1;
  })) return null;
  const content = text(body.text || msg.text || (typeof msg.body === 'string' ? msg.body : ''), 8_000);
  if (!content.trim()) return null;
  const origin = tags.find((tag) => tag.startsWith('src-'));
  return {
    key: text(msg.msg_id, 128) || (Number.isInteger(msg.seq) ? `seq:${msg.seq}` : ''),
    seq: Number.isInteger(msg.seq) ? msg.seq : 0,
    event: { kind: 'context_handoff', seq: msg.seq, text: content, peer_display_name: origin?.slice(4) || text(msg.author_name, 128) || 'peer', peer_fp: text(msg.author_fp, 128) || 'local' },
  };
}

export async function sessionStartEvents({ request, base, parsed, hook, stateDir, env }) {
  const provider = providerOf(parsed);
  const explicitProvider = typeof parsed?.consumer === 'string' && parsed.consumer.trim() ? parsed.consumer.trim() : null;
  const scope = hook.conversationId
    ? (explicitProvider ? createHash('sha256').update(`${explicitProvider}:${hook.conversationId}`).digest('hex') : hook.conversationId)
    : `session-${provider.replace(/[^a-z0-9_-]/g, '-').slice(0, 32)}`;
  const digestEnabled = text(env.PEERPACT_SESSION_DIGEST).trim().toLowerCase() !== 'off';
  const projectId = text(env.PEERPACT_PROJECT_ID, 256).trim();
  const [boardOutcome, deckOutcome] = await Promise.allSettled([
    request('POST', '/v1/tools/peerpact_board_read', {
      ...base, timeoutMs: 500,
      body: { channel: 'handoff', marker: 'context_handoff', limit: 3, ...(projectId ? { project_id: projectId } : {}) },
    }),
    digestEnabled ? request('GET', `/v1/deck${projectId ? `?project_id=${encodeURIComponent(projectId)}` : ''}`, { ...base, timeoutMs: 500 }) : Promise.resolve(null),
  ]);
  const events = [];
  const release = acquireConversationLock(stateDir, scope);
  if (release) {
    try {
      const current = readConversationState(stateDir, scope);
      const seen = new Set(list(current.state?.capsule_ids).filter((id) => typeof id === 'string'));
      if (boardOutcome.status === 'fulfilled' && current.ok) {
        const payload = objectOf(objectOf(boardOutcome.value).data ?? boardOutcome.value);
        for (const message of list(payload.messages).slice(-3)) {
          const capsule = capsuleOf(message, provider);
          if (!capsule || !capsule.key || seen.has(capsule.key)) continue;
          events.push(capsule.event);
          seen.add(capsule.key);
        }
        if (events.length && !writeConversationState(stateDir, scope, { ...(current.state ?? {}), capsule_ids: [...seen].slice(-64) })) events.length = 0;
      }
    } finally { release(); }
  }
  if (digestEnabled && deckOutcome.status === 'fulfilled') {
    const digest = buildSessionDigestEvent(deckOutcome.value);
    if (digest) events.push(digest);
  }
  return events;
}
