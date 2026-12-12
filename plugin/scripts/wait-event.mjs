#!/usr/bin/env node
// Bridge between the local PeerPact node and the Antigravity host.
//
// Five modes, one contract: print exactly one JSON object to stdout, then exit
// 0. Any failure (node down, bad JSON, timeout, unexpected envelope) prints `{}`
// and still exits 0, so a broken bridge can never break an agent turn.
//
//   --arm    POST /v1/events/arm, mark the session ready, print `{}`.
//   --drain  GET  /v1/events/pending?since=<seq>, print injectSteps if any.
//   --block  GET  /v1/events/next?since=<seq>&timeout=240, print the event.
//   --stop   `Stop` hook: print `{}` or a strict StopHookResult
//            (`{decision:"continue", reason}`) when unread addressed/priority
//            peer events exist and the host is not already continuing.
//   --guard  `PreToolUse` hook: print `{}` or `{decision:"ask", reason}` when a
//            file-edit tool targets a path leased by another peer (fail-open).
//
// Hooks receive the Antigravity payload as JSON on stdin (`conversationId`,
// `hookEventName`, `invocationNum`, `continuationActive`, `toolCall`, ...). When
// a `conversationId` is present the event cursor is scoped to it
// (`consumer=hook:<conversationId>`), so two conversations never steal each
// other's events. Output keys are limited to what the host schema accepts: it
// parses hook output strictly and fails open on unknown keys.
//
// `--since` is optional and belongs to the caller. When it is absent the query
// string omits it entirely and the node answers from its own stored cursor;
// sending `since=0` instead would rewind a live cursor to the start of the log.
//
// `--block` prints the bare event when exactly one arrives (it runs as a plain
// background task, where the event is what the reader wants) and falls back to
// the injectSteps envelope when several arrive at once. Both shapes are pinned
// by the tests, because a consumer cannot be expected to guess which it got.

import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { controlAuthHeaders } from './lib/control-token.mjs';
import {
  acquireConversationLock,
  readConversationState,
  resolveStateDir,
  safeConversationId,
  writeConversationState,
} from './lib/hook-state.mjs';
import {
  findLeaseConflict,
  leaseDecision,
  leaseTargetPath,
  toLeaseKey,
} from './lib/lease-guard.mjs';
import { wrapPeerContent } from './lib/peer-content.mjs';

const DEFAULT_PORT = 8787;
const HOST = process.env.PEERPACT_HOST || '127.0.0.1';
const BLOCK_TIMEOUT_S = 240;

// Hook budget is 5 s. The node answers instantly; the shorter timeout is there
// so a hung socket cannot hold the turn hostage.
const HOOK_TIMEOUT_MS = 3_000;

// Must stay strictly greater than BLOCK_TIMEOUT_S: the server holds the request
// for the full 240 s, so a shorter client timeout would abort every long poll at
// the wire. Edit both numbers together or not at all.
const BLOCK_TIMEOUT_SLACK_MS = 15_000;
const BLOCK_TIMEOUT_MS = BLOCK_TIMEOUT_S * 1_000 + BLOCK_TIMEOUT_SLACK_MS;

// Recursion guard for envelopes nested more than the two levels the node uses.
// The wire shapes in use today are `{events: [...]}` and `{data: {events: [...]}}`,
// but a node behind a proxy can add a layer or two, and a depth-4 envelope is
// pinned by `wait-event.test.mjs`. Eight leaves slack without letting a
// self-referencing object walk forever inside a 5 s hook.
export const MAX_ENVELOPE_DEPTH = 8;

/**
 * Resolve the node port, rejecting empty/NaN/zero values.
 *
 * `Number('')` is 0, so a set-but-empty env var would otherwise bind nothing.
 *
 * @param {string | undefined} value Raw env value.
 * @returns {number} Usable port.
 */
export function resolvePort(value) {
  const parsed = Number(value);
  return Number.isInteger(parsed) && parsed > 0 && parsed <= 65535 ? parsed : DEFAULT_PORT;
}

/**
 * Parse argv into a mode, an optional cursor, and optional drain filters.
 *
 * An unusable `--since` yields `null`, which means "do not send one". Treating
 * it as 0 would silently rewind the node's cursor. Optional drain filter keys
 * (`mentionsOnly`, `channel`, `consumer`) are omitted when absent so
 * `parseArgs(['--drain'])` keeps `{ mode: 'drain', since: null }`.
 *
 * @param {string[]} argv Arguments after the script name.
 * @returns {{ mode: string, since: number | null, mentionsOnly?: boolean, channel?: string, consumer?: string }} Parsed options.
 */
export function parseArgs(argv) {
  const args = Array.isArray(argv) ? argv : [];
  const mode = args.includes('--arm')
    ? 'arm'
    : args.includes('--drain')
      ? 'drain'
      : args.includes('--block')
        ? 'block'
        : args.includes('--stop')
          ? 'stop'
          : args.includes('--guard')
            ? 'guard'
            : '';
  let since = null;
  const at = args.indexOf('--since');
  if (at !== -1) {
    const parsed = Number(args[at + 1]);
    if (Number.isInteger(parsed) && parsed >= 0) since = parsed;
  }
  const out = { mode, since };
  if (args.includes('--mentions-only')) out.mentionsOnly = true;
  const chAt = args.indexOf('--channel');
  if (chAt !== -1 && typeof args[chAt + 1] === 'string' && args[chAt + 1].trim() !== '' && !args[chAt + 1].startsWith('--')) {
    out.channel = args[chAt + 1].trim();
  }
  const conAt = args.indexOf('--consumer');
  if (conAt !== -1 && typeof args[conAt + 1] === 'string' && args[conAt + 1].trim() !== '' && !args[conAt + 1].startsWith('--')) {
    out.consumer = args[conAt + 1].trim();
  }
  return out;
}

/**
 * Build the query string, omitting `since` when the caller did not supply one.
 *
 * @param {{ since?: number | null, timeout?: number, cursor?: string, consumer?: string,
 *   mentionsOnly?: boolean, channel?: string }} params Query parameters.
 * @returns {string} Query string beginning with `?`, or the empty string.
 */
export function buildQuery(params = {}) {
  const parts = [];
  if (Number.isInteger(params.since) && params.since >= 0) parts.push(`since=${params.since}`);
  if (typeof params.cursor === 'string' && params.cursor.trim() !== '') {
    parts.push(`cursor=${encodeURIComponent(params.cursor.trim())}`);
  }
  if (typeof params.consumer === 'string' && params.consumer.trim() !== '') {
    parts.push(`consumer=${encodeURIComponent(params.consumer.trim())}`);
  }
  if (params.mentionsOnly === true) parts.push('mentions_only=true');
  if (typeof params.channel === 'string' && params.channel.trim() !== '') {
    parts.push(`channel=${encodeURIComponent(params.channel.trim())}`);
  }
  if (Number.isInteger(params.limit) && params.limit > 0) parts.push(`limit=${params.limit}`);
  if (Number.isInteger(params.timeout) && params.timeout > 0) parts.push(`timeout=${params.timeout}`);
  return parts.length === 0 ? '' : `?${parts.join('&')}`;
}

/**
 * Pull the event list out of whatever envelope the node used.
 *
 * Iterative, not recursive: an envelope that references itself must not blow the
 * stack inside a 5 s hook.
 *
 * @param {unknown} payload Parsed JSON body.
 * @returns {object[]} Events found, possibly empty.
 */
export function eventsOf(payload) {
  let node = payload;
  for (let depth = 0; depth < MAX_ENVELOPE_DEPTH; depth += 1) {
    if (!node || typeof node !== 'object') return [];
    if (Array.isArray(node.events)) return node.events.filter((e) => e && typeof e === 'object');
    if (node.event && typeof node.event === 'object') return [node.event];
    if (node.data && typeof node.data === 'object' && node.data !== node) {
      node = node.data;
      continue;
    }
    return [];
  }
  return [];
}

/**
 * Normalise a node `Event` (or structured goal/task/boost/git.sync event)
 * into the shape `wrapPeerContent` reads, preserving legacy test shapes.
 *
 * @param {unknown} event Raw event from `/v1/events/pending` or `/v1/events/next`.
 * @returns {Record<string, unknown>} Normalised event for [`wrapPeerContent`].
 */
export function formatEventForFrame(event) {
  if (!event || typeof event !== 'object') return event;
  const ev = event;
  const kind = typeof ev.kind === 'string' ? ev.kind.trim() : '';
  const hasNodeFields = typeof ev.author_name === 'string'
    || typeof ev.author_fp === 'string'
    || typeof ev.body === 'string';
  const hasStructuredFields = typeof ev.goal_id === 'string'
    || typeof ev.task_id === 'string'
    || typeof ev.boost_id === 'string'
    || typeof ev.repo_name === 'string'
    || typeof ev.bundle_hash === 'string';

  if (typeof ev.text === 'string' && !hasNodeFields && !hasStructuredFields) {
    return ev;
  }

  let baseText = typeof ev.text === 'string'
    ? ev.text
    : typeof ev.body === 'string'
      ? ev.body
      : ev.body && typeof ev.body === 'object' && typeof ev.body.text === 'string'
        ? ev.body.text
        : '';

  const details = [];
  if (kind.startsWith('goal.') || typeof ev.goal_id === 'string') {
    const parts = [
      typeof ev.goal_id === 'string' && !baseText.includes(ev.goal_id) ? `goal=${ev.goal_id}` : '',
      typeof ev.workflow_mode === 'string' ? `mode=${ev.workflow_mode}` : '',
      typeof ev.state === 'string' ? `state=${ev.state}` : '',
      typeof ev.assigned_to === 'string' && ev.assigned_to !== '' ? `assigned=${ev.assigned_to}` : '',
    ].filter(Boolean);
    if (parts.length > 0) details.push(`[${parts.join(' ')}]`);
    if (typeof ev.title === 'string' && ev.title !== '' && !baseText.includes(ev.title)) {
      details.push(ev.title);
    }
  } else if (kind.startsWith('task.') || typeof ev.task_id === 'string') {
    const parts = [
      typeof ev.task_id === 'string' && !baseText.includes(ev.task_id) ? `task=${ev.task_id}` : '',
      typeof ev.state === 'string' ? `state=${ev.state}` : '',
    ].filter(Boolean);
    if (parts.length > 0) details.push(`[${parts.join(' ')}]`);
    if (typeof ev.title === 'string' && ev.title !== '' && !baseText.includes(ev.title)) {
      details.push(ev.title);
    }
  } else if (kind.startsWith('boost.') || typeof ev.boost_id === 'string') {
    const parts = [
      typeof ev.boost_id === 'string' && !baseText.includes(ev.boost_id) ? `boost=${ev.boost_id}` : '',
      typeof ev.state === 'string' ? `state=${ev.state}` : '',
    ].filter(Boolean);
    if (parts.length > 0) details.push(`[${parts.join(' ')}]`);
  } else if (kind === 'git.sync' || typeof ev.repo_name === 'string') {
    const repo = typeof ev.repo_name === 'string' ? ev.repo_name : '';
    const branch = typeof ev.branch === 'string' ? ev.branch : '';
    const commit = typeof ev.head_commit === 'string' ? ev.head_commit : '';
    const parts = [
      repo ? `repo=${repo}${branch ? `@${branch}` : ''}` : '',
      commit && !baseText.includes(commit) ? `commit=${commit}` : '',
      typeof ev.patch_summary === 'string' && ev.patch_summary !== '' && !baseText.includes(ev.patch_summary)
        ? ev.patch_summary
        : '',
    ].filter(Boolean);
    if (parts.length > 0) details.push(`[${parts.join(' ')}]`);
  }

  if (typeof ev.project_id === 'string' && ev.project_id !== '' && !baseText.includes(ev.project_id)) {
    details.unshift(`project=${ev.project_id}`);
  }

  if (details.length > 0) {
    const suffix = details.join(' ');
    baseText = baseText === '' ? suffix : `${baseText}\n${suffix}`;
  }

  const out = { ...ev, text: baseText };
  if (typeof out.peer_display_name !== 'string' && typeof ev.author_name === 'string' && ev.author_name.trim() !== '') {
    out.peer_display_name = ev.author_name;
  }
  if (typeof out.peer_fp !== 'string' && typeof ev.author_fp === 'string' && ev.author_fp.trim() !== '') {
    out.peer_fp = ev.author_fp;
  }
  return out;
}

/**
 * Render events as the hook envelope the host understands.
 *
 * @param {object[]} events Peer events.
 * @returns {object} `{}` when idle, else `{ injectSteps: [...] }`.
 */
export function render(events) {
  const list = Array.isArray(events) ? events.filter((e) => e && typeof e === 'object') : [];
  if (list.length === 0) return {};
  return {
    injectSteps: [
      {
        systemMessage: {
          systemMessage: list.map((e) => wrapPeerContent(formatEventForFrame(e))).join('\n'),
        },
      },
    ],
  };
}

/**
 * Perform one HTTP request and parse the JSON reply.
 *
 * @param {string} method HTTP method.
 * @param {string} path Path plus query string.
 * @param {{ host?: string, port?: number, timeoutMs?: number, body?: unknown }} options Target and deadline.
 * @returns {Promise<unknown>} Parsed JSON body.
 */
export function request(method, path, options = {}) {
  const host = options.host || HOST;
  const port = Number.isInteger(options.port) && options.port > 0 ? options.port : resolvePort(process.env.PEERPACT_PORT_MCP);
  const timeoutMs = Number.isInteger(options.timeoutMs) && options.timeoutMs > 0 ? options.timeoutMs : HOOK_TIMEOUT_MS;
  const isPost = method.toUpperCase() === 'POST';
  const payload = options.body !== undefined
    ? (typeof options.body === 'string' ? options.body : JSON.stringify(options.body))
    : (isPost ? '{}' : null);
  const headers = {
    accept: 'application/json',
    ...controlAuthHeaders({
      token: options.token,
      env: options.env ?? process.env,
      dataDir: options.dataDir,
    }),
  };
  if (payload !== null) {
    headers['content-type'] = 'application/json';
    headers['content-length'] = String(Buffer.byteLength(payload, 'utf8'));
  }

  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      fn(value);
    };

    const req = http.request(
      { host, port, method, path, headers },
      (res) => {
        let raw = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => {
          raw += chunk;
        });
        res.on('error', (err) => finish(reject, err));
        res.on('end', () => {
          if (res.statusCode !== 200) {
            finish(reject, new Error(`HTTP ${res.statusCode}`));
            return;
          }
          try {
            finish(resolve, JSON.parse(raw));
          } catch {
            finish(reject, new Error('malformed JSON'));
          }
        });
      },
    );

    req.setTimeout(timeoutMs, () => {
      finish(reject, new Error('timeout'));
      req.destroy();
    });
    req.on('error', (err) => finish(reject, err));
    req.end(payload ?? undefined);
  });
}

/** How long to wait for the host to finish writing its JSON payload to stdin. */
export const STDIN_TIMEOUT_MS = 800;
const MAX_STDIN_BYTES = 1024 * 1024;

// A hook may print at most this many peer events in one `Stop` reason; the rest
// stay unacked and arrive on the next turn.
const STOP_REASON_MAX_EVENT_BYTES = 8 * 1024;

/**
 * Reduce the host's hook payload to the fields this script reads.
 *
 * Unknown shapes degrade to an empty object: a hook must never throw because a
 * newer host added or renamed a key.
 *
 * @param {unknown} raw Parsed stdin JSON.
 * @returns {{ conversationId?: string, hookEventName?: string, invocationNum?: number,
 *   continuationActive: boolean, terminationReason?: string, toolCall?: object,
 *   artifactDirectoryPath?: string, cwd?: string, workspacePaths: string[] }} Normalised input.
 */
export function normalizeHookInput(raw) {
  const src = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const out = {
    continuationActive: src.continuationActive === true,
    workspacePaths: Array.isArray(src.workspacePaths)
      ? src.workspacePaths.filter((p) => typeof p === 'string' && p.trim() !== '')
      : [],
  };
  const conversationId = safeConversationId(src.conversationId);
  if (conversationId !== null) out.conversationId = conversationId;
  if (typeof src.hookEventName === 'string') out.hookEventName = src.hookEventName;
  if (Number.isInteger(src.invocationNum)) out.invocationNum = src.invocationNum;
  if (typeof src.terminationReason === 'string') out.terminationReason = src.terminationReason;
  if (src.toolCall && typeof src.toolCall === 'object') out.toolCall = src.toolCall;
  if (typeof src.artifactDirectoryPath === 'string' && src.artifactDirectoryPath.trim() !== '') {
    out.artifactDirectoryPath = src.artifactDirectoryPath.trim();
  }
  if (typeof src.cwd === 'string' && src.cwd.trim() !== '') out.cwd = src.cwd.trim();
  return out;
}

/**
 * Read the hook payload the host writes to stdin.
 *
 * Resolves as soon as the buffered text parses as a JSON object (the host closes
 * the pipe right after writing, but there is no reason to wait for it), at end of
 * stream, or after `timeoutMs`, whichever comes first. A TTY, a closed pipe, a
 * non-JSON body, or an oversized body all resolve to `{}`.
 *
 * @param {NodeJS.ReadableStream & { isTTY?: boolean }} [stream] Input stream.
 * @param {{ timeoutMs?: number, maxBytes?: number }} [options] Overrides.
 * @returns {Promise<object>} Normalised hook input.
 */
export function readHookInput(stream = process.stdin, options = {}) {
  const timeoutMs = Number.isInteger(options.timeoutMs) && options.timeoutMs > 0
    ? options.timeoutMs
    : STDIN_TIMEOUT_MS;
  const maxBytes = Number.isInteger(options.maxBytes) && options.maxBytes > 0
    ? options.maxBytes
    : MAX_STDIN_BYTES;

  return new Promise((resolve) => {
    if (!stream || stream.isTTY === true || typeof stream.on !== 'function') {
      resolve(normalizeHookInput({}));
      return;
    }
    let buffer = '';
    let done = false;
    let timer = null;

    const tryParse = () => {
      try {
        const value = JSON.parse(buffer);
        return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
      } catch {
        return undefined;
      }
    };
    const finish = (value) => {
      if (done) return;
      done = true;
      if (timer !== null) clearTimeout(timer);
      stream.removeListener('data', onData);
      stream.removeListener('end', onEnd);
      stream.removeListener('error', onError);
      // Let the process exit even if the host keeps the pipe open.
      if (typeof stream.pause === 'function') stream.pause();
      resolve(normalizeHookInput(value));
    };
    function onData(chunk) {
      buffer += typeof chunk === 'string' ? chunk : chunk.toString('utf8');
      if (Buffer.byteLength(buffer, 'utf8') > maxBytes) {
        finish({});
        return;
      }
      const parsed = tryParse();
      if (parsed !== undefined) finish(parsed);
    }
    function onEnd() {
      finish(tryParse() ?? {});
    }
    function onError() {
      finish({});
    }

    if (typeof stream.setEncoding === 'function') stream.setEncoding('utf8');
    stream.on('data', onData);
    stream.on('end', onEnd);
    stream.on('error', onError);
    timer = setTimeout(() => finish(tryParse() ?? {}), timeoutMs);
    if (typeof timer.unref === 'function') timer.unref();
  });
}

function conversationConsumer(conversationId) {
  return `hook:${conversationId}`;
}

function maxSeqOf(events) {
  const seqs = events.map((e) => e.seq).filter((s) => Number.isInteger(s) && s >= 0);
  return seqs.length > 0 ? Math.max(...seqs) : null;
}

async function ackConsumer(base, seq, consumer) {
  try {
    await request('POST', '/v1/events/ack', {
      ...base,
      timeoutMs: Math.min(1_500, HOOK_TIMEOUT_MS),
      body: { seq, consumer },
    });
    return true;
  } catch {
    // Best-effort fail-open ack: transient failure must not drop injected hook output.
    return false;
  }
}

/**
 * Highest event seq currently queued on the node.
 *
 * Pages through `/v1/events/pending` because the node caps one page; the loop
 * is bounded so a runaway log cannot stall a 5 s hook.
 *
 * @param {object} base Request target.
 * @returns {Promise<number>} Head seq, 0 when the queue is empty.
 */
async function headSeq(base) {
  const PAGE = 128;
  let since = 0;
  let head = 0;
  for (let page = 0; page < 32; page += 1) {
    const payload = await request('GET', `/v1/events/pending${buildQuery({ since, limit: PAGE })}`, {
      ...base,
      timeoutMs: HOOK_TIMEOUT_MS,
    });
    const events = eventsOf(payload);
    const max = maxSeqOf(events);
    if (max === null) break;
    head = Math.max(head, max);
    if (events.length < PAGE || max <= since) break;
    since = max;
  }
  return head;
}

/**
 * Fast-forward a conversation's cursor to the head of the queue, once.
 *
 * Without this a brand-new conversation (new consumer, cursor 0) would be fed
 * the node's whole event history. The marker lives in the hook state file, so
 * later hooks of the same conversation leave the cursor alone.
 *
 * @param {object} base Request target.
 * @param {string} conversationId Safe conversation id.
 * @param {string} stateDir Hook state directory.
 * @returns {Promise<'seeded' | 'existing' | 'unavailable'>} What happened.
 */
async function seedConversation(base, conversationId, stateDir) {
  const current = readConversationState(stateDir, conversationId);
  if (!current.ok) return 'unavailable';
  if (current.state && Number.isFinite(current.state.seeded_at)) return 'existing';
  const head = await headSeq(base);
  if (head > 0) await ackConsumer(base, head, conversationConsumer(conversationId));
  const written = writeConversationState(stateDir, conversationId, {
    ...(current.state ?? {}),
    seeded_at: Date.now(),
  });
  return written ? 'seeded' : 'unavailable';
}

/**
 * `Stop` hook: keep the agent alive when peers wrote to it while it worked.
 *
 * Emits `{}` (let the agent stop) unless all of these hold:
 *   - the host is not already continuing because of an earlier `Stop` hook,
 *   - the node reports unread events that are addressed to this machine or are
 *     priority workflow kinds (the node's own `mentions_only` filter decides),
 *   - no other `Stop` hook of this conversation is mid-flight (race lock).
 * Then it returns the strict `{decision:"continue", reason}` shape with every
 * unread event framed as `<peer-content>` and acks them, so they are delivered
 * exactly once.
 *
 * @param {{ consumer?: string }} parsed Parsed argv.
 * @param {ReturnType<typeof normalizeHookInput>} hook Hook input.
 * @param {object} base Request target.
 * @param {string} stateDir Hook state directory.
 * @returns {Promise<object>} Hook output.
 */
async function runStop(parsed, hook, base, stateDir) {
  if (hook.continuationActive === true) return {};

  const cid = hook.conversationId;
  const consumer = parsed?.consumer ?? (cid ? conversationConsumer(cid) : 'hook');
  const release = cid ? acquireConversationLock(stateDir, cid) : null;
  if (cid && release === null) return {};

  try {
    let floor = -1;
    if (cid && parsed?.consumer === undefined) {
      if (await seedConversation(base, cid, stateDir) === 'seeded') return {};
      const { state } = readConversationState(stateDir, cid);
      if (state && Number.isInteger(state.last_continued_seq)) floor = state.last_continued_seq;
    }
    const unread = (payload) => eventsOf(payload).filter((e) => !Number.isInteger(e.seq) || e.seq > floor);
    const common = { cursor: 'auto', consumer };

    const addressed = unread(await request(
      'GET',
      `/v1/events/pending${buildQuery({ ...common, mentionsOnly: true })}`,
      { ...base, timeoutMs: HOOK_TIMEOUT_MS },
    ));
    if (addressed.length === 0) return {};

    // Deliver everything unread, not just the addressed subset: the cursor is one
    // integer, so acking past the addressed events would silently drop the rest.
    const everything = unread(await request(
      'GET',
      `/v1/events/pending${buildQuery(common)}`,
      { ...base, timeoutMs: HOOK_TIMEOUT_MS },
    ));
    const events = everything.length > 0 ? everything : addressed;

    const maxSeq = maxSeqOf(events);
    if (maxSeq !== null) {
      if (cid) {
        const { state } = readConversationState(stateDir, cid);
        writeConversationState(stateDir, cid, { ...(state ?? {}), last_continued_seq: maxSeq });
      }
      await ackConsumer(base, maxSeq, consumer);
    }

    const blocks = events.map((e) => wrapPeerContent(
      formatEventForFrame(e),
      { maxBytes: STOP_REASON_MAX_EVENT_BYTES },
    ));
    return {
      decision: 'continue',
      reason: `PeerPact: ${events.length} unread peer event(s) arrived before you stopped. `
        + `Handle them (reply on the board or continue the task), then stop.\n${blocks.join('\n')}`,
    };
  } finally {
    if (release) release();
  }
}

/**
 * `PreToolUse` hook: warn before a file edit collides with a peer's lease.
 *
 * Strictly advisory and fail-open: any problem (node down, unknown payload,
 * unmappable path, unknown local fingerprint) yields `{}`. A conflict yields
 * `{decision:"ask", reason}`; `PEERPACT_LEASE_GUARD=deny` hardens that to `deny`
 * and `=off` disables the guard.
 *
 * @param {ReturnType<typeof normalizeHookInput>} hook Hook input.
 * @param {object} base Request target.
 * @param {Record<string, string | undefined>} env Environment.
 * @returns {Promise<object>} Hook output.
 */
async function runGuard(hook, base, env) {
  const setting = typeof env.PEERPACT_LEASE_GUARD === 'string'
    ? env.PEERPACT_LEASE_GUARD.trim().toLowerCase()
    : '';
  if (setting === 'off') return {};

  const target = leaseTargetPath(hook.toolCall);
  if (target === null) return {};
  const key = toLeaseKey(target, [hook.cwd, ...hook.workspacePaths].filter(Boolean));
  if (key === null) return {};

  const projectId = typeof env.PEERPACT_PROJECT_ID === 'string' ? env.PEERPACT_PROJECT_ID.trim() : '';
  const query = projectId !== '' ? `?project_id=${encodeURIComponent(projectId)}` : '';
  const payload = await request('GET', `/v1/deck${query}`, {
    ...base,
    timeoutMs: Math.min(2_000, HOOK_TIMEOUT_MS),
  });
  const deck = payload && typeof payload === 'object' && payload.data && typeof payload.data === 'object'
    ? payload.data
    : payload;
  const selfFp = typeof deck?.device_fp === 'string' && deck.device_fp !== ''
    ? deck.device_fp
    : (typeof deck?.local_node?.fingerprint === 'string' ? deck.local_node.fingerprint : '');
  if (selfFp === '') return {};

  const conflict = findLeaseConflict(deck.leases, key, {
    selfFp,
    now: Date.now(),
    ...(projectId !== '' ? { projectId } : {}),
  });
  if (conflict === null) return {};
  return leaseDecision(conflict, key, { peers: deck.peers, mode: setting === 'deny' ? 'deny' : 'ask' });
}

/**
 * Run one bridge mode.
 *
 * @param {{ mode: string, since: number | null, consumer?: string, channel?: string,
 *   mentionsOnly?: boolean }} parsed Parsed argv.
 * @param {{ host?: string, port?: number, token?: string, env?: object, dataDir?: string,
 *   hookInput?: object, stateDir?: string }} [target] Optional overrides for tests.
 *   `hookInput` is the (raw or normalised) hook stdin payload.
 * @returns {Promise<object>} The object to print.
 */
export async function run(parsed, target = {}) {
  const mode = parsed && typeof parsed.mode === 'string' ? parsed.mode : '';
  const since = parsed && Number.isInteger(parsed.since) ? parsed.since : null;
  const base = {
    host: target.host || HOST,
    port: target.port || resolvePort(process.env.PEERPACT_PORT_MCP),
    ...(target.token !== undefined ? { token: target.token } : {}),
    ...(target.env !== undefined ? { env: target.env } : {}),
    ...(target.dataDir !== undefined ? { dataDir: target.dataDir } : {}),
  };
  const hook = normalizeHookInput(target.hookInput);
  const env = target.env ?? process.env;
  const stateDir = resolveStateDir({
    artifactDirectoryPath: hook.artifactDirectoryPath,
    env,
    override: target.stateDir,
  });

  if (mode === 'arm') {
    await request('POST', '/v1/events/arm', { ...base, timeoutMs: HOOK_TIMEOUT_MS });
    if (hook.conversationId && parsed?.consumer === undefined) {
      try {
        await seedConversation(base, hook.conversationId, stateDir);
      } catch {
        // Seeding is an optimisation; the session is armed either way.
      }
    }
    return {};
  }

  if (mode === 'drain') {
    const hasExplicitSince = Number.isInteger(since) && since >= 0;
    const explicitConsumer = parsed && typeof parsed.consumer === 'string' && parsed.consumer.trim() !== ''
      ? parsed.consumer.trim()
      : undefined;
    const scoped = explicitConsumer === undefined && !hasExplicitSince && hook.conversationId
      ? hook.conversationId
      : undefined;
    const consumer = explicitConsumer ?? (scoped ? conversationConsumer(scoped) : undefined);
    if (scoped && await seedConversation(base, scoped, stateDir) === 'seeded') return {};

    const channel = parsed && typeof parsed.channel === 'string' && parsed.channel.trim() !== ''
      ? parsed.channel.trim()
      : undefined;
    const query = buildQuery({
      since,
      ...(hasExplicitSince ? {} : { cursor: 'auto', consumer: consumer ?? 'hook' }),
      ...(hasExplicitSince && consumer ? { consumer } : {}),
      ...(parsed?.mentionsOnly === true ? { mentionsOnly: true } : {}),
      ...(channel ? { channel } : {}),
    });
    const payload = await request('GET', `/v1/events/pending${query}`, {
      ...base,
      timeoutMs: HOOK_TIMEOUT_MS,
    });
    const events = eventsOf(payload);
    const maxSeq = maxSeqOf(events);
    if (maxSeq !== null) await ackConsumer(base, maxSeq, consumer ?? 'hook');
    return render(events);
  }

  if (mode === 'stop') {
    return runStop(parsed, hook, base, stateDir);
  }

  if (mode === 'guard') {
    return runGuard(hook, base, env);
  }

  if (mode === 'block') {
    const payload = await request(
      'GET',
      `/v1/events/next${buildQuery({ since, timeout: BLOCK_TIMEOUT_S })}`,
      { ...base, timeoutMs: BLOCK_TIMEOUT_MS },
    );
    const events = eventsOf(payload);
    if (events.length === 1) return events[0];
    return render(events);
  }

  return {};
}

const HOOK_MODES = new Set(['arm', 'drain', 'stop', 'guard']);

async function main() {
  try {
    const parsed = parseArgs(process.argv.slice(2));
    const hookInput = HOOK_MODES.has(parsed.mode) ? await readHookInput(process.stdin) : {};
    const out = await run(parsed, { hookInput });
    process.stdout.write(`${JSON.stringify(out)}\n`);
  } catch {
    process.stdout.write('{}\n');
  }
  process.exitCode = 0;
}

// Only run when executed directly; importing the module for tests must not fire
// a request against a port the test never chose.
const invokedDirectly = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (invokedDirectly) {
  main();
}
