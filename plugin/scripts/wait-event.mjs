#!/usr/bin/env node
// Bridge between the local PeerPact node and the Antigravity host.
//
// Three modes, one contract: print exactly one JSON object to stdout, then exit
// 0. Any failure (node down, bad JSON, timeout, unexpected envelope) prints `{}`
// and still exits 0, so a broken bridge can never break an agent turn.
//
//   --arm    POST /v1/events/arm, mark the session ready, print `{}`.
//   --drain  GET  /v1/events/pending?since=<seq>, print injectSteps if any.
//   --block  GET  /v1/events/next?since=<seq>&timeout=240, print the event.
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

/**
 * Run one bridge mode.
 *
 * @param {{ mode: string, since: number | null }} parsed Parsed argv.
 * @param {{ host?: string, port?: number }} [target] Optional override for tests.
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

  if (mode === 'arm') {
    await request('POST', '/v1/events/arm', { ...base, timeoutMs: HOOK_TIMEOUT_MS });
    return {};
  }

  if (mode === 'drain') {
    const hasExplicitSince = Number.isInteger(since) && since >= 0;
    const consumer = parsed && typeof parsed.consumer === 'string' && parsed.consumer.trim() !== ''
      ? parsed.consumer.trim()
      : undefined;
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
    const seqs = events.map((e) => e.seq).filter((s) => Number.isInteger(s) && s >= 0);
    if (seqs.length > 0) {
      const maxSeq = Math.max(...seqs);
      try {
        await request('POST', '/v1/events/ack', {
          ...base,
          timeoutMs: Math.min(1_500, HOOK_TIMEOUT_MS),
          body: { seq: maxSeq, consumer: consumer ?? 'hook' },
        });
      } catch {
        // Best-effort fail-open ack: transient failure must not drop injected hook output.
      }
    }
    return render(events);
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

async function main() {
  try {
    const out = await run(parseArgs(process.argv.slice(2)));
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
