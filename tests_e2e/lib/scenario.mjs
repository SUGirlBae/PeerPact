// Shared scenario helpers for Tier 3 (pairwise) and Tier 4 (workflow) E2E tests.
// Pure composition over lib/harness.mjs: no mocks of PeerPact node, crypto, store, sync, MCP, hooks or PeerUI logic.

import assert from 'node:assert/strict';
import http from 'node:http';
import { readFileSync } from 'node:fs';
import path from 'node:path';

import {
  PLUGIN_ROOT,
  buildIsolatedEnv,
  evalPeerUiFrontend,
  isHarnessElementVisible,
  pairTwoNodes,
  rawHttp,
  runHookScript,
  startNode,
  startPeerUiHttpServer,
  startRelay,
  waitFor,
} from './harness.mjs';

/** Tracks every spawned resource so each test cleans up deterministically (reverse order). */
export function createFleet() {
  const stoppers = [];
  return {
    async node(opts) {
      const n = await startNode(opts);
      stoppers.push(() => n.stop());
      return n;
    },
    async relay(opts) {
      const r = await startRelay(opts);
      stoppers.push(() => r.stop());
      return r;
    },
    async peerUi(nodeOrOpts) {
      const p = await startPeerUiHttpServer(nodeOrOpts);
      stoppers.push(() => p.close());
      return p;
    },
    async ui(baseUrl, opts) {
      const u = await evalPeerUiFrontend(baseUrl, opts);
      stoppers.push(() => u.dispose());
      return u;
    },
    add(stopFn) {
      stoppers.push(stopFn);
    },
    async stopAll() {
      for (const stop of stoppers.reverse()) {
        try {
          await stop();
        } catch {
          // Best-effort cleanup.
        }
      }
      stoppers.length = 0;
    },
  };
}

/**
 * Start a hub-and-spoke team: specs[0] is the hub, every other node is paired with the hub.
 * Optional per-spec `tags` are set through POST /v1/members/tags and awaited on the hub.
 */
export async function startHubTeam(fleet, specs, { projectId = 'default', mode = 'direct', relay = null } = {}) {
  const nodes = [];
  for (const spec of specs) {
    nodes.push(await fleet.node({
      name: spec.name,
      bindWorkspace: spec.bindWorkspace ?? false,
      initGit: spec.initGit ?? false,
      ...(relay ? { relayUrl: relay.url, relayToken: relay.token } : {}),
    }));
  }
  const hub = nodes[0];
  for (let i = 1; i < nodes.length; i += 1) {
    await pairTwoNodes(hub, nodes[i], {
      projectId,
      mode,
      ...(relay ? { relayUrl: relay.url } : {}),
    });
  }
  for (let i = 0; i < nodes.length; i += 1) {
    const tags = specs[i].tags;
    if (!tags || tags.length === 0) continue;
    const res = await nodes[i].httpJson('POST', '/v1/members/tags', { body: { project_id: projectId, tags } });
    assert.equal(res.status, 200, `tag set on ${nodes[i].name} failed: ${res.text}`);
    assert.equal(res.json?.ok, true, res.text);
    if (i > 0) {
      await waitPeerTag(hub, projectId, nodes[i].deviceFp, tags[0]);
    }
  }
  return { nodes, hub };
}

/** Wait until `observer` lists `targetFp` with `tag` in its effective tags (peerpact_peer_list). */
export async function waitPeerTag(observer, projectId, targetFp, tag) {
  return waitFor(async () => {
    const list = await observer.toolCall('peerpact_peer_list', { project_id: projectId }, { requireOk: true });
    const p = list.data.peers.find((x) => x.fingerprint === targetFp);
    return p && Array.isArray(p.tags) && p.tags.includes(tag) ? p : null;
  }, { message: `${observer.name} never observed tag '${tag}' on ${targetFp}` });
}

/** Wait for a pending event whose body contains `fragment` on `node`. */
export async function waitEvent(node, projectId, fragment, { mentionsOnly = false, timeoutMs = 15_000 } = {}) {
  return waitFor(async () => {
    const q = `/v1/events/pending?since=0&project_id=${encodeURIComponent(projectId)}${mentionsOnly ? '&mentions_only=true' : ''}`;
    const res = await node.httpJson('GET', q);
    return (res.json?.events || []).find((e) => String(e.body).includes(fragment)) || null;
  }, { timeoutMs, message: `${node.name} never received event containing '${fragment}'` });
}

/** Wait for a task_id to appear (optionally in `state`) in node's /v1/deck tasks. */
export async function waitDeckTask(node, projectId, taskId, state = null) {
  return waitFor(async () => {
    const d = await node.httpJson('GET', `/v1/deck?project_id=${encodeURIComponent(projectId)}`);
    const t = (d.json?.data?.tasks || []).find((x) => x.task_id === taskId && (state === null || x.state === state));
    return t || null;
  }, { message: `${node.name} deck never showed task ${taskId}${state ? ` in state ${state}` : ''}` });
}

export async function getGraph(node, projectId, query = '') {
  const res = await node.httpJson('GET', `/v1/graph?project_id=${encodeURIComponent(projectId)}${query}`);
  assert.equal(res.status, 200, `GET /v1/graph failed: ${res.text}`);
  assert.equal(res.json?.ok, true, res.text);
  return res.json.data;
}

export async function getDeck(node, projectId) {
  const res = await node.httpJson('GET', `/v1/deck?project_id=${encodeURIComponent(projectId)}`);
  assert.equal(res.status, 200, `GET /v1/deck failed: ${res.text}`);
  assert.equal(res.json?.ok, true, res.text);
  return res.json.data;
}

/** Drive a task through accept -> active -> submit (worker) and verify (coordinator). */
export async function completeTask(coordinator, worker, projectId, taskId, evidence = 'e2e-evidence') {
  await waitDeckTask(worker, projectId, taskId);
  await worker.toolCall('peerpact_task_accept', { project_id: projectId, task_id: taskId }, { requireOk: true });
  await worker.toolCall('peerpact_task_update', { project_id: projectId, task_id: taskId, state: 'active' }, { requireOk: true });
  await worker.toolCall('peerpact_task_submit', { project_id: projectId, task_id: taskId, evidence }, { requireOk: true });
  await waitDeckTask(coordinator, projectId, taskId, 'submitted');
  await coordinator.toolCall('peerpact_task_verify', { project_id: projectId, task_id: taskId }, { requireOk: true });
}

// ---------------------------------------------------------------------------
// Plugin hook wiring (derived from the shipped plugin/hooks.json, as Antigravity would run it)
// ---------------------------------------------------------------------------

/** Return wait-event.mjs argv declared in hooks.json for `eventName` (flat or matcher-grouped schema). */
export function hookArgsFromHooksJson(eventName, { toolName = null } = {}) {
  const hooks = JSON.parse(readFileSync(path.join(PLUGIN_ROOT, 'hooks.json'), 'utf8'))['peerpact-events'];
  const groups = hooks?.[eventName];
  assert.ok(Array.isArray(groups) && groups.length > 0, `hooks.json must define peerpact-events.${eventName}`);
  const entries = [];
  for (const g of groups) {
    if (g && Array.isArray(g.hooks)) {
      const matcher = typeof g.matcher === 'string' ? g.matcher.trim() : '';
      if (toolName && matcher !== '' && matcher !== '*' && !new RegExp(`^(?:${matcher})$`).test(toolName)) continue;
      entries.push(...g.hooks);
    } else if (g) {
      entries.push(g);
    }
  }
  const entry = entries.find((h) => h && typeof h.command === 'string' && h.command.includes('wait-event.mjs'));
  assert.ok(entry, `hooks.json ${eventName} must invoke wait-event.mjs`);
  const tokens = entry.command.trim().split(/\s+/);
  const idx = tokens.findIndex((t) => t.endsWith('wait-event.mjs'));
  return tokens.slice(idx + 1);
}

export function hookEnv(node, extra = {}) {
  return buildIsolatedEnv(node.tempDir, {
    PEERPACT_HOST: '127.0.0.1',
    PEERPACT_PORT_MCP: String(node.mcpPort),
    PEERPACT_DATA_DIR: node.dataDir,
    ...extra,
  });
}

/** Run wait-event.mjs the way Antigravity would: argv from hooks.json (or explicit), JSON on stdin. */
export function runWaitEvent(node, args, stdin, { env = null, script = 'wait-event.mjs' } = {}) {
  return runHookScript(script, args, { env: env || hookEnv(node), stdin });
}

export function isAllowResult(json) {
  return (json && Object.keys(json).length === 0) || json?.decision === 'allow';
}

/**
 * Serve `source`'s real /v1/deck (with a real lease held by `source`) from the point of view of `perspective`:
 * Bearer auth is checked against the perspective node's control.token, everything is forwarded to the real
 * source node, and only deck identity fields are relabelled so source-held leases appear peer-held.
 */
export async function startPerspectiveDeckProxy({ source, perspective }) {
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      if (req.headers.authorization !== `Bearer ${perspective.token}`) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'unauthorized' }));
        return;
      }
      try {
        const body = Buffer.concat(chunks).toString('utf8');
        const upstream = await rawHttp(source.baseUrl, req.method || 'GET', req.url || '/', {
          headers: { authorization: `Bearer ${source.token}` },
          ...(body ? { body } : {}),
        });
        let text = upstream.text;
        if ((req.url || '').startsWith('/v1/deck') && upstream.json?.data) {
          const relabelled = JSON.parse(JSON.stringify(upstream.json));
          relabelled.data.device_fp = perspective.deviceFp;
          if (relabelled.data.local_node) relabelled.data.local_node.fingerprint = perspective.deviceFp;
          text = JSON.stringify(relabelled);
        }
        res.writeHead(upstream.status, { 'content-type': 'application/json' });
        res.end(text);
      } catch (err) {
        res.writeHead(502, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: String(err) }));
      }
    });
  });
  await new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const port = server.address().port;
  return {
    port,
    close: () => new Promise((resolve) => {
      server.closeAllConnections?.();
      server.close(() => resolve());
    }),
  };
}

// ---------------------------------------------------------------------------
// PeerUI DOM helpers
// ---------------------------------------------------------------------------

export function visibleText(el) {
  return String(el?.textContent || '');
}

/** Click the Graph tab and return the #tab-graph panel (asserts it exists and is active/visible). */
export async function openGraphTab(ui) {
  const tab = ui.querySelector('[data-tab="graph"]');
  assert.ok(tab, 'Graph tab button [data-tab="graph"] missing from index.html');
  await ui.click(tab);
  const panel = ui.getById('tab-graph');
  assert.ok(panel, '#tab-graph panel missing');
  assert.equal(
    isHarnessElementVisible(panel) && (!panel.classList.contains('tab-body') || panel.classList.contains('active')),
    true,
    'Graph tab panel did not become active/visible after click',
  );
  return panel;
}

/** Click PeerUI refresh repeatedly until predicate() is truthy (poll interval is 2s). */
export async function refreshUntil(ui, predicate, { timeoutMs = 20_000, message = 'PeerUI condition never became true' } = {}) {
  return waitFor(async () => {
    const btn = ui.getById('refresh-btn');
    if (btn) await ui.click(btn);
    return predicate();
  }, { timeoutMs, intervalMs: 300, message });
}

/** Find the visible comms SVG under `panel` whose text mentions every needle (name or fingerprint). */
export function findVisibleSvgWith(panel, needleGroups) {
  const svgs = panel.querySelectorAll('svg').filter((s) => isHarnessElementVisible(s, panel));
  const matching = svgs.filter((s) => needleGroups.every((group) => group.some((n) => s.textContent.includes(n))));
  if (matching.length === 0) return null;
  const weight = (s) => s.querySelectorAll('circle, rect, g, line, path').length;
  return [...matching].sort((a, b) => weight(b) - weight(a))[0];
}

export async function postJson(baseUrl, urlPath, body) {
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  let json = null;
  try {
    json = await res.json();
  } catch {
    json = null;
  }
  return { status: res.status, json };
}

export async function getJson(baseUrl, urlPath) {
  const res = await fetch(`${baseUrl}${urlPath}`);
  let json = null;
  const text = await res.text();
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, json, text };
}
