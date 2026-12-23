import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

import { createPeerUiHandler } from '../sidecars/peer_ui/lib/handler.mjs';
import { registerPeerUiRoutes } from '../sidecars/peer_ui/main.mjs';
import { createNodeClient, mapPeerUiProxyPath } from '../sidecars/peer_ui/lib/node_client.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SIDECAR_DIR = path.join(ROOT, 'sidecars', 'peer_ui');
const MAX_BODY = 64 * 1024;

function tempDir(t) {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'm3-peer-ui-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function serve(t, handler) {
  const server = http.createServer(handler);
  t.after(async () => {
    server.closeAllConnections?.();
    if (server.listening) await new Promise((resolve) => server.close(resolve));
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}

function response(status, body) {
  return { status, body };
}

function staticText(...parts) {
  if (parts.length > 0) return parts.map((name) => readFileSync(path.join(SIDECAR_DIR, name), 'utf8')).join('\n');
  return fs.readdirSync(SIDECAR_DIR, { recursive: true })
    .filter((name) => /\.(?:html|css|js|mjs)$/i.test(name))
    .map((name) => readFileSync(path.join(SIDECAR_DIR, name), 'utf8'))
    .join('\n');
}

// ---------------------------------------------------------------------------
// Sidecar proxy fail-closed and raw-body boundary tests.
// ---------------------------------------------------------------------------

test('m3_sidecar_proxy_fails_closed_without_daemon_or_local_fallback', async (t) => {
  const unavailable = createPeerUiHandler({
    nodeClient: { proxy: async () => { throw new Error('daemon unreachable'); } },
  });
  for (const [method, url, body] of [
    ['GET', '/api/provider/state', ''],
    ['POST', '/api/provider/observe-only', '{"enabled":true}'],
    ['POST', '/api/handoff/v2/prepare', '{}'],
    ['POST', '/api/handoff/v2/receive', '{"capsule":{}}'],
  ]) {
    const reply = await unavailable.dispatch({ method, url, body });
    assert.equal(reply.status, 503, `${method} ${url} must be unavailable: ${JSON.stringify(reply.body)}`);
    assert.notEqual(reply.status, 200, 'must never use a local fallback');
  }

  const missingProxy = createPeerUiHandler({ nodeClient: {} });
  const missing = await missingProxy.dispatch({ method: 'GET', url: '/api/provider/state' });
  assert.equal(missing.status, 503);

  const notFound = createPeerUiHandler({
    nodeClient: { proxy: async () => response(404, { ok: false, error: 'not_found' }) },
  });
  const noFallback = await notFound.dispatch({ method: 'GET', url: '/api/provider/state' });
  assert.equal(noFallback.status, 404);
  assert.deepEqual(noFallback.body, { ok: false, error: 'not_found' });
});

test('m3_sidecar_proxy_enforces_raw_64k_body_and_upstream_json_contract', async (t) => {
  const calls = [];
  const client = {
    proxy: async (method, route, body) => {
      calls.push({ method, route, body });
      return response(200, { ok: true, data: { echoed: true } });
    },
  };
  const handler = createPeerUiHandler({ nodeClient: client });
  const exact = await handler.dispatch({
    method: 'POST',
    url: '/api/provider/observe-only',
    body: JSON.stringify({ enabled: true }),
  });
  assert.equal(exact.status, 200);
  assert.equal(calls.at(-1).route, '/api/provider/observe-only');

  const oversized = await handler.dispatch({
    method: 'POST',
    url: '/api/handoff/v2/receive',
    body: 'x'.repeat(MAX_BODY + 1),
  });
  assert.equal(oversized.status, 413);
  assert.equal(oversized.body.error, 'payload_too_large');
  assert.equal(calls.length, 1, 'oversized body must not reach daemon');

  const invalidEnabled = await handler.dispatch({
    method: 'POST',
    url: '/api/provider/observe-only',
    body: JSON.stringify({ enabled: 'true' }),
  });
  assert.equal(invalidEnabled.status, 400);
  assert.equal(invalidEnabled.body.error, 'invalid_enabled');

  const malformedRequest = await handler.dispatch({
    method: 'POST',
    url: '/api/handoff/v2/prepare',
    body: '{not-json',
  });
  assert.equal(malformedRequest.status, 400);
  assert.equal(malformedRequest.body.error, 'invalid_json');

  const objectOversized = await handler.dispatch({
    method: 'POST',
    url: '/api/handoff/v2/receive',
    body: { capsule: { summary: 'x'.repeat(MAX_BODY) } },
  });
  assert.equal(objectOversized.status, 413);
  assert.equal(objectOversized.body.error, 'payload_too_large');

  for (const status of [403, 409, 502, 503]) {
    const upstream = createPeerUiHandler({
      nodeClient: { proxy: async () => response(status, { ok: false, error: `upstream_${status}` }) },
    });
    const preserved = await upstream.dispatch({ method: 'GET', url: '/api/provider/state' });
    assert.equal(preserved.status, status);
    assert.equal(preserved.body.error, `upstream_${status}`);
  }
  const timeout = createPeerUiHandler({
    nodeClient: { proxy: async () => { throw Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' }); } },
  });
  assert.equal((await timeout.dispatch({ method: 'GET', url: '/api/provider/state' })).status, 503);

  const malformed = createPeerUiHandler({
    nodeClient: { proxy: async () => response(200, '{not-json') },
  });
  const badUpstream = await malformed.dispatch({
    method: 'GET',
    url: '/api/provider/state',
  });
  assert.equal(badUpstream.status, 502);
  assert.equal(badUpstream.body.error, 'invalid_json');
});

// ---------------------------------------------------------------------------
// Node client mapping and credential non-disclosure.
// ---------------------------------------------------------------------------

test('m3_registerPeerUiRoutes_preserves_raw_body_and_get_query_without_body_rejection', async () => {
  const routes = [];
  const calls = [];
  const app = { page() {}, api: (path, callback, method) => routes.push({ path, callback, method }) };
  const handler = {
    readAsset: () => ({ status: 200, body: {} }),
    handleApi: async (...args) => {
      calls.push(args);
      return { status: 200, body: { ok: true } };
    },
  };
  class ResponseType {
    constructor(body, options) { this.body = body; this.options = options; }
  }
  registerPeerUiRoutes(app, handler, ResponseType);
  const route = routes.find((item) => item.path === '/api/provider/state' && item.method === 'GET');
  assert.ok(route);
  const result = await route.callback({ project_id: 'project-1', rawBody: '{"ignored":true}', signal: null });
  assert.equal(result.options.status, 200);
  assert.equal(calls[0][0], 'GET');
  assert.equal(calls[0][1], '/api/provider/state');
  assert.deepEqual(calls[0][2], {});
  assert.equal(calls[0][3].project_id, 'project-1');
  assert.equal(calls[0][4].rawBody, '{"ignored":true}');

  const actual = createPeerUiHandler({ nodeClient: { proxy: async () => response(200, { ok: true }) } });
  const queryReply = await actual.handleApi('GET', '/api/provider/state', {}, { project_id: 'project-1' });
  assert.notEqual(queryReply.status, 400);
});

test('m3_mapPeerUiProxyPath_maps_exact_provider_and_handoff_routes', () => {
  const expected = new Map([
    ['/api/provider/state', '/v1/provider/state'],
    ['/api/provider/observe-only', '/v1/provider/observe-only'],
    ['/api/handoff/v2/prepare', '/v1/handoff/v2/prepare'],
    ['/api/handoff/v2/receive', '/v1/handoff/v2/receive'],
  ]);
  for (const [input, output] of expected) assert.equal(mapPeerUiProxyPath(input), output, input);
  for (const bad of [
    '/api/provider',
    '/api/provider/state/extra',
    '/api/provider/../ops/state',
    '/api/handoff/v2/receive/../../ops/state',
  ]) {
    assert.equal(mapPeerUiProxyPath(bad), null, `must reject ${bad}`);
  }
  assert.equal(mapPeerUiProxyPath('/api/provider/state?view=summary'), '/v1/provider/state?view=summary');
});

test('m3_node_client_proxy_never_leaks_control_token_in_result_or_error', async (t) => {
  const dir = tempDir(t);
  const token = 'm3-control-token-never-browser-visible';
  writeFileSync(path.join(dir, 'control.token'), `${token}\n`);
  const server = await serve(t, (req, res) => {
    assert.equal(req.headers.authorization, `Bearer ${token}`);
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: 'daemon_rejected', detail: token }));
  });
  const client = createNodeClient({ port: server.address().port, dataDir: dir, env: {} });
  const result = await client.proxy('GET', '/api/provider/state');
  assert.equal(result.status, 200);
  assert.equal(JSON.stringify(result.body).includes(token), false);
  assert.equal(JSON.stringify(result).includes(token), false);

  const unreachable = createNodeClient({ port: 1, token, env: {}, timeoutMs: 100 });
  const error = await unreachable.proxy('GET', '/api/provider/state');
  assert.equal(JSON.stringify(error).includes(token), false);
});

// ---------------------------------------------------------------------------
// Static DOM/i18n, safe rendering, and sink invariants.
// ---------------------------------------------------------------------------

test('m3_peer_ui_static_cards_have_required_i18n_and_fail_closed_checkboxes', () => {
  const html = readFileSync(path.join(SIDECAR_DIR, 'index.html'), 'utf8');
  const sessionsStart = html.indexOf('<section id="tab-sessions"');
  const sessionsEnd = html.indexOf('</section>', sessionsStart);
  assert.ok(sessionsStart >= 0 && sessionsEnd > sessionsStart, 'tab-sessions must exist');
  const sessions = html.slice(sessionsStart, sessionsEnd);
  assert.match(sessions, /id="provider-bridge-card"/);
  assert.match(sessions, /id="handoff-v2-card"/);
  for (const label of ['Provider Bridge', 'Handoff Capsule v2', 'Refresh', 'Observe-Only', 'Prepare', 'Receive']) {
    assert.match(sessions, new RegExp(label.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  }
  for (const cardId of ['provider-bridge-card', 'handoff-v2-card']) {
    const cardStart = sessions.indexOf(`id="${cardId}"`);
    const cardEnd = sessions.indexOf('</article>', cardStart);
    const card = sessions.slice(sessions.lastIndexOf('<article', cardStart), cardEnd);
    const visibleLabels = [...card.matchAll(/<((?:span\b[^>]*class="[^"]*field-label[^"]*"|button\b|h[1-6]\b)[^>]*)>([^<]+)<\//g)]
      .map((match) => ({ opening: match[1], text: match[2].trim() })).filter(({ text }) => text);
    assert.ok(visibleLabels.length > 0, `${cardId} needs visible labels`);
    for (const { opening, text } of visibleLabels) {
      assert.match(opening, /\bdata-vi="[^"]+"/, `label needs data-vi: ${cardId}/${text}`);
    }
  }
  for (const id of ['handoff-v2-policy-allowed', 'handoff-v2-capability-supported']) {
    const match = sessions.match(new RegExp(`<input[^>]*id="${id}"[^>]*>`));
    assert.ok(match, `missing ${id}`);
    assert.match(match[0], /type="checkbox"/);
    assert.doesNotMatch(match[0], /\bchecked\b/);
  }
});

test('m3_peer_ui_has_zero_html_sinks_and_xss_values_are_data_only', () => {
  const assets = staticText();
  for (const sink of ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'srcdoc', 'eval(', 'new Function(']) {
    assert.equal(assets.includes(sink), false, `forbidden HTML/JS sink: ${sink}`);
  }
  const app = readFileSync(path.join(SIDECAR_DIR, 'app.js'), 'utf8');
  assert.doesNotMatch(app, /omission[^\n]*innerHTML/i);
  assert.doesNotMatch(app, /summary[^\n]*innerHTML/i);
  const hostile = '<img src=x onerror=alert(1)>';
  assert.equal(assets.includes(hostile), false);
  const sandbox = { console, setTimeout, clearTimeout, TextEncoder, URLSearchParams };
  vm.runInNewContext(app, sandbox);
  const capsule = sandbox.__PEER_UI_LOGIC__.buildHandoffCapsuleFromValues({
    capsule_id: 'capsule-1', team_session_id: 'team-1', task_id: 'task-1',
    source_machine_fp: 'fp-1', source_teammate: 'peer-1', sanitized_local_session_ref: 'session-1',
    summary: 'handoff',
  }, 1000);
  assert.equal(capsule.sender_signature_hex, '');
  assert.equal(capsule.omission_report.residual_process_state, 'none');
  assert.equal(capsule.omission_report.residual_worktree_state, 'none');
  assert.equal(sandbox.__PEER_UI_LOGIC__.handoffCapsuleRequiredFieldsMissing(capsule), false);

  const nodes = new Map(['decision', 'receipt-state', 'duplicate', 'omission-report']
    .map((name) => [`handoff-v2-${name}`, { textContent: '', innerHTML: '' }]));
  sandbox.__PEER_UI_LOGIC__.renderHandoffOutcomeToDom(
    { getElementById: (id) => nodes.get(id) },
    { decision: hostile, state: hostile, duplicate: false, omission_report: hostile },
  );
  assert.equal(nodes.get('handoff-v2-decision').textContent, hostile);
  assert.equal(nodes.get('handoff-v2-receipt-state').textContent, hostile);
  assert.equal(nodes.get('handoff-v2-duplicate').textContent, 'false');
  assert.equal(nodes.get('handoff-v2-omission-report').textContent, hostile);
  for (const node of nodes.values()) {
    assert.equal(node.innerHTML, '', 'hostile data must not reach an HTML sink');
  }
});
