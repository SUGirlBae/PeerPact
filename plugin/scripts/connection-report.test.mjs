import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { createNodeClient } from '../sidecars/peer_ui/lib/node_client.mjs';
import { createPeerUiHandler } from '../sidecars/peer_ui/lib/handler.mjs';
import { evalPeerUiFrontend, startPeerUiHttpServer } from '../../tests_e2e/lib/harness.mjs';

const PLUGIN_DIR = fileURLToPath(new URL('..', import.meta.url));
const SIDECAR_DIR = join(PLUGIN_DIR, 'sidecars', 'peer_ui');
const SECRET_TOKEN = 'test-control-token-0123456789abcdef';
const FP8 = 'aa11bb22';
const FP8_OFFLINE = 'cc33dd44';

function startMockNode(opts = {}) {
  const expectedToken = opts.expectedToken ?? SECRET_TOKEN;
  const state = {
    reports: [],
    reconnects: [],
    routes: [],
    reconnectProbeStatus: opts.reconnectProbeStatus ?? 200,
    reconnectProbeDetail: opts.reconnectProbeDetail ?? 'signed_ack',
    tunnel: {
      enabled: true,
      provider: 'cloudflare',
      mode: 'quick',
      tailscale_mode: null,
      status: 'active',
      healthy: true,
      ingress_port: 18789,
      public_url: 'https://demo-diag.trycloudflare.com',
      static_url: null,
      effective_url: 'https://demo-diag.trycloudflare.com',
      has_token: false,
      pid: 4242,
      started_at_ms: Date.now() - 10_000,
      checked_at_ms: Date.now(),
      auto_restart: true,
      last_error: null,
      public_probe_status: 200,
      public_probe_latency_ms: 37,
      local_probe_ok: true,
    },
    peers: [
      {
        project_id: 'proj-1',
        fingerprint: FP8,
        display_name: 'peer-alpha',
        trust_state: 'pinned',
        online: true,
        transport_path: 'relay_ws_http',
        route: 'peer_relay',
        endpoint_configured: false,
        relay_configured: true,
        outbox_pending: 0,
        last_voucher_at_ms: Date.now() - 5_000,
        last_probe_status: 200,
        last_probe_latency_ms: 42,
        last_probe_detail: 'ok',
        last_probe_at_ms: Date.now() - 2_000,
      },
      {
        project_id: 'proj-1',
        fingerprint: FP8_OFFLINE,
        display_name: 'peer-offline',
        trust_state: 'pinned',
        online: false,
        transport_path: 'offline_outbox',
        route: 'offline_outbox',
        endpoint_configured: true,
        relay_configured: false,
        outbox_pending: 3,
        last_voucher_at_ms: null,
        last_probe_status: 504,
        last_probe_latency_ms: 5000,
        last_probe_detail: 'timeout',
        last_probe_at_ms: Date.now() - 15_000,
      },
    ],
  };

  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const auth = req.headers.authorization;
      if (typeof auth !== 'string' || !auth.startsWith('Bearer ') || auth.slice(7).trim() === '') {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'missing_control_token' }));
        return;
      }
      if (auth.slice(7) !== expectedToken) {
        res.writeHead(403, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'invalid_control_token' }));
        return;
      }

      let raw = '';
      req.setEncoding('utf8');
      req.on('data', (chunk) => { raw += chunk; });
      req.on('end', () => {
        const u = new URL(req.url, 'http://127.0.0.1');
        const routeKey = `${req.method} ${u.pathname}`;

        if (routeKey === 'GET /v1/deck') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({
            ok: true,
            data: {
              device_fp: '11223344',
              killed: false,
              transport_state: 'online',
              project_id: 'proj-1',
              local_node: { fingerprint: '11223344', display_name: 'Local', project_id: 'proj-1' },
              tunnel: state.tunnel,
              peers: state.peers.map((p) => ({
                fingerprint: p.fingerprint,
                display_name: p.display_name,
                project_id: p.project_id,
                trust_state: p.trust_state,
                online: p.online,
                outbox_pending: p.outbox_pending,
              })),
              tasks: [],
              goals: [],
              workflows: [],
              leases: [],
              board_messages: [],
              pending_events: 0,
              dropped_events: 0,
              audit_tail: [],
            },
          }));
          return;
        }

        if (routeKey === 'GET /v1/tunnel/status') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, data: state.tunnel }));
          return;
        }

        if (routeKey === 'GET /v1/probe/status') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, data: { peers: state.peers } }));
          return;
        }

        if (routeKey === 'GET /v1/version' || routeKey === 'GET /v1/mesh/status' || routeKey === 'GET /v1/harness/state') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, data: {} }));
          return;
        }

        if (routeKey === 'GET /v1/connection/report') {
          const pid = u.searchParams.get('project_id');
          state.reports.push({ project_id: pid });
          const filtered = pid ? state.peers.filter((p) => p.project_id === pid) : state.peers;
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({
            ok: true,
            data: {
              project_id: pid,
              transport_state: 'online',
              transport_kind: 'relay_ws_http',
              peers_online: filtered.filter((p) => p.online).length,
              outbox_pending: filtered.reduce((sum, p) => sum + p.outbox_pending, 0),
              peers: filtered,
              relays: [{
                project_id: pid || 'proj-1',
                route: 'peer_relay',
                peer_fp: FP8,
                mode: 'wss',
                ws_frames: 4,
                drain_requests: 1,
                failures: 0,
              }],
              cooldowns: [],
              checked_at_ms: Date.now(),
            },
          }));
          return;
        }

        if (req.method === 'POST' && /^\/v1\/peers\/[0-9a-f]{8}\/reconnect$/i.test(u.pathname)) {
          const fp = u.pathname.split('/')[3];
          const body = raw ? JSON.parse(raw) : {};
          state.reconnects.push({ fp, body });
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({
            ok: true,
            data: {
              peer_fp: fp,
              project_id: body.project_id || 'proj-1',
              probe: {
                project_id: body.project_id || 'proj-1',
                to: fp,
                probe_id: 'probe-1',
                status: state.reconnectProbeStatus,
                detail: state.reconnectProbeDetail,
                latency_ms: 30,
                route: state.reconnectProbeStatus === 200 ? 'peer_relay' : 'offline_outbox',
                transport_path: state.reconnectProbeStatus === 200 ? 'relay_ws_http' : 'offline_outbox',
              },
              outbox_pending: state.reconnectProbeStatus === 200 ? 0 : 3,
            },
          }));
          return;
        }

        if (req.method === 'POST' && /^\/v1\/peers\/[0-9a-f]{8}\/route$/i.test(u.pathname)) {
          const fp = u.pathname.split('/')[3];
          const body = raw ? JSON.parse(raw) : {};
          state.routes.push({
            fp,
            hasEndpoint: Object.hasOwn(body, 'endpoint'),
            hasRelay: Object.hasOwn(body, 'relay_url'),
            endpoint: body.endpoint,
            relay_url: body.relay_url,
          });
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({
            ok: true,
            data: {
              peer_fp: fp,
              updated: true,
              endpoint_configured: typeof body.endpoint === 'string',
              relay_configured: typeof body.relay_url === 'string',
              project_id: 'proj-1',
            },
          }));
          return;
        }

        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'not_found' }));
      });
    });
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        port,
        state,
        reports: state.reports,
        reconnects: state.reconnects,
        routes: state.routes,
        close: () => new Promise((done) => {
          server.closeAllConnections?.();
          server.close(done);
        }),
      });
    });
  });
}

test('GET /api/connection/report proxies to /v1/connection/report preserving project_id query', async () => {
  const mock = await startMockNode();
  try {
    const handler = createPeerUiHandler({
      nodeClient: createNodeClient({ port: mock.port, token: SECRET_TOKEN }),
    });
    const reply = await handler.dispatch({
      method: 'GET',
      url: '/api/connection/report?project_id=proj-1',
    });
    assert.equal(reply.status, 200);
    assert.equal(reply.body.ok, true);
    assert.equal(reply.body.data.transport_state, 'online');
    assert.equal(reply.body.data.project_id, 'proj-1');
    assert.equal(reply.body.data.peers.length, 2);
    assert.deepEqual(mock.reports, [{ project_id: 'proj-1' }]);
  } finally {
    await mock.close();
  }
});

test('GET /api/connection/report without project_id omits query parameter', async () => {
  const mock = await startMockNode();
  try {
    const handler = createPeerUiHandler({
      nodeClient: createNodeClient({ port: mock.port, token: SECRET_TOKEN }),
    });
    const reply = await handler.dispatch({ method: 'GET', url: '/api/connection/report' });
    assert.equal(reply.status, 200);
    assert.equal(reply.body.ok, true);
    assert.equal(reply.body.data.project_id, null);
    assert.deepEqual(mock.reports, [{ project_id: null }]);
  } finally {
    await mock.close();
  }
});

test('POST /api/actions/peer-reconnect proxies to /v1/peers/:fp/reconnect and validates inputs', async () => {
  const mock = await startMockNode();
  try {
    const handler = createPeerUiHandler({
      nodeClient: createNodeClient({ port: mock.port, token: SECRET_TOKEN }),
    });
    const reply = await handler.dispatch({
      method: 'POST',
      url: '/api/actions/peer-reconnect',
      body: JSON.stringify({ fp: FP8.toUpperCase(), project_id: 'proj-1', timeout_ms: 5000 }),
    });
    assert.equal(reply.status, 200);
    assert.equal(reply.body.ok, true);
    assert.equal(reply.body.data.peer_fp, FP8);
    assert.equal(reply.body.data.probe.status, 200);
    assert.deepEqual(mock.reconnects, [{ fp: FP8, body: { project_id: 'proj-1', timeout_ms: 5000 } }]);

    // Reject malformed fingerprint (traversal or non-8-hex) and out-of-range timeout
    const badFp = await handler.dispatch({
      method: 'POST',
      url: '/api/actions/peer-reconnect',
      body: JSON.stringify({ fp: '../evil', timeout_ms: 5000 }),
    });
    assert.equal(badFp.status, 400);

    const badTimeout = await handler.dispatch({
      method: 'POST',
      url: '/api/actions/peer-reconnect',
      body: JSON.stringify({ fp: FP8, timeout_ms: 0 }),
    });
    assert.equal(badTimeout.status, 400);

    const nullProject = await handler.dispatch({
      method: 'POST',
      url: '/api/actions/peer-reconnect',
      body: JSON.stringify({ fp: FP8, project_id: null }),
    });
    assert.equal(nullProject.status, 400);
    assert.equal(mock.reconnects.length, 1, 'invalid reconnect requests must not reach Node');
  } finally {
    await mock.close();
  }
});

test('POST /api/actions/peer-reconnect omits absent optional fields cleanly', async () => {
  const mock = await startMockNode();
  try {
    const handler = createPeerUiHandler({
      nodeClient: createNodeClient({ port: mock.port, token: SECRET_TOKEN }),
    });
    const reply = await handler.dispatch({
      method: 'POST',
      url: '/api/actions/peer-reconnect',
      body: JSON.stringify({ fp: FP8 }),
    });
    assert.equal(reply.status, 200);
    assert.equal(reply.body.ok, true);
    assert.deepEqual(mock.reconnects, [{ fp: FP8, body: {} }]);
  } finally {
    await mock.close();
  }
});

test('POST /api/actions/peer-route proxies to /v1/peers/:fp/route and distinguishes absent vs null vs value', async () => {
  const mock = await startMockNode();
  try {
    const handler = createPeerUiHandler({
      nodeClient: createNodeClient({ port: mock.port, token: SECRET_TOKEN }),
    });

    // Empty route patch (both absent) is rejected with 400
    const emptyPatch = await handler.dispatch({
      method: 'POST',
      url: '/api/actions/peer-route',
      body: JSON.stringify({ fp: FP8 }),
    });
    assert.equal(emptyPatch.status, 400);
    assert.equal(emptyPatch.body.ok, false);

    // Ambiguous empty string is rejected with 400 (must use explicit null to clear)
    const emptyStr = await handler.dispatch({
      method: 'POST',
      url: '/api/actions/peer-route',
      body: JSON.stringify({ fp: FP8, endpoint: '' }),
    });
    assert.equal(emptyStr.status, 400);
    assert.equal(mock.routes.length, 0);

    // Explicit null clears both fields
    const clearBoth = await handler.dispatch({
      method: 'POST',
      url: '/api/actions/peer-route',
      body: JSON.stringify({ fp: FP8, endpoint: null, relay_url: null }),
    });
    assert.equal(clearBoth.status, 200);
    assert.deepEqual(mock.routes[0], {
      fp: FP8,
      hasEndpoint: true,
      hasRelay: true,
      endpoint: null,
      relay_url: null,
    });

    // Setting only endpoint leaves relay_url absent on the wire
    const setEndpointOnly = await handler.dispatch({
      method: 'POST',
      url: '/api/actions/peer-route',
      body: JSON.stringify({ fp: FP8, endpoint: '127.0.0.1:9999' }),
    });
    assert.equal(setEndpointOnly.status, 200);
    assert.deepEqual(mock.routes[1], {
      fp: FP8,
      hasEndpoint: true,
      hasRelay: false,
      endpoint: '127.0.0.1:9999',
      relay_url: undefined,
    });

    // Clearing only relay_url leaves endpoint absent on the wire
    const clearRelayOnly = await handler.dispatch({
      method: 'POST',
      url: '/api/actions/peer-route',
      body: JSON.stringify({ fp: FP8, relay_url: null }),
    });
    assert.equal(clearRelayOnly.status, 200);
    assert.deepEqual(mock.routes[2], {
      fp: FP8,
      hasEndpoint: false,
      hasRelay: true,
      endpoint: undefined,
      relay_url: null,
    });
  } finally {
    await mock.close();
  }
});

test('missing control token returns 401 without reaching Node and wrong HTTP methods return 405', async () => {
  const mock = await startMockNode();
  try {
    const unauthHandler = createPeerUiHandler({
      nodeClient: createNodeClient({ port: mock.port, token: '' }),
    });
    const reportReply = await unauthHandler.dispatch({
      method: 'GET',
      url: '/api/connection/report?project_id=proj-1',
    });
    assert.equal(reportReply.status, 401);
    assert.deepEqual(mock.reports, []);

    const authHandler = createPeerUiHandler({
      nodeClient: createNodeClient({ port: mock.port, token: SECRET_TOKEN }),
    });
    const badReportMethod = await authHandler.dispatch({
      method: 'POST',
      url: '/api/connection/report',
      body: '{}',
    });
    assert.equal(badReportMethod.status, 405);
    const badReconnectMethod = await authHandler.dispatch({
      method: 'GET',
      url: '/api/actions/peer-reconnect',
    });
    assert.equal(badReconnectMethod.status, 405);
    const badRouteMethod = await authHandler.dispatch({
      method: 'GET',
      url: '/api/actions/peer-route',
    });
    assert.equal(badRouteMethod.status, 405);
  } finally {
    await mock.close();
  }
});

test('PeerUI diagnostics renders real route, RTT/probe, pending/offline, explicit Reconnect errors, and Repair clear/set', async () => {
  const mock = await startMockNode({
    reconnectProbeStatus: 504,
    reconnectProbeDetail: 'probe_timeout',
  });
  const server = await startPeerUiHttpServer({ port: mock.port, token: SECRET_TOKEN });
  let frontend = null;
  try {
    frontend = await evalPeerUiFrontend(server.baseUrl);
    const doc = frontend.document;

    // Switch to Peers tab and verify diagnostics table + summary + status pill
    await frontend.click('#tabbtn-peers');
    await frontend.waitForUi(() => doc.getElementById('diag-table-body').textContent.includes('peer-alpha'));
    assert.match(doc.getElementById('diag-status-pill').textContent, /online · 1 online/);
    assert.match(doc.getElementById('diag-summary').textContent, /2 peers · 1 online · 3 outbox pending/);
    assert.match(doc.getElementById('diag-summary').textContent, /1 relay \(wss\)/);
    const tableText = doc.getElementById('diag-table-body').textContent;
    assert.match(tableText, /peer_relay/);
    assert.match(tableText, /42 ms/);
    assert.match(tableText, /offline_outbox/);
    assert.match(tableText, /3 pending/);

    // Reconnect when probe returns 504 must NOT show fake OK
    frontend.setValue('#diag-peer', FP8_OFFLINE);
    await frontend.click('#diag-reconnect-btn');
    await frontend.waitForUi(() => /504/.test(doc.getElementById('diag-error').textContent));
    assert.doesNotMatch(doc.getElementById('diag-action-msg').textContent, /Reconnect ACK 200/);
    assert.equal(doc.getElementById('diag-error').classList.contains('hidden'), false);

    // Reconnect when probe returns 200 reports signed ACK + route + RTT
    mock.state.reconnectProbeStatus = 200;
    mock.state.reconnectProbeDetail = 'signed_ack';
    await frontend.click('#diag-reconnect-btn');
    await frontend.waitForUi(() => /Reconnect ACK 200/.test(doc.getElementById('diag-action-msg').textContent));
    assert.match(doc.getElementById('diag-action-msg').textContent, /peer_relay/);
    assert.match(doc.getElementById('diag-action-msg').textContent, /30 ms/);

    // Repair route: open form, reject empty submit, reject conflict, then send explicit clear relay + set endpoint
    await frontend.click('#diag-repair-btn');
    assert.equal(doc.getElementById('diag-repair-form').classList.contains('hidden'), false);
    assert.equal(doc.getElementById('diag-repair-btn').getAttribute('aria-expanded'), 'true');

    await frontend.submit('#diag-repair-form');
    assert.match(doc.getElementById('diag-error').textContent, /Enter an endpoint\/relay URL or check an explicit Clear option/);
    assert.equal(mock.routes.length, 0);

    frontend.setValue('#diag-endpoint', '198.51.100.10:8788');
    doc.getElementById('diag-clear-endpoint').checked = true;
    await frontend.submit('#diag-repair-form');
    assert.match(doc.getElementById('diag-error').textContent, /not both/);
    assert.equal(mock.routes.length, 0);

    doc.getElementById('diag-clear-endpoint').checked = false;
    doc.getElementById('diag-clear-relay').checked = true;
    await frontend.submit('#diag-repair-form');
    await frontend.waitForUi(() => mock.routes.length === 1);
    assert.deepEqual(mock.routes[0], {
      fp: FP8_OFFLINE,
      hasEndpoint: true,
      hasRelay: true,
      endpoint: '198.51.100.10:8788',
      relay_url: null,
    });
    assert.equal(doc.getElementById('diag-repair-form').classList.contains('hidden'), true);

    // Tunnel card renders additive public_probe_status / latency / local_probe_ok
    await frontend.click('#tabbtn-connect');
    await frontend.waitForUi(() => /public:200/.test(doc.getElementById('tunnel-meta').textContent));
    assert.match(doc.getElementById('tunnel-meta').textContent, /public:200 \(37ms\)/);
    assert.match(doc.getElementById('tunnel-meta').textContent, /local:ok/);

    // Zero control token leaks and zero uncaught frontend errors
    assert.equal(doc.documentElement.textContent.includes(SECRET_TOKEN), false);
    assert.deepEqual(frontend.getErrors(), []);

    // Zero unsafe HTML sinks in PeerUI frontend assets
    for (const file of ['app.js', 'index.html', 'preload.js']) {
      const src = readFileSync(join(SIDECAR_DIR, file), 'utf8');
      assert.doesNotMatch(src, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|srcdoc|\beval\s*\(|new\s+Function\s*\(/);
      assert.equal(src.includes('control.token'), false);
    }
  } finally {
    frontend?.dispose();
    await server.close();
    await mock.close();
  }
});

test('hosted diagnostics distinguishes recently authenticated, stale and unknown peers from local relay health', async () => {
  const mock = await startMockNode();
  const now=Date.now();
  Object.assign(mock.state.peers[0],{presence_mode:'authenticated',presence_state:'recent',last_verified_at_ms:now-1000,online:true});
  Object.assign(mock.state.peers[1],{presence_mode:'authenticated',presence_state:'stale',last_verified_at_ms:now-600_000,online:false});
  mock.state.peers.push({...mock.state.peers[1],fingerprint:'ee55ff66',display_name:'peer-unverified',presence_state:'unknown',last_verified_at_ms:null});
  const server=await startPeerUiHttpServer({port:mock.port,token:SECRET_TOKEN});
  let frontend;
  try {
    frontend=await evalPeerUiFrontend(server.baseUrl);
    await frontend.click('#tabbtn-peers');
    await frontend.waitForUi(()=>frontend.document.getElementById('diag-table-body').textContent.includes('peer-unverified'));
    const table=frontend.document.getElementById('diag-table-body').textContent;
    assert.match(table,/verified recent/);
    assert.match(table,/stale/);
    assert.match(table,/unknown/);
    assert.match(frontend.document.getElementById('diag-summary').textContent,/3 peers · 1 online/);
    assert.deepEqual(frontend.getErrors(),[]);
  } finally {
    frontend?.dispose();
    await server.close();
    await mock.close();
  }
});
