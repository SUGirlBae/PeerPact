import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import vm from 'node:vm';

import { createNodeClient } from '../sidecars/peer_ui/lib/node_client.mjs';
import { createPeerUiHandler } from '../sidecars/peer_ui/lib/handler.mjs';
import { evalPeerUiFrontend } from '../../tests_e2e/lib/harness.mjs';

const PLUGIN_DIR = fileURLToPath(new URL('..', import.meta.url));
const SIDECAR_DIR = join(PLUGIN_DIR, 'sidecars', 'peer_ui');

const SECRET_TOKEN = 'test-control-token-0123456789abcdef';

function startMockNode(expectedToken = SECRET_TOKEN) {
  const state = {
    killed: false,
    tasks: {
      't-active': { task_id: 't-active', project_id: 'proj-1', title: 'Active task', state: 'active' },
      't-accepted': { task_id: 't-accepted', project_id: 'proj-1', title: 'Accepted task', state: 'accepted' },
      't-proposed': { task_id: 't-proposed', project_id: 'proj-1', title: 'Proposed task', state: 'proposed' },
      't-blocked': { task_id: 't-blocked', project_id: 'proj-1', title: 'Blocked task', state: 'blocked' },
    },
    boardPosts: [],
    workflows: [],
    mutations: [],
    tags: [],
    autoHandoffOnStop: true,
    graphQueries: [],
    overview: null,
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
      req.on('data', (chunk) => {
        raw += chunk;
      });
      req.on('end', () => {
        const parsedUrl = new URL(req.url, 'http://127.0.0.1');
        if (req.method === 'GET' && parsedUrl.pathname === '/v1/deck') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({
            ok: true,
            data: {
              device_fp: 'aa11bb22',
              killed: state.killed,
              transport_state: 'online',
              project_id: 'proj-1',
              local_node: { fingerprint: 'aa11bb22', display_name: 'Local', tags: state.tags, channels: ['general'] },
              sync_settings: { auto_handoff_on_stop: state.autoHandoffOnStop },
              overview: state.overview,
              graph: fixtureGraph(),
              peers: [{ fingerprint: 'cc33dd44', display_name: 'peer-b', role: 'collaborator', trust_state: 'pinned', online: true, activity_state: 'working', project_id: 'proj-1' }],
              goals: [{ goal_id: 'g-1', title: 'Ship M3', workflow_mode: 'teamwork', state: 'active' }],
              workflows: state.workflows,
              tasks: Object.values(state.tasks),
              leases: [{ rel_path: 'src/lib.rs', holder_fp: 'cc33dd44', expires_at: Date.now() + 60_000, project_id: 'proj-1' }],
              board_messages: state.boardPosts,
              pending_events: 1,
              dropped_events: 0,
              audit_tail: [],
              project_filter: parsedUrl.searchParams.get('project_id') || null,
            },
          }));
          return;
        }

        if (req.method === 'GET' && parsedUrl.pathname === '/v1/graph') {
          state.graphQueries.push(Object.fromEntries(parsedUrl.searchParams));
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, data: fixtureGraph() }));
          return;
        }
        if (parsedUrl.pathname === '/v1/sync-settings') {
          const body = raw ? JSON.parse(raw) : {};
          if (req.method === 'POST') {
            state.autoHandoffOnStop = body.auto_handoff_on_stop;
            state.mutations.push({ tool: 'sync_settings', body });
          }
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, data: {
            auto_handoff_on_stop: state.autoHandoffOnStop,
            project_id: body.project_id || parsedUrl.searchParams.get('project_id') || null,
          } }));
          return;
        }
        if (req.method === 'POST' && parsedUrl.pathname === '/v1/members/tags') {
          const body = raw ? JSON.parse(raw) : {};
          state.tags = body.tags ?? [...new Set([...state.tags, ...(body.add || [])])];
          state.tags = state.tags.filter((tag) => !(body.remove || []).includes(tag));
          state.mutations.push({ tool: 'member_tags', body });
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, data: { tags: state.tags, self_tags: state.tags, local_tags: [] } }));
          return;
        }

        if (req.method === 'POST' && parsedUrl.pathname.startsWith('/v1/tools/')) {
          const tool = parsedUrl.pathname.slice('/v1/tools/'.length);
          const body = raw ? JSON.parse(raw) : {};
          state.mutations.push({ tool, body });

          if (tool === 'peerpact_task_update') {
            const task = state.tasks[body.task_id];
            if (task && task.state === 'proposed') {
              res.writeHead(200, { 'content-type': 'application/json' });
              res.end(JSON.stringify({ ok: false, error: { code: 'version_unsupported', message: 'invalid task transition proposed -> blocked' } }));
              return;
            }
            if (task) task.state = body.state;
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ ok: true, data: { task_id: body.task_id, state: body.state } }));
            return;
          }

          if (tool === 'peerpact_kill_switch') {
            state.killed = body.engage !== false;
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ ok: true, data: { killed: state.killed } }));
            return;
          }

          if (tool === 'peerpact_board_post') {
            const seq = state.boardPosts.length + 1;
            const projectId = body.project_id || 'default';
            const channel = body.channel || 'general';
            const now = Date.now();
            const post = {
              msg_id: `msg-${seq}`,
              project_id: projectId,
              channel_id: `${projectId}:${channel}`,
              seq,
              author_fp: 'aa11bb22',
              kind: 'board',
              body: JSON.stringify({ type: 'board', text: body.text }),
              ref_seq: null,
              created_at: now,
              received_at: now,
            };
            state.boardPosts.push(post);
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ ok: true, data: { seq, channel, text: body.text } }));
            return;
          }

          if (tool === 'peerpact_workflow_run') {
            const wf = {
              workflow_id: `wf-${state.workflows.length + 1}`,
              mode: body.mode,
              goal_title: body.goal,
              project_id: body.project_id || 'default',
              state: 'open',
              subtasks: [],
            };
            state.workflows.push(wf);
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ ok: true, data: wf }));
            return;
          }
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
        close: () => new Promise((done) => server.close(done)),
      });
    });
  });
}

function startPeerUiServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      let body = '';
      req.setEncoding('utf8');
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', async () => {
        const reply = await handler.dispatch({
          method: req.method,
          url: req.url,
          body,
        });
        const outBody = typeof reply.body === 'string' ? reply.body : JSON.stringify(reply.body);
        res.writeHead(reply.status, {
          'content-type': reply.contentType,
          ...reply.headers,
        });
        res.end(outBody);
      });
    });
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        port,
        close: () => new Promise((done) => server.close(done)),
      });
    });
  });
}

test('manifests_preserve_sidecar_and_four_field_plugin_contract', () => {
  const pluginJson = JSON.parse(readFileSync(join(PLUGIN_DIR, 'plugin.json'), 'utf-8'));
  assert.deepEqual(Object.keys(pluginJson).sort(), ['author', 'homepage', 'name', 'repository']);

  const sidecarJson = JSON.parse(readFileSync(join(SIDECAR_DIR, 'sidecar.json'), 'utf-8'));
  assert.equal(sidecarJson.command, 'node');
  assert.deepEqual(sidecarJson.args, ['main.mjs']);
  assert.equal(sidecarJson.restart_policy, 'always');
  assert.equal(sidecarJson.display_name, 'PeerPact');
  assert.equal(sidecarJson.has_web_ui, true);
  assert.equal(sidecarJson.agent_permissions?.allows_user_interactions, true);
  assert.equal(sidecarJson.ui_config?.views?.[0]?.entrypoint, 'SIDECAR_UI_ENTRYPOINT_AUX_PANE');
  assert.equal(sidecarJson.ui_config?.views?.[0]?.path, '/');

  const pkgJson = JSON.parse(readFileSync(join(SIDECAR_DIR, 'package.json'), 'utf-8'));
  assert.equal(pkgJson.type, 'module');
  assert.equal(pkgJson.private, true);

  const mainSrc = readFileSync(join(SIDECAR_DIR, 'main.mjs'), 'utf-8');
  assert.ok(mainSrc.includes("from 'sidecar_sdk'"));
  assert.ok(mainSrc.includes('SidecarApp'));
});

test('static_assets_include_preload_sidecar_fetch_host_tokens_and_no_xss_or_token_leak', async () => {
  const tempDataDir = mkdtempSync(join(tmpdir(), 'peer-ui-static-'));
  try {
    writeFileSync(join(tempDataDir, 'control.token'), SECRET_TOKEN);
    const nodeClient = createNodeClient({
      port: 8787,
      dataDir: tempDataDir,
      env: {},
    });
    const handler = createPeerUiHandler({ nodeClient });

    const htmlRes = await handler.dispatch({ method: 'GET', url: '/' });
    assert.equal(htmlRes.status, 200);
    assert.ok(htmlRes.contentType.startsWith('text/html'));
    const preloadIdx = htmlRes.body.indexOf('<script src="/preload.js"></script>');
    const appIdx = htmlRes.body.indexOf('<script src="/app.js"></script>');
    assert.ok(preloadIdx !== -1, 'index.html must load /preload.js');
    assert.ok(appIdx !== -1 && preloadIdx < appIdx, '/preload.js must load before /app.js');
    assert.ok(!htmlRes.body.includes(SECRET_TOKEN), 'token must never appear in HTML');

    const jsRes = await handler.dispatch({ method: 'GET', url: '/app.js' });
    assert.equal(jsRes.status, 200);
    assert.ok(jsRes.contentType.startsWith('application/javascript'));
    assert.ok(jsRes.body.includes('window.sidecar'), 'app.js must use window.sidecar.fetch');
    assert.ok(!jsRes.body.includes('innerHTML'), 'app.js must never use innerHTML');
    assert.ok(!jsRes.body.includes(SECRET_TOKEN), 'token must never appear in app.js');

    const cssRes = await handler.dispatch({ method: 'GET', url: '/styles.css' });
    assert.equal(cssRes.status, 200);
    assert.ok(cssRes.contentType.startsWith('text/css'));
    assert.ok(cssRes.body.includes('--background'));
    assert.ok(cssRes.body.includes('--foreground'));
    assert.ok(cssRes.body.includes(':root[data-theme="dark"]'));
    assert.ok(!cssRes.body.includes('--vscode-'), 'styles.css must use Antigravity tokens, not --vscode-*');
  } finally {
    rmSync(tempDataDir, { recursive: true, force: true });
  }
});

test('positive_deck_and_all_actions_authenticate_via_control_token_without_leaking_token', async () => {
  const mock = await startMockNode(SECRET_TOKEN);
  const tempDataDir = mkdtempSync(join(tmpdir(), 'peer-ui-pos-'));
  writeFileSync(join(tempDataDir, 'control.token'), `${SECRET_TOKEN}\n`);

  const nodeClient = createNodeClient({
    port: mock.port,
    dataDir: tempDataDir,
    env: {},
  });
  const handler = createPeerUiHandler({ nodeClient });
  const peerUi = await startPeerUiServer(handler);

  try {
    const base = `http://127.0.0.1:${peerUi.port}`;

    // 1. GET /api/state
    const stateResp = await fetch(`${base}/api/state?project_id=proj-1`);
    assert.equal(stateResp.status, 200);
    const stateText = await stateResp.text();
    assert.ok(!stateText.includes(SECRET_TOKEN), 'API state response must never leak control.token');
    const stateJson = JSON.parse(stateText);
    assert.equal(stateJson.ok, true);
    assert.equal(stateJson.data.device_fp, 'aa11bb22');
    assert.equal(stateJson.data.project_filter, 'proj-1');

    // 2. POST /api/actions/task-pause
    const pauseResp = await fetch(`${base}/api/actions/task-pause`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ task_id: 't-active', project_id: 'proj-1', reason: 'operator pause' }),
    });
    assert.equal(pauseResp.status, 200);
    const pauseJson = await pauseResp.json();
    assert.equal(pauseJson.ok, true);
    assert.equal(mock.state.tasks['t-active'].state, 'blocked');

    // 3. POST /api/actions/task-resume
    const resumeResp = await fetch(`${base}/api/actions/task-resume`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ task_id: 't-blocked', project_id: 'proj-1' }),
    });
    assert.equal(resumeResp.status, 200);
    const resumeJson = await resumeResp.json();
    assert.equal(resumeJson.ok, true);
    assert.equal(mock.state.tasks['t-blocked'].state, 'active');

    // 4. POST /api/actions/kill-switch
    const killResp = await fetch(`${base}/api/actions/kill-switch`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ engage: true, reason: 'emergency stop' }),
    });
    assert.equal(killResp.status, 200);
    const killJson = await killResp.json();
    assert.equal(killJson.ok, true);
    assert.equal(mock.state.killed, true);

    // 5. POST /api/actions/board-post
    const boardResp = await fetch(`${base}/api/actions/board-post`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ project_id: 'proj-1', channel: 'ops', text: 'hello peers', to: 'cc33dd44' }),
    });
    assert.equal(boardResp.status, 200);
    const boardJson = await boardResp.json();
    assert.equal(boardJson.ok, true);
    assert.equal(mock.state.boardPosts.length, 1);
    assert.equal(JSON.parse(mock.state.boardPosts[0].body).text, 'hello peers');

    // Verify GET /api/state returns the server.rs `body` JSON string shape
    const postStateResp = await fetch(`${base}/api/state?project_id=proj-1`);
    assert.equal(postStateResp.status, 200);
    const postStateJson = await postStateResp.json();
    assert.equal(postStateJson.data.board_messages.length, 1);
    assert.equal(
      postStateJson.data.board_messages[0].body,
      JSON.stringify({ type: 'board', text: 'hello peers' }),
    );

    // 6. POST /api/actions/workflow-run
    const wfResp = await fetch(`${base}/api/actions/workflow-run`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ mode: 'teamwork', goal: 'Verify M3', project_id: 'proj-1', owned_paths: ['src/lib.rs'] }),
    });
    assert.equal(wfResp.status, 200);
    const wfJson = await wfResp.json();
    assert.equal(wfJson.ok, true);
    assert.equal(mock.state.workflows.length, 1);
    assert.equal(mock.state.workflows[0].goal_title, 'Verify M3');

    assert.deepEqual(
      mock.state.mutations.map((m) => m.tool),
      [
        'peerpact_task_update',
        'peerpact_task_update',
        'peerpact_kill_switch',
        'peerpact_board_post',
        'peerpact_workflow_run',
      ],
    );
    assert.equal(mock.state.mutations[0].body.state, 'blocked');
    assert.equal(mock.state.mutations[1].body.state, 'active');
    assert.equal(mock.state.mutations[2].body.engage, true);
    assert.equal(mock.state.mutations[3].body.to, 'cc33dd44');
    assert.deepEqual(mock.state.mutations[4].body.owned_paths, ['src/lib.rs']);
  } finally {
    await peerUi.close();
    await mock.close();
    rmSync(tempDataDir, { recursive: true, force: true });
  }
});

test('negative_auth_controls_reject_missing_empty_and_wrong_tokens_with_zero_node_mutations', async () => {
  const mock = await startMockNode(SECRET_TOKEN);
  const emptyDataDir = mkdtempSync(join(tmpdir(), 'peer-ui-empty-'));

  const cases = [
    {
      name: 'missing control.token',
      clientOpts: { port: mock.port, dataDir: emptyDataDir, env: {} },
      expectedStatuses: [401],
    },
    {
      name: 'empty string token',
      clientOpts: { port: mock.port, dataDir: emptyDataDir, env: { PEERPACT_CONTROL_TOKEN: '' } },
      expectedStatuses: [401],
    },
    {
      name: 'wrong token',
      clientOpts: { port: mock.port, token: 'wrong-token-value', dataDir: emptyDataDir, env: {} },
      expectedStatuses: [401, 403],
    },
  ];

  const endpoints = [
    { method: 'GET', url: '/api/state' },
    { method: 'POST', url: '/api/actions/task-pause', body: { task_id: 't-active', project_id: 'proj-1' } },
    { method: 'POST', url: '/api/actions/task-resume', body: { task_id: 't-blocked', project_id: 'proj-1' } },
    { method: 'POST', url: '/api/actions/kill-switch', body: { engage: true } },
    { method: 'POST', url: '/api/actions/board-post', body: { text: 'unauthorized post' } },
    { method: 'POST', url: '/api/actions/workflow-run', body: { mode: 'teamwork', goal: 'unauthorized' } },
  ];

  try {
    for (const c of cases) {
      const handler = createPeerUiHandler({ nodeClient: createNodeClient(c.clientOpts) });
      for (const ep of endpoints) {
        const reply = await handler.dispatch({
          method: ep.method,
          url: ep.url,
          body: ep.body ? JSON.stringify(ep.body) : '',
        });
        assert.ok(
          c.expectedStatuses.includes(reply.status),
          `${c.name} on ${ep.method} ${ep.url} expected ${c.expectedStatuses.join('/')}, got ${reply.status}`,
        );
        assert.equal(reply.body.ok, false);
        assert.ok(!JSON.stringify(reply.body).includes(SECRET_TOKEN));
      }
    }

    assert.equal(mock.state.mutations.length, 0, 'mock node must receive zero mutations on auth failures');
    assert.equal(mock.state.killed, false);
    assert.equal(mock.state.tasks['t-active'].state, 'active');
    assert.equal(mock.state.tasks['t-blocked'].state, 'blocked');
    assert.equal(mock.state.boardPosts.length, 0);
    assert.equal(mock.state.workflows.length, 0);
  } finally {
    await mock.close();
    rmSync(emptyDataDir, { recursive: true, force: true });
  }
});

test('proposed_task_pause_guard_enforced_in_ui_logic_and_handler', async () => {
  // 1. Evaluate app.js pure UI logic inside a clean VM context (no browser required).
  const appSrc = readFileSync(join(SIDECAR_DIR, 'app.js'), 'utf-8');
  const sandbox = { globalThis: {} };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(appSrc, sandbox);

  const logic = sandbox.__PEER_UI_LOGIC__;
  assert.ok(logic, 'app.js must expose __PEER_UI_LOGIC__');
  assert.equal(logic.canPauseTask({ state: 'proposed' }), false);
  assert.equal(logic.canPauseTask({ state: 'submitted' }), false);
  assert.equal(logic.canPauseTask({ state: 'verified' }), false);
  assert.equal(logic.canPauseTask({ state: 'accepted' }), true);
  assert.equal(logic.canPauseTask({ state: 'active' }), true);
  assert.equal(logic.canResumeTask({ state: 'blocked' }), true);
  assert.equal(logic.canResumeTask({ state: 'proposed' }), false);

  const ordered = logic.orderNodesByDag([
    { task_id: 't2', title: 'Second', depends_on: ['t1'] },
    { task_id: 't1', title: 'First', depends_on: [] },
  ]);
  assert.deepEqual(Array.from(ordered, (n) => n.item.task_id), ['t1', 't2']);

  assert.equal(
    logic.extractBoardText({
      kind: 'board',
      body: JSON.stringify({ type: 'board', text: 'hello from server' }),
    }),
    'hello from server',
  );
  assert.equal(
    logic.extractBoardText({ body: JSON.stringify({ type: 'task', title: 'Task title' }) }),
    'Task title',
  );
  assert.equal(
    logic.extractBoardText({ body: JSON.stringify({ type: 'boost', question: 'Why stalled?' }) }),
    'Why stalled?',
  );
  assert.equal(logic.extractBoardText({ body: { text: 'object body' } }), 'object body');
  assert.equal(logic.extractBoardText({ body: 'plain raw text' }), 'plain raw text');
  assert.equal(
    logic.extractBoardText({ body_json: JSON.stringify({ text: 'from body_json' }) }),
    'from body_json',
  );
  assert.equal(logic.extractBoardText({ text: 'direct text' }), 'direct text');
  assert.equal(logic.extractBoardText({}), '');

  // 2. Verify handler/node_client rejects pausing a proposed task without mutating mock node.
  const mock = await startMockNode(SECRET_TOKEN);
  try {
    const handler = createPeerUiHandler({
      nodeClient: createNodeClient({ port: mock.port, token: SECRET_TOKEN }),
    });
    const reply = await handler.dispatch({
      method: 'POST',
      url: '/api/actions/task-pause',
      body: JSON.stringify({ task_id: 't-proposed', project_id: 'proj-1', current_state: 'proposed' }),
    });
    assert.equal(reply.status, 409);
    assert.equal(reply.body.ok, false);
    assert.equal(reply.body.error, 'invalid_task_transition');
    assert.equal(mock.state.mutations.length, 0);
  } finally {
    await mock.close();
  }
});

// Hand-checked two-node graph covers both structural and replayed edges.
function fixtureGraph() {
  return {
    project_id: 'proj-1', self_fp: 'aa11bb22', generated_at_ms: 200,
    nodes: [
      { id: 'aa11bb22', display_name: 'Local', is_self: true, online: true, tags: ['team:core'], channels: ['general'] },
      { id: 'cc33dd44', display_name: '<img src=x>', online: true, tags: ['team:core'], channels: ['general'] },
    ],
    groups: { tags: [{ tag: 'team:core', members: ['aa11bb22', 'cc33dd44'] }], channels: [], roles: [], goals: [] },
    edges: [
      { id: 'link', from: 'aa11bb22', to: 'cc33dd44', kind: 'transport', ts_ms: 200 },
      { id: 'msg', from: 'aa11bb22', to: 'cc33dd44', kind: 'broadcast', label: '@all', seq: 12, ts_ms: 100 },
    ],
    flows: [{ id: 'f1', seq: 12, ts_ms: 100, kind: 'broadcast', from_fp: 'aa11bb22', to_fp: 'cc33dd44', summary: 'hello' }],
    stats: { total_nodes: 2, online_nodes: 2, total_edges: 2 },
  };
}

function uiLogic() {
  const context = {};
  vm.runInNewContext(readFileSync(join(SIDECAR_DIR, 'app.js'), 'utf8'), context);
  return context.__PEER_UI_LOGIC__;
}
const plain = (value) => JSON.parse(JSON.stringify(value));

test('sync_settings_proxy_authentication_validation_and_workflow_roles_roundtrip', async () => {
  const mock = await startMockNode();
  const handler = createPeerUiHandler({ nodeClient: createNodeClient({ port: mock.port, token: SECRET_TOKEN }) });
  try {
    const read = await handler.dispatch({ url: '/api/sync-settings?project_id=project%20one' });
    assert.equal(read.status, 200);
    assert.deepEqual(read.body.data, { auto_handoff_on_stop: true, project_id: 'project one' });
    const write = await handler.dispatch({ method: 'POST', url: '/api/actions/sync-settings', body: { auto_handoff_on_stop: false, project_id: 'proj-1' } });
    assert.equal(write.status, 200);
    assert.deepEqual(write.body.data, { auto_handoff_on_stop: false, project_id: 'proj-1' });
    const mutations = mock.state.mutations.length;
    for (const auto_handoff_on_stop of [null, 'false', 1]) {
      const invalid = await handler.dispatch({ method: 'POST', url: '/api/actions/sync-settings', body: { auto_handoff_on_stop } });
      assert.equal(invalid.status, 400);
    }
    assert.equal(mock.state.mutations.length, mutations);
    const wrong = createPeerUiHandler({ nodeClient: createNodeClient({ port: mock.port, token: 'wrong' }) });
    assert.equal((await wrong.dispatch({ method: 'POST', url: '/api/actions/sync-settings', body: { auto_handoff_on_stop: true } })).status, 403);
    assert.equal(mock.state.autoHandoffOnStop, false);
    const workflow = await handler.dispatch({ method: 'POST', url: '/api/actions/workflow-run', body: {
      mode: 'swarm', goal: 'Ship', roles: ['author', 'reviewer'], groups: ['core'], coordinator_role: 'integrator', verify_gate: false, sharded_prefix: 'worker',
    } });
    assert.equal(workflow.status, 200);
    assert.deepEqual(mock.state.mutations.at(-1).body, {
      mode: 'swarm', goal: 'Ship', roles: ['author', 'reviewer'], groups: ['core'], coordinator_role: 'integrator', verify_gate: false, sharded_prefix: 'worker',
    });
    assert.ok(!JSON.stringify(write.body).includes(SECRET_TOKEN));
  } finally { await mock.close(); }
});

test('graph_and_member_tag_proxy_preserves_good_x_after_later_bad_auth', async () => {
  const mock = await startMockNode();
  const handler = createPeerUiHandler({ nodeClient: createNodeClient({ port: mock.port, token: SECRET_TOKEN }) });
  try {
    const graph = await handler.dispatch({ url: '/api/graph?project_id=project%20one&window_ms=100&limit=25' });
    assert.equal(graph.status, 200);
    assert.equal(graph.body.data.nodes.length, 2);
    assert.deepEqual(mock.state.graphQueries, [{ project_id: 'project one', window_ms: '100', limit: '25' }]);
    assert.equal((await handler.dispatch({ method: 'POST', url: '/api/actions/member-tags', body: { tags: ['x'] } })).status, 200);
    for (const token of ['', 'wrong']) {
      const bad = createPeerUiHandler({ nodeClient: createNodeClient({ port: mock.port, token }) });
      const reply = await bad.dispatch({ method: 'POST', url: '/api/actions/member-tags', body: { tags: ['hacked'] } });
      assert.ok([401, 403].includes(reply.status));
    }
    assert.deepEqual(mock.state.tags, ['x']);
    assert.equal(mock.state.mutations.length, 1);
  } finally { await mock.close(); }
});

test('standalone_token_fallback_reads_file_honours_explicit_empty_and_never_leaks', async () => {
  const mock = await startMockNode();
  const dir = mkdtempSync(join(tmpdir(), 'peer-ui-fallback-'));
  try {
    copyFileSync(join(SIDECAR_DIR, 'lib', 'node_client.mjs'), join(dir, 'node_client.mjs'));
    writeFileSync(join(dir, 'control.token'), `${SECRET_TOKEN}\n`);
    const standalone = await import(pathToFileURL(join(dir, 'node_client.mjs')).href);
    const client = standalone.createNodeClient({ port: mock.port, dataDir: dir, env: {} });
    const reply = await client.fetchGraph();
    assert.equal(reply.status, 200);
    assert.ok(!JSON.stringify(reply.body).includes(SECRET_TOKEN));
    assert.equal((await standalone.createNodeClient({ port: mock.port, dataDir: dir, token: '', env: {} }).fetchDeck()).status, 401);
    assert.throws(() => standalone.createNodeClient({ baseUrl: 'http://example.com' }), /non-loopback/);
  } finally { await mock.close(); rmSync(dir, { recursive: true, force: true }); }
});

test('router_rejects_inherited_object_property_paths_without_exceptions', async () => {
  const handler = createPeerUiHandler({ nodeClient: createNodeClient({ token: '' }) });
  for (const name of ['constructor', 'toString', '__proto__']) {
    assert.equal(handler.readAsset(name), null);
    assert.equal((await handler.handleApi('GET', name)).status, 404);
  }
  for (const url of ['/constructor', '/toString', '/__proto__', '/api/constructor', '/api/actions/__proto__']) {
    for (const method of ['GET', 'POST']) {
      assert.equal((await handler.dispatch({ url, method })).status, 404, `${method} ${url}`);
    }
  }
});

test('workflow_overview_gates_citations_rank_attention_and_proto_states_safely', () => {
  const logic = uiLogic();
  assert.deepEqual(plain(logic.extractSeqCitations('See #12 and #3, #12 again. Ignore foo#8 #0 #123abc /#5')), [12, 3]);
  const gate = logic.extractTaskGateInfo({ contract_json: JSON.stringify({
    role: 'reviewer', group: 'core', gate_verdict: 'request_changes', verifier_evidence: 'See #12', findings: ['add coverage'],
    reclaim: { pass: 3, reason: 'stall_timeout', dead_owner_fp: 'dead' },
  }) });
  assert.equal(gate.gateVerdict, 'request_changes');
  assert.deepEqual(plain(gate.findings), ['add coverage']);
  const overview = logic.extractWorkflowOverview({ tasks: [
    { task_id: 'one', state: 'verified' }, { task_id: 'two', state: 'submitted' },
    { task_id: 'three', state: 'cancelled', contract_json: JSON.stringify({ reclaim: { pass: 3 } }) },
    { task_id: 'four', state: '__proto__' },
  ], overview: { attention: [
    { id: 's', kind: 'stuck', severity: 'high', title: 'Stuck' },
    { id: 'r', kind: 'review', title: 'Review' }, { id: 'd', kind: 'decision', title: 'Decide' },
  ] } });
  assert.equal(overview.progress_done, 1);
  assert.equal(overview.progress_total, 4);
  assert.equal(overview.circuit_breaker_tripped, true);
  assert.equal(overview.phase.label, 'Tripped');
  assert.equal(overview.counts.__proto__, 1);
  assert.deepEqual(plain(overview.attention.map((item) => item.kind)), ['decision', 'review', 'stuck']);
  assert.ok(overview.residual_risks.some((risk) => risk.task_id === 'three'));
});

test('real_frontend_renders_overview_gate_citations_tag_editor_and_svg_replay', async () => {
  const mock = await startMockNode();
  mock.state.tags = ['team:core'];
  mock.state.tasks['t-active'].contract_json = JSON.stringify({ gate_verdict: 'request_changes', verifier_evidence: 'Review #12', findings: ['add coverage'], reclaim: { pass: 3 } });
  mock.state.boardPosts.push({ seq: 12, project_id: 'proj-1', channel: 'general', author_name: '<img src=x>', text: '[checkpoint] Evidence #12' });
  mock.state.overview = { headline: 'Ship safely', phase: { label: 'Verification / Review', index: 3, total: 4 }, progress_done: 1, progress_total: 4,
    attention: [{ id: 'review', kind: 'review', title: 'Review #12', refs: [12] }],
    residual_risks: [{ task_id: 't-active', title: 'Risk', reason: 'stall_timeout', pass: 3, ref_seq: 12 }],
  };
  const server = await startPeerUiServer(createPeerUiHandler({ nodeClient: createNodeClient({ port: mock.port, token: SECRET_TOKEN }) }));
  let frontend;
  try {
    frontend = await evalPeerUiFrontend(`http://127.0.0.1:${server.port}`);
    const doc = frontend.document;
    assert.match(doc.getElementById('workflow-overview')?.textContent || '', /Ship safely/);
    assert.match(doc.getElementById('tasks-list').textContent, /gate:request_changes/);
    assert.match(doc.getElementById('tasks-list').textContent, /add coverage/);
    assert.equal(doc.querySelectorAll('img').length, 0);
    assert.ok(doc.querySelector('.seq-link'));
    doc.querySelector('.seq-link').click();
    await frontend.flush();
    assert.equal(doc.getElementById('tabbtn-board').getAttribute('aria-selected'), 'true');
    assert.ok(doc.getElementById('board-msg-12'));
    const toggle = doc.getElementById('auto-handoff-toggle');
    toggle.checked = false;
    toggle.dispatchEvent(new frontend.window.Event('change', { bubbles: true }));
    await frontend.flush();
    assert.equal(mock.state.autoHandoffOnStop, false);
    const input = doc.querySelector('input[name="member-tags"]');
    input.value = 'gpu';
    input.parentNode.dispatchEvent(new frontend.window.Event('submit', { bubbles: true, cancelable: true }));
    await frontend.flush();
    assert.deepEqual(mock.state.tags, ['team:core', 'gpu']);
    doc.getElementById('tabbtn-graph').click();
    await frontend.flush();
    assert.ok(doc.querySelector('#graph-comms-canvas svg'));
    assert.ok(doc.querySelector('#graph-comms-canvas path'));
    doc.getElementById('replay-start').click();
    await frontend.flush();
    assert.notEqual(doc.getElementById('replay-position').textContent, 'live');
    doc.getElementById('graph-view-hive').click();
    await frontend.flush();
    assert.match(doc.getElementById('hive-groups').textContent, /core/);
    doc.getElementById('wf-mode').value = 'swarm';
    doc.getElementById('wf-goal').value = 'UI workflow';
    doc.getElementById('wf-roles').value = 'author, reviewer';
    doc.getElementById('wf-groups').value = 'core, , qa';
    doc.getElementById('wf-coordinator-role').value = 'integrator';
    doc.getElementById('wf-sharded-prefix').value = 'worker';
    doc.getElementById('wf-verify-gate').checked = false;
    doc.getElementById('workflow-form').dispatchEvent(new frontend.window.Event('submit', { bubbles: true, cancelable: true }));
    await frontend.flush();
    const request = mock.state.mutations.find((entry) => entry.tool === 'peerpact_workflow_run' && entry.body.goal === 'UI workflow');
    assert.deepEqual(request?.body, { mode: 'swarm', goal: 'UI workflow', roles: ['author', 'reviewer'], groups: ['core', '', 'qa'], coordinator_role: 'integrator', sharded_prefix: 'worker', verify_gate: false });
    assert.ok(!doc.documentElement.textContent.includes(SECRET_TOKEN));
  } finally {
    frontend?.dispose();
    await server.close();
    await mock.close();
  }
});


test('hive_edge_categories_reject_inherited_names_and_scripts_remain_text_only', () => {
  const source = readFileSync(join(SIDECAR_DIR, 'hive.js'), 'utf8');
  const ctx = vm.createContext({});
  vm.runInContext(source, ctx, { filename: 'hive.js' });
  for (const name of ['__proto__', 'constructor', 'toString', 'unknown']) {
    assert.equal(ctx.__PEER_HIVE__.edgeCategory(name), 'comms');
  }
  assert.equal(ctx.__PEER_HIVE__.edgeCategory('task_verify'), 'task');
  assert.ok(!source.includes('innerHTML'));
  assert.ok(!source.includes(SECRET_TOKEN));
  const html = readFileSync(join(SIDECAR_DIR, 'index.html'), 'utf8');
  assert.ok(html.indexOf('/preload.js') < html.indexOf('/hive.js'));
  assert.ok(html.indexOf('/hive.js') < html.indexOf('/app.js'));
});


test('overview_selects_newest_workflow_by_timestamp_not_unspecified_deck_order', () => {
  const logic = uiLogic();
  const workflow = (id, created_at, headline, progress_done) => ({ workflow_id: id, created_at, overview: { headline, phase: { label: headline, index: 2, total: 4 }, progress_done, progress_total: 5 } });
  const newest = workflow('a-new', 2000, 'Newest workflow', 4);
  const older = workflow('z-old', 1000, 'Older workflow', 1);
  for (const workflows of [[newest, older], [older, newest]]) {
    const overview = logic.extractWorkflowOverview({ workflows });
    assert.equal(overview.headline, 'Newest workflow');
    assert.equal(overview.phase.label, 'Newest workflow');
    assert.equal(overview.progress_done, 4);
  }
  const tied = logic.extractWorkflowOverview({ workflows: [workflow('a', 2000, 'A', 2), workflow('b', 2000, 'B', 3)] });
  assert.equal(tied.headline, 'B');
});
