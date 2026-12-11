import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

import { createNodeClient } from '../sidecars/peer_ui/lib/node_client.mjs';
import { createPeerUiHandler } from '../sidecars/peer_ui/lib/handler.mjs';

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
