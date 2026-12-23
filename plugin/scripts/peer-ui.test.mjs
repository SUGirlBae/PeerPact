import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { copyFileSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import vm from 'node:vm';

import { createNodeClient } from '../sidecars/peer_ui/lib/node_client.mjs';
import { createPeerUiHandler } from '../sidecars/peer_ui/lib/handler.mjs';
import { startPeerUiSidecar } from '../sidecars/peer_ui/main.mjs';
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
    localProfile: {
      fingerprint: 'aa11bb22',
      ai_model: 'claude-sonnet-4',
      ai_provider: 'anthropic',
      adapter: 'antigravity',
      updated_at_ms: 1000,
    },
    tunnel: {
      enabled: false,
      provider: null,
      mode: null,
      tailscale_mode: null,
      status: 'stopped',
      healthy: false,
      ingress_port: 8789,
      public_url: null,
      static_url: null,
      effective_url: null,
      has_token: false,
      pid: null,
      started_at_ms: null,
      checked_at_ms: 1000,
      auto_restart: false,
      last_error: null,
    },
    versionInfo: {
      current_version: '0.1.0',
      latest_version: '0.1.0',
      has_update: false,
      offline: false,
      release_url: 'https://github.com/SUGirlBae/PeerPact/releases/tag/v0.1.0',
      source: 'mock',
      changelog: '## [0.1.0] - 2026-12-12\n### Added\n- Initial `PeerPact` release\n',
      local_changelog: '## [0.1.0] - 2026-12-12\n### Added\n- Initial `PeerPact` release\n',
      checked_at_ms: 1000,
      error: null,
    },
    exportedCards: [],
    importedCards: [],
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
          const graph = fixtureGraph(state);
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({
            ok: true,
            data: {
              device_fp: state.boundIdentity?.fingerprint || 'aa11bb22',
              ...((state.boundIdentity || state.conversationV1) ? {capabilities:{bound_auth_v2:Boolean(state.boundIdentity),conversation_v1:Boolean(state.conversationV1)}} : {}),
              killed: state.killed,
              transport_state: 'online',
              project_id: 'proj-1',
              projects: ['proj-1','proj-2','#13 · peerpact-observe-1223:general','peerpact-observe-1223','legit: space'].map(project_id=>({project_id})),
              local_node: {
                fingerprint: state.boundIdentity?.fingerprint || 'aa11bb22',
                display_name: 'Local',
                project_id: 'proj-1',
                workspace_root: '/repo',
                tags: state.tags,
                channels: ['general'],
                ai_model: state.localProfile.ai_model,
                ai_provider: state.localProfile.ai_provider,
                adapter: state.localProfile.adapter,
              },
              sync_settings: { auto_handoff_on_stop: state.autoHandoffOnStop },
              overview: state.overview,
              tunnel: state.tunnel,
              graph,
              peers: [{
                fingerprint: 'cc33dd44',
                display_name: 'peer-b',
                role: 'collaborator',
                trust_state: 'pinned',
                online: true,
                activity_state: 'working',
                project_id: 'proj-1',
                ai_model: 'gpt-5',
                ai_provider: 'openai',
                adapter: 'codex',
              }],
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
          res.end(JSON.stringify({ ok: true, data: fixtureGraph(state) }));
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

        if (parsedUrl.pathname === '/v1/node/profile') {
          if (req.method === 'POST') {
            const body = raw ? JSON.parse(raw) : {};
            state.localProfile = {
              ...state.localProfile,
              ai_model: body.ai_model || state.localProfile.ai_model,
              ai_provider: body.ai_provider ?? state.localProfile.ai_provider,
              adapter: body.adapter ?? state.localProfile.adapter,
              updated_at_ms: Date.now(),
            };
            state.mutations.push({ tool: 'node_profile', body });
          }
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, data: state.localProfile }));
          return;
        }

        if (req.method === 'GET' && parsedUrl.pathname === '/v1/tunnel/status') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, data: state.tunnel }));
          return;
        }

        if (req.method === 'GET' && parsedUrl.pathname === '/v1/tunnel/tailscale-check') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({
            ok: true,
            data: {
              installed: true,
              running: true,
              logged_in: true,
              backend_state: 'Running',
              dns_name: 'peer-a.tailnet.ts.net',
              public_url: 'https://peer-a.tailnet.ts.net',
              auth_url: null,
              funnel_ready: true,
              checked_at_ms: Date.now(),
              last_error: null,
            },
          }));
          return;
        }

        if (req.method === 'POST' && parsedUrl.pathname === '/v1/tunnel/enable') {
          const body = raw ? JSON.parse(raw) : {};
          const mode = body.mode === 'named' ? 'named' : 'quick';
          if (mode === 'named' && (!body.token || !body.static_url)) {
            res.writeHead(400, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: { code: 'invalid_params', message: 'named mode requires token and static_url' } }));
            return;
          }
          const pubUrl = mode === 'named' ? body.static_url : 'https://demo-peerpact.trycloudflare.com';
          state.tunnel = {
            ...state.tunnel,
            enabled: true,
            provider: 'cloudflare',
            mode,
            tailscale_mode: null,
            status: 'active',
            healthy: true,
            public_url: pubUrl,
            static_url: body.static_url || null,
            effective_url: pubUrl,
            has_token: Boolean(body.token),
            pid: 4242,
            started_at_ms: Date.now(),
            checked_at_ms: Date.now(),
            auto_restart: Boolean(body.auto_restart),
            last_error: null,
          };
          state.mutations.push({ tool: 'tunnel_enable', body: { mode, static_url: body.static_url } });
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, data: state.tunnel }));
          return;
        }

        if (req.method === 'POST' && parsedUrl.pathname === '/v1/tunnel/tailscale-enable') {
          const body = raw ? JSON.parse(raw) : {};
          const tsMode = body.tailscale_mode === 'serve' ? 'serve' : 'funnel';
          state.tunnel = {
            ...state.tunnel,
            enabled: true,
            provider: 'tailscale',
            mode: tsMode,
            tailscale_mode: tsMode,
            status: 'active',
            healthy: true,
            public_url: 'https://peer-a.tailnet.ts.net',
            static_url: null,
            effective_url: 'https://peer-a.tailnet.ts.net',
            has_token: false,
            pid: null,
            started_at_ms: Date.now(),
            checked_at_ms: Date.now(),
            auto_restart: Boolean(body.auto_restart),
            last_error: null,
          };
          state.mutations.push({ tool: 'tunnel_tailscale', body });
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, data: state.tunnel }));
          return;
        }

        if (req.method === 'POST' && parsedUrl.pathname === '/v1/tunnel/disable') {
          state.tunnel = {
            ...state.tunnel,
            enabled: false,
            status: 'stopped',
            healthy: false,
            public_url: null,
            effective_url: null,
            pid: null,
            checked_at_ms: Date.now(),
          };
          state.mutations.push({ tool: 'tunnel_disable', body: {} });
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, data: state.tunnel }));
          return;
        }

        if (req.method === 'POST' && parsedUrl.pathname === '/v1/auth/export') {
          const body = raw ? JSON.parse(raw) : {};
          if (body.bound_mode && state.boundIdentity) {
            state.mutations.push({tool:'bound_export',body});
            const opening={format:'peerpact-bound-opening-v2',card:state.boundIdentity,signature:'a'.repeat(128)};
            const card=body.bound_mode==='open'?opening:{format:'peerpact-bound-reply-v2',opening:JSON.parse(body.bound_opening),responder:state.boundIdentity,signature:'b'.repeat(128)};
            if (body.bound_mode==='open') state.boundOpening=card;
            else state.boundPinned=true;
            res.writeHead(200, {'content-type':'application/json'});
            res.end(JSON.stringify({ok:true,data:{bound_mode:body.bound_mode,format:'json',content:JSON.stringify(card),card}}));return;
          }
          const tunnelUrl = state.tunnel?.enabled ? state.tunnel.effective_url : null;
          const relayUrl = body.relay_url || tunnelUrl || null;
          const card = {
            format: body.format || 'md',
            card_text: `# PeerPact Peer Auth Card\n\n\`\`\`peerpact-auth\nformat_version=peerpact-peer-auth-v1\nfp=aa11bb22\nrelay_url=${relayUrl || ''}\n\`\`\`\n`,
            peer_fp: 'aa11bb22',
            display_name: body.display_name || 'Local',
            endpoint: body.endpoint || '127.0.0.1:8788',
            relay_url: relayUrl,
            tunnel_injected: Boolean(!body.relay_url && tunnelUrl),
            expires_at_ms: Date.now() + (Number(body.ttl_secs || 86400) * 1000),
          };
          state.exportedCards.push(card);
          state.mutations.push({ tool: 'auth_export', body });
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, data: card }));
          return;
        }

        if (req.method === 'POST' && parsedUrl.pathname === '/v1/auth/import') {
          const body = raw ? JSON.parse(raw) : {};
          if (body.bound_mode && state.boundIdentity) {
            state.mutations.push({tool:'bound_import',body});
            const card=JSON.parse(body.content);
            if ((state.boundConsumed && (state.boundImportedRole!==body.role || state.boundImportedContent!==body.content)) || card.opening.signature!==state.boundOpening?.signature) {
              res.writeHead(400, {'content-type':'application/json'});
              // The UI must not echo arbitrary response messages.
              res.end(JSON.stringify({ok:false,error:{code:'consent_required',message:'raw-private-looking-value'}}));return;
            }
            state.boundConsumed=true; state.boundImportedRole=body.role; state.boundImportedContent=body.content;
            res.writeHead(200, {'content-type':'application/json'});
            res.end(JSON.stringify({ok:true,data:{bound_mode:'reply',project_id:body.project_id,peer_fp:card.responder.fingerprint,trust_state:'pinned',session_established:true,pair_queued:false,role:body.role}}));return;
          }
          const role = body.role || 'observer';
          if (!['observer', 'collaborator', 'owner'].includes(role)) {
            res.writeHead(400, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: { code: 'invalid_params', message: `unknown role '${role}'` } }));
            return;
          }
          if (body.content?.trim().startsWith('[')) {
            state.importedCards.push(body);
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ ok: true, data: {
              project_id: body.project_id, imported: 1, skipped: 0, rejected: 1,
              results: [{index: 0, fingerprint: 'ee55ff66', status: 'imported'},
                        {index: 1, status: 'rejected', reason: 'invalid_card'}],
            } }));
            return;
          }
          const imported = {
            imported: true,
            peer_fp: 'ee55ff66',
            display_name: 'RemotePeer',
            role,
            endpoint: '10.0.0.5:8788',
            relay_url: 'https://remote.trycloudflare.com',
            pair_queued: body.accept_pair !== false,
          };
          state.importedCards.push({ ...body, ...imported });
          state.mutations.push({ tool: 'auth_import', body });
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, data: imported }));
          return;
        }

        if (req.method === 'GET' && parsedUrl.pathname === '/v1/version') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, data: state.versionInfo }));
          return;
        }

        if (req.method === 'POST' && parsedUrl.pathname === '/v1/version/check') {
          state.versionInfo = { ...state.versionInfo, checked_at_ms: Date.now() };
          state.mutations.push({ tool: 'version_check', body: {} });
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, data: state.versionInfo }));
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

function startPeerUiServer(handler, opts = {}) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      let body = '';
      req.setEncoding('utf8');
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', async () => {
        const parsed = new URL(req.url, 'http://127.0.0.1');
        const routeKey = `${req.method} ${parsed.pathname}`;
        if (opts.rejectRoutes?.has(routeKey)) {
          req.socket.destroy();
          return;
        }
        if (opts.rawReplies?.has(routeKey)) {
          res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
          res.end(opts.rawReplies.get(routeKey));
          return;
        }
        if (parsed.pathname === '/api/actions/update-apply' && typeof opts.onUpdateApply === 'function') {
          const payload = body ? JSON.parse(body) : {};
          const out = await opts.onUpdateApply(payload);
          res.writeHead(out.status || 200, { 'content-type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify(out.body));
          return;
        }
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
  assert.ok(mainSrc.includes("import('sidecar_sdk')"));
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

    const preloadRes = await handler.dispatch({ method: 'GET', url: '/preload.js' });
    assert.equal(preloadRes.status, 200);
    assert.ok(preloadRes.contentType.startsWith('application/javascript'));
    assert.ok(preloadRes.body.includes('window.sidecar'));
    assert.ok(preloadRes.body.includes('syncHostTokens'));
    assert.ok(!preloadRes.body.includes(SECRET_TOKEN));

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
    assert.deepEqual(stateJson.data.capabilities, {
      plugin_update: true,
      open_in_browser: true,
      clipboard_backend: true,
      remote_fork: false,
    });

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
function fixtureGraph(state = null) {
  const localProfile = state?.localProfile || {
    ai_model: 'claude-sonnet-4',
    ai_provider: 'anthropic',
    adapter: 'antigravity',
  };
  const tunnel = state?.tunnel || null;
  return {
    project_id: 'proj-1', self_fp: 'aa11bb22', generated_at_ms: 200,
    nodes: [
      {
        id: 'aa11bb22',
        display_name: 'Local',
        is_self: true,
        online: true,
        tags: ['team:core'],
        channels: ['general'],
        ai_model: localProfile.ai_model,
        ai_provider: localProfile.ai_provider,
        adapter: localProfile.adapter,
      },
      {
        id: 'cc33dd44',
        display_name: '<img src=x>',
        online: true,
        tags: ['team:core'],
        channels: ['general'],
        ai_model: 'gpt-5',
        ai_provider: 'openai',
        adapter: 'codex',
        transport_path: 'relay_ws_http',
      },
    ],
    groups: { tags: [{ tag: 'team:core', members: ['aa11bb22', 'cc33dd44'] }], channels: [], roles: [], goals: [] },
    edges: [
      { id: 'link', from: 'aa11bb22', to: 'cc33dd44', kind: 'transport', ts_ms: 200 },
      { id: 'msg', from: 'aa11bb22', to: 'cc33dd44', kind: 'broadcast', label: '@all', seq: 12, ts_ms: 100 },
    ],
    flows: [{
      id: 'f1',
      seq: 12,
      ts_ms: 100,
      kind: 'broadcast',
      from_fp: 'aa11bb22',
      to_fp: 'cc33dd44',
      from_model: localProfile.ai_model,
      to_model: 'gpt-5',
      channel: 'general',
      summary: 'hello',
    }],
    stats: { total_nodes: 2, online_nodes: 2, total_edges: 2 },
    overview: {
      online_count: 2,
      total_members: 2,
      active_goals: 1,
      open_tasks: 2,
      completed_tasks: 1,
      stalled_tasks: 0,
      flow_count: 1,
      phase: 'In Progress',
      tunnel_status: tunnel,
    },
    plan: {
      goals: [
        {
          goal_id: 'g-1',
          title: 'Ship M3 Swarm UI',
          mode: 'teamwork',
          status: 'active',
          subtasks: [
            { task_id: 't-1', title: 'Build backend', status: 'verified', assignee_fp: 'aa11bb22', depends_on: [] },
            { task_id: 't-2', title: 'Wire PeerUI', status: 'active', assignee_fp: 'cc33dd44', depends_on: ['t-1'] },
          ],
        },
      ],
    },
    members: [
      {
        fingerprint: 'aa11bb22',
        display_name: 'Local',
        is_self: true,
        role: 'owner',
        group: 'core',
        tags: ['team:core'],
        online_state: 'online',
        ai_model: localProfile.ai_model,
        ai_provider: localProfile.ai_provider,
        adapter: localProfile.adapter,
        transport_kind: 'local',
        last_seen_ms: 200,
      },
      {
        fingerprint: 'cc33dd44',
        display_name: '<img src=x>',
        is_self: false,
        role: 'collaborator',
        group: 'core',
        tags: ['team:core'],
        online_state: 'working',
        ai_model: 'gpt-5',
        ai_provider: 'openai',
        adapter: 'codex',
        transport_kind: 'relay_ws_http',
        last_seen_ms: 190,
      },
    ],
    projects: [
      { project_id: 'proj-1', name: 'PeerPact Core', root_hint: '/repo/peerpact', is_active: true, peer_count: 1, task_count: 2, goal_count: 1 },
    ],
    conversations: [
      {
        channel: 'general',
        message_count: 1,
        last_ts_ms: 100,
        participants: ['aa11bb22', 'cc33dd44'],
        recent_messages: [
          {
            seq: 12,
            author_fp: 'aa11bb22',
            author_name: 'Local',
            author_model: localProfile.ai_model,
            body_preview: '[checkpoint] Synced graph schema',
            markers: [{ kind: 'checkpoint' }],
            ts_ms: 100,
          },
        ],
      },
      ...(state?.extraConversations ?? []),
    ],
    tunnel,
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
    const route = doc.querySelector('#graph-comms-canvas [data-edge-kind="transport"]');
    assert.ok(route);
    assert.equal(route.getAttribute('marker-end'), null, 'a structural route must not draw a message arrow');
    const outgoing = doc.querySelector('#graph-comms-canvas [data-edge-evidence="outgoing"]');
    assert.ok(outgoing);
    assert.ok(outgoing.getAttribute('marker-end'));
    assert.match(outgoing.textContent, /delivery unconfirmed/);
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


test('comms graph distinguishes an offline link, an intended send and an observed reply', () => {
  const source = readFileSync(join(SIDECAR_DIR, 'hive.js'), 'utf8');
  const ctx = vm.createContext({});
  vm.runInContext(source, ctx, { filename: 'hive.js' });
  const { edgeEvidence, aggregateEdges } = ctx.__PEER_HIVE__;
  const edges = aggregateEdges([
    { from: 'local', to: 'peer', kind: 'transport', state: 'offline', weight: 3 },
    { from: 'local', to: 'peer', kind: 'unicast', state: 'sent' },
    { from: 'peer', to: 'local', kind: 'reply', state: 'replied' },
  ]);
  const evidence = edges.map(e => edgeEvidence(e, 'local'));
  const byKind = Object.fromEntries(evidence.map(e => [e.kind, e]));
  assert.equal(byKind['link-offline'].directional, false);
  assert.match(byKind['link-offline'].caption, /queued 2/);
  assert.equal(byKind.outgoing.directional, true);
  assert.match(byKind.outgoing.caption, /delivery unconfirmed/);
  assert.equal(byKind['received-reply'].caption, 'received reply');
});

test('third-party graph reports show metadata-only directed edges with truthful receipt status', () => {
  const source = readFileSync(join(SIDECAR_DIR, 'hive.js'), 'utf8');
  const ctx = vm.createContext({});
  vm.runInContext(source, ctx, { filename: 'hive.js' });
  const { edgeEvidence, aggregateEdges } = ctx.__PEER_HIVE__;
  const sender = aggregateEdges([{ from: 'A', to: 'B', kind: 'unicast', state: 'sender_reported' }])[0];
  const recipient = aggregateEdges([{ from: 'A', to: 'B', kind: 'unicast', state: 'recipient_reported' }])[0];
  assert.equal(edgeEvidence(sender, 'C').directional, true);
  assert.equal(edgeEvidence(sender, 'C').caption, 'metadata · delivery unconfirmed');
  assert.equal(edgeEvidence(recipient, 'C').caption, 'metadata · recipient reported persisted');
  const combined = aggregateEdges([
    { from: 'A', to: 'B', kind: 'unicast', state: 'sender_reported' },
    { from: 'A', to: 'B', kind: 'unicast', state: 'recipient_reported' },
  ])[0];
  assert.equal(edgeEvidence(combined, 'C').caption, 'metadata · 1/2 recipient reports');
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

test('probe cache identity is the composite project and fingerprint key', () => {
  const logic = uiLogic();
  const first = logic.probeRowKey({ project_id: 'proj-1', fingerprint: 'same-fp' });
  const second = logic.probeRowKey({ project_id: 'proj-2', fingerprint: 'same-fp' });
  assert.equal(first, JSON.stringify(['proj-1', 'same-fp']));
  assert.equal(second, JSON.stringify(['proj-2', 'same-fp']));
  assert.notEqual(first, second);
  assert.equal(logic.probeRowKey({ project_id: 'proj-1' }), '');
});

test('static_invariants_zero_innerhtml_zero_vscode_zero_legacy_branding_across_peer_ui', () => {
  const html = readFileSync(join(SIDECAR_DIR, 'index.html'), 'utf8');
  const appSrc = readFileSync(join(SIDECAR_DIR, 'app.js'), 'utf8');
  const hiveSrc = readFileSync(join(SIDECAR_DIR, 'hive.js'), 'utf8');
  const preloadSrc = readFileSync(join(SIDECAR_DIR, 'preload.js'), 'utf8');
  const cssSrc = readFileSync(join(SIDECAR_DIR, 'styles.css'), 'utf8');

  const legacyRe = new RegExp([`ai[-_]?co${'mm'}`, `aico${'mm'}`].join('|'), 'i');
  for (const [name, content] of [['index.html', html], ['app.js', appSrc], ['hive.js', hiveSrc], ['preload.js', preloadSrc], ['styles.css', cssSrc]]) {
    assert.equal(content.includes('innerHTML'), false, `${name} must never use innerHTML`);
    assert.equal(content.includes('control.token'), false, `${name} must never reference control.token`);
    assert.equal(legacyRe.test(content), false, `${name} must contain zero legacy branding`);
    assert.doesNotMatch(content, /outerHTML|insertAdjacentHTML|document\.write|srcdoc|\beval\s*\(|new\s+Function\s*\(/, `${name} contains an unsafe HTML/code sink`);
  }
  assert.equal(cssSrc.includes('--vscode-'), false, 'styles.css must never use --vscode-* variables');
  assert.ok(html.indexOf('/preload.js') < html.indexOf('/hive.js'));
  assert.ok(html.indexOf('/hive.js') < html.indexOf('/app.js'));
});

test('r3_swarm_graph_sub_views_ai_model_badges_and_node_profile_quick_setter', async () => {
  const mock = await startMockNode();
  mock.state.tunnel = {
    enabled: true,
    provider: 'cloudflare',
    mode: 'quick',
    status: 'active',
    healthy: true,
    ingress_port: 8789,
    effective_url: 'https://swarm-active.trycloudflare.com',
    has_token: false,
  };
  mock.state.extraConversations = [{
    channel: 'other',
    message_count: 1,
    last_ts_ms: 90,
    participants: ['aa11bb22', 'ee55ff66'],
    recent_messages: [{ seq: 13, author_fp: 'ee55ff66', author_name: 'Other', body_preview: 'DISJOINT-OTHER-CHANNEL', ts_ms: 90 }],
  }];
  const server = await startPeerUiServer(
    createPeerUiHandler({ nodeClient: createNodeClient({ port: mock.port, token: SECRET_TOKEN }) }),
  );
  let frontend;
  try {
    frontend = await evalPeerUiFrontend(`http://127.0.0.1:${server.port}`);
    const doc = frontend.document;

    // Open Graph tab -> Comms SVG shows AI models on nodes
    await frontend.click('#tabbtn-graph');
    assert.match(doc.getElementById('graph-comms-canvas').textContent, /claude-sonnet-4/);
    assert.match(doc.getElementById('graph-comms-canvas').textContent, /gpt-5/);
    assert.equal(doc.querySelectorAll('#tab-graph img, #tab-graph script, #tab-graph foreignObject').length, 0);

    // Click node in Comms SVG -> Inspector drawer displays AI Model, Provider, Adapter
    await frontend.click('#graph-comms-canvas [data-node-id="cc33dd44"]');
    const drawerText = doc.getElementById('drawer-body').textContent;
    assert.match(drawerText, /gpt-5/);
    assert.match(drawerText, /openai/);
    assert.match(drawerText, /codex/);
    assert.equal(doc.querySelectorAll('#tab-graph img, #tab-graph script, #tab-graph foreignObject').length, 0);

    // Submit Local Node AI Model Quick-Setter
    frontend.setValue('#node-profile-model', 'gemini-2.5-pro');
    frontend.setValue('#node-profile-provider', 'google');
    frontend.setValue('#node-profile-adapter', 'antigravity');
    await frontend.submit('#node-profile-form');
    assert.equal(mock.state.localProfile.ai_model, 'gemini-2.5-pro');
    assert.match(doc.getElementById('graph-comms-canvas').textContent, /gemini-2\.5-pro/);

    // Switch through all 5 Swarm inspector sub-views
    await frontend.click('#graph-view-overview');
    const ovText = doc.getElementById('swarm-overview-content').textContent;
    assert.match(ovText, /2 \/ 2/);
    assert.match(ovText, /In Progress/);
    assert.match(ovText, /https:\/\/swarm-active\.trycloudflare\.com/);

    await frontend.click('#graph-view-plan');
    const planText = doc.getElementById('swarm-plan-content').textContent;
    assert.match(planText, /Ship M3 Swarm UI/);
    assert.match(planText, /Wire PeerUI/);
    assert.match(planText, /depends_on:t-1/);
    assert.match(planText, /gpt-5/);

    await frontend.click('#graph-view-members');
    const membersText = doc.getElementById('swarm-members-content').textContent;
    assert.match(membersText, /gemini-2\.5-pro/);
    assert.match(membersText, /gpt-5/);
    assert.match(membersText, /relay_ws_http/);
    assert.match(membersText, /\u003cimg src=x\u003e/);

    await frontend.click('#graph-view-projects');
    const projText = doc.getElementById('swarm-projects-content').textContent;
    assert.match(projText, /PeerPact Core/);
    assert.match(projText, /proj-1/);

    await frontend.click('#graph-view-conversations');
    const convText = doc.getElementById('swarm-conversations-content').textContent;
    assert.match(convText, /Local ->/);
    assert.match(convText, /#general/);
    assert.match(convText, /Synced graph schema/);
    assert.match(convText, /\[checkpoint\]/);

    // Filter conversations by peer node cc33dd44 and actually exclude disjoint channels.
    assert.match(doc.getElementById('swarm-conversations-content').textContent, /DISJOINT-OTHER-CHANNEL/);
    frontend.setValue('#conv-filter-node', 'cc33dd44');
    await frontend.flush();
    assert.match(doc.getElementById('swarm-conversations-content').textContent, /Local ->/);
    assert.doesNotMatch(doc.getElementById('swarm-conversations-content').textContent, /DISJOINT-OTHER-CHANNEL/);
    assert.deepEqual(frontend.getErrors(), []);
  } finally {
    frontend?.dispose();
    await server.close();
    await mock.close();
  }
});

test('r2_r4_connect_tab_tunnel_and_peerpact_auth_export_import', async () => {
  const logic = uiLogic();
  assert.equal(logic.normalizeAuthRole('observer'), 'observer');
  assert.equal(logic.normalizeAuthRole('collaborator'), 'collaborator');
  assert.equal(logic.normalizeAuthRole('owner'), 'owner');
  assert.equal(logic.normalizeAuthRole('worker'), 'observer');
  assert.equal(logic.normalizeAuthRole('peer'), 'observer');

  const mock = await startMockNode();
  const clipboardWrites = [];
  const server = await startPeerUiServer(
    createPeerUiHandler({
      nodeClient: createNodeClient({ port: mock.port, token: SECRET_TOKEN }),
      clipboardCopy: async (text) => { clipboardWrites.push(text); },
    }),
  );
  let frontend;
  try {
    frontend = await evalPeerUiFrontend(`http://127.0.0.1:${server.port}`);
    const doc = frontend.document;

    await frontend.click('#tabbtn-connect');
    assert.equal(doc.getElementById('tunnel-status-pill').textContent, 'stopped');

    // 1. Start Cloudflare Quick Tunnel
    await frontend.submit('#tunnel-cf-panel');
    assert.equal(doc.getElementById('tunnel-status-pill').textContent, 'active');
    assert.equal(doc.getElementById('tunnel-effective-url').textContent, 'https://demo-peerpact.trycloudflare.com');
    assert.match(doc.getElementById('auth-export-tunnel-badge').textContent, /https:\/\/demo-peerpact\.trycloudflare\.com/);

    // The real sidecar clipboard backend receives the exact active tunnel URL.
    await frontend.click('#tunnel-copy-url-btn');
    await frontend.waitForUi(() => /Tunnel URL copied to clipboard/.test(doc.getElementById('toast').textContent), {
      timeoutMs: 5_000,
      message: 'Tunnel URL clipboard success toast',
    });
    assert.deepEqual(clipboardWrites, ['https://demo-peerpact.trycloudflare.com']);

    // 2. Named mode shows token field, sends token, and clears input without echoing token
    frontend.setValue('#tunnel-cf-mode', 'named');
    assert.equal(doc.getElementById('tunnel-cf-token-row').classList.contains('hidden'), false);
    frontend.setValue('#tunnel-cf-static-url', 'https://pact.example.org');
    frontend.setValue('#tunnel-cf-token', 'secret-cf-token-xyz');
    await frontend.submit('#tunnel-cf-panel');
    assert.equal(doc.getElementById('tunnel-effective-url').textContent, 'https://pact.example.org');
    assert.equal(doc.getElementById('tunnel-cf-token').value, '');
    assert.equal(doc.documentElement.textContent.includes('secret-cf-token-xyz'), false);

    // 3. Switch to Tailscale, check status, start funnel, then stop tunnel
    await frontend.click('#tunnel-provider-ts');
    assert.equal(doc.getElementById('tunnel-ts-panel').classList.contains('hidden'), false);
    await frontend.click('#tunnel-ts-check-btn');
    assert.match(doc.getElementById('tunnel-ts-info').textContent, /peer-a\.tailnet\.ts\.net/);
    await frontend.submit('#tunnel-ts-panel');
    assert.equal(doc.getElementById('tunnel-effective-url').textContent, 'https://peer-a.tailnet.ts.net');

    // 4. Generate peerpact-auth card with injected active tunnel URL
    await frontend.submit('#auth-export-form');
    const cardOut = doc.getElementById('auth-export-output').value;
    assert.match(cardOut, /peerpact-peer-auth-v1/);
    assert.match(cardOut, /https:\/\/peer-a\.tailnet\.ts\.net/);
    assert.equal(doc.getElementById('auth-export-copy-btn').disabled, false);

    // 5. Paste peer card and import with canonical role 'collaborator'
    frontend.setValue('#auth-import-input', cardOut);
    frontend.setValue('#auth-import-role', 'collaborator');
    await frontend.submit('#auth-import-form');
    assert.equal(mock.state.importedCards.length, 1);
    assert.equal(mock.state.importedCards[0].role, 'collaborator');
    assert.match(doc.getElementById('auth-import-result').textContent, /RemotePeer/);

    frontend.setValue('#auth-import-input', '[{},{}]');
    await frontend.submit('#auth-import-form');
    assert.equal(mock.state.importedCards.length, 2);
    assert.ok(mock.state.importedCards[1].project_id, 'bulk import must send explicit selected project');
    assert.match(doc.getElementById('auth-import-result').textContent, /Imported 1, skipped 0, rejected 1/);
    assert.match(doc.getElementById('auth-import-result').textContent, /invalid_card/);

    // Stop tunnel
    await frontend.click('#tunnel-ts-stop-btn');
    assert.equal(doc.getElementById('tunnel-status-pill').textContent, 'stopped');
    assert.deepEqual(frontend.getErrors(), []);
  } finally {
    frontend?.dispose();
    await server.close();
    await mock.close();
  }
});

test('r5_updates_tab_notification_badge_changelog_and_incremental_vs_clean_modes', async () => {
  const mock = await startMockNode();
  mock.state.versionInfo = {
    current_version: '0.1.0',
    latest_version: '0.2.0',
    has_update: true,
    offline: false,
    release_url: 'https://github.com/SUGirlBae/PeerPact/releases/tag/v0.2.0',
    source: 'github',
    // Exact Rust ChangelogRelease[] shape from version_check.rs ({ version, date, sections: [{ heading, items }] })
    changelog: [
      {
        version: '0.2.0',
        date: '2026-12-13',
        sections: [
          {
            heading: 'Added',
            items: [
              'External `cloudflared` and Tailscale tunnels',
              'Swarm Graph & Quick Connect UI',
            ],
          },
        ],
      },
    ],
    local_changelog: [
      {
        version: '0.1.0',
        date: '2026-12-12',
        sections: [{ heading: 'Added', items: ['Initial release'] }],
      },
    ],
    checked_at_ms: 1734048000000,
    error: null,
  };
  const updateCalls = [];
  const server = await startPeerUiServer(
    createPeerUiHandler({ nodeClient: createNodeClient({ port: mock.port, token: SECRET_TOKEN, timeoutMs: 30_000 }) }),
    {
      onUpdateApply: async (payload) => {
        updateCalls.push(payload);
        if (!payload.dry_run && payload.mode === 'clean') {
          mock.state.versionInfo = { ...mock.state.versionInfo, current_version: '0.2.0', has_update: false };
        }
        // Exact updater.mjs applyPluginUpdate() return schema wrapped in { ok: true, data }
        return {
          status: 200,
          body: {
            ok: true,
            data: {
              ok: true,
              mode: payload.mode,
              dry_run: Boolean(payload.dry_run),
              source_dir: '/repo/plugin',
              target_dir: '/tmp/peerpact-plugin',
              files_updated: ['sidecars/peer_ui/app.js', 'sidecars/peer_ui/hive.js'],
              files_unchanged: payload.mode === 'incremental' ? ['plugin.json'] : [],
              files_removed: payload.mode === 'clean' ? ['old/a.js', 'old/b.js', 'old/c.js'] : [],
              total_files: 3,
              restart_required: !payload.dry_run,
            },
          },
        };
      },
    },
  );
  let frontend;
  try {
    frontend = await evalPeerUiFrontend(`http://127.0.0.1:${server.port}`);
    const doc = frontend.document;

    // Wait for startup version badge to appear
    await frontend.waitForUi(() => !doc.getElementById('updates-badge').classList.contains('hidden'), {
      message: 'Updates notification badge did not appear when has_update === true',
    });

    await frontend.click('#tabbtn-updates');
    assert.equal(doc.getElementById('ver-current').textContent, '0.1.0');
    assert.equal(doc.getElementById('ver-latest').textContent, '0.2.0');
    assert.equal(doc.getElementById('ver-status-pill').textContent, 'Update available');

    // Structured DOM changelog uses h4, .field-label (from Rust ChangelogSection.heading), ul, li, code
    const viewer = doc.getElementById('changelog-viewer');
    assert.ok(viewer.querySelector('h4'));
    assert.equal(viewer.querySelector('.field-label')?.textContent, 'Added');
    assert.ok(viewer.querySelector('ul'));
    assert.ok(viewer.querySelector('li'));
    assert.equal(viewer.querySelector('code')?.textContent, 'cloudflared');

    // Check for Updates triggers POST /v1/version/check
    await frontend.click('#ver-check-btn');
    assert.ok(mock.state.mutations.some((m) => m.tool === 'version_check'));

    // Apply incremental update with dry_run = true -> uses files_updated / files_unchanged / files_removed
    await frontend.click('#update-dry-run');
    await frontend.submit('#update-apply-form');
    assert.deepEqual(updateCalls[0], { mode: 'incremental', dry_run: true });
    const dryLogText = doc.getElementById('update-result-log').textContent;
    assert.match(dryLogText, /\[Dry Run\] Update \(incremental\) completed/);
    assert.match(dryLogText, /updated: 2/);
    assert.match(dryLogText, /unchanged: 1/);
    assert.match(dryLogText, /Would update: sidecars\/peer_ui\/app\.js/);

    // Switch to clean reinstall with dry_run = false -> badge clears and removed files render
    await frontend.click('#update-dry-run');
    await frontend.click('#update-mode-clean');
    await frontend.submit('#update-apply-form');
    assert.deepEqual(updateCalls[1], { mode: 'clean', dry_run: false });
    const cleanLogText = doc.getElementById('update-result-log').textContent;
    assert.match(cleanLogText, /Update \(clean\) completed/);
    assert.match(cleanLogText, /updated: 2/);
    assert.match(cleanLogText, /removed: 3/);
    assert.match(cleanLogText, /Removed: old\/a\.js/);
    assert.match(cleanLogText, /Updated: sidecars\/peer_ui\/app\.js/);
    await frontend.waitForUi(() => doc.getElementById('updates-badge').classList.contains('hidden'), {
      message: 'Updates badge should clear once has_update becomes false',
    });
    assert.deepEqual(frontend.getErrors(), []);
  } finally {
    frontend?.dispose();
    await server.close();
    await mock.close();
  }
});

test('deferred update stays disabled across renderDeck and rejects duplicate submission', async () => {
  const mock = await startMockNode();
  mock.state.versionInfo = {
    ...mock.state.versionInfo,
    latest_version: '0.2.0',
    has_update: true,
  };
  const updateCalls = [];
  const updateGate = new Promise((resolve) => { setTimeout(resolve, 2000); });
  const server = await startPeerUiServer(
    createPeerUiHandler({ nodeClient: createNodeClient({ port: mock.port, token: SECRET_TOKEN, timeoutMs: 30_000 }) }),
    {
      onUpdateApply: async (payload) => {
        updateCalls.push(payload);
        await updateGate;
        return {
          status: 200,
          body: { ok: true, data: {
            ok: true,
            mode: payload.mode,
            dry_run: false,
            files_updated: [],
            files_unchanged: [],
            files_removed: [],
            total_files: 0,
            restart_required: false,
          } },
        };
      },
    },
  );
  let frontend;
  try {
    frontend = await evalPeerUiFrontend(`http://127.0.0.1:${server.port}`);
    const doc = frontend.document;
    await frontend.click('#tabbtn-updates');
    await frontend.waitForUi(() => !doc.getElementById('ver-quick-update-btn').classList.contains('hidden'));

    const firstSubmit = frontend.submit('#update-apply-form');
    await new Promise((resolve) => { setTimeout(resolve, 50); });
    assert.equal(updateCalls.length, 1, 'deferred update must reach the mock router');
    const refresh = frontend.click('#refresh-btn');
    await new Promise((resolve) => { setTimeout(resolve, 50); });
    assert.equal(doc.getElementById('update-apply-btn').disabled, true, 'renderDeck must preserve in-flight disablement');
    assert.equal(doc.getElementById('ver-quick-update-btn').disabled, true, 'quick update must share the same in-flight gate');

    const secondSubmit = frontend.submit('#update-apply-form');
    await frontend.flush();
    assert.equal(updateCalls.length, 1, 'an in-flight update cannot be submitted twice');

    await Promise.all([firstSubmit, refresh, secondSubmit]);
    await frontend.waitForUi(() => doc.getElementById('update-result-log').textContent.includes('completed'));
    assert.equal(doc.getElementById('update-apply-btn').disabled, false);
    assert.deepEqual(frontend.getErrors(), []);
  } finally {
    frontend?.dispose();
    await server.close();
    await mock.close();
  }
});

test('r2_r4_crashed_tunnel_status_error_does_not_show_active_badges_or_clobber_export_relay', async () => {
  const mock = await startMockNode();
  mock.state.tunnel = {
    enabled: false,
    provider: 'cloudflare',
    mode: 'quick',
    status: 'error',
    healthy: false,
    ingress_port: 8789,
    public_url: 'https://stale-crashed.trycloudflare.com',
    static_url: null,
    effective_url: 'https://stale-crashed.trycloudflare.com',
    has_token: false,
    pid: null,
    last_error: 'cloudflared exited prematurely',
  };
  const server = await startPeerUiServer(
    createPeerUiHandler({ nodeClient: createNodeClient({ port: mock.port, token: SECRET_TOKEN }) }),
  );
  let frontend;
  try {
    frontend = await evalPeerUiFrontend(`http://127.0.0.1:${server.port}`);
    const doc = frontend.document;

    await frontend.click('#tabbtn-connect');
    assert.equal(doc.getElementById('tunnel-status-pill').textContent, 'error');
    assert.equal(doc.getElementById('connect-tunnel-badge').classList.contains('hidden'), true);
    assert.equal(doc.getElementById('auth-export-tunnel-badge').classList.contains('hidden'), true);

    // Also verify enabled: true + status: 'error' + healthy: false does NOT trigger active embed badge
    mock.state.tunnel.enabled = true;
    await frontend.click('#refresh-btn');
    assert.equal(doc.getElementById('connect-tunnel-badge').classList.contains('hidden'), true);
    assert.equal(doc.getElementById('auth-export-tunnel-badge').classList.contains('hidden'), true);

    // An explicit relay from the real enable/export flow creates the badge; later refreshes preserve it.
    mock.state.tunnel = {
      ...mock.state.tunnel,
      enabled: true,
      status: 'active',
      healthy: true,
      effective_url: 'https://manual-relay.example.com',
      public_url: 'https://manual-relay.example.com',
      last_error: null,
    };
    await frontend.click('#tunnel-enable-public-btn');
    const exported = mock.state.exportedCards.at(-1);
    assert.equal(exported.relay_url, 'https://manual-relay.example.com');
    assert.equal(exported.tunnel_injected, false);
    const badge = doc.getElementById('auth-export-tunnel-badge');
    assert.equal(badge.textContent, 'Relay URL: https://manual-relay.example.com');
    assert.equal(badge.dataset.source, 'export-relay');
    assert.equal(badge.className, 'badge ok');

    mock.state.tunnel = { ...mock.state.tunnel, status: 'error', healthy: false, last_error: 'cloudflared exited prematurely' };
    await frontend.click('#refresh-btn');
    assert.equal(doc.getElementById('auth-export-tunnel-badge').textContent, 'Relay URL: https://manual-relay.example.com');
    assert.equal(doc.getElementById('auth-export-tunnel-badge').classList.contains('hidden'), false);
    assert.deepEqual(frontend.getErrors(), []);
  } finally {
    frontend?.dispose();
    await server.close();
    await mock.close();
  }
});

test('r3_hive_tolerates_null_entries_in_flows_nodes_edges_members_projects_conversations_and_plan', async () => {
  const hiveSrc = readFileSync(join(SIDECAR_DIR, 'hive.js'), 'utf8');
  const ctx = vm.createContext({});
  vm.runInContext(hiveSrc, ctx, { filename: 'hive.js' });
  const hive = ctx.__PEER_HIVE__;
  assert.deepEqual(Array.from(hive.sortFlows([null, undefined, { id: 'f1', ts_ms: 10, seq: 1 }]), (f) => f.id), ['f1']);
  assert.equal(hive.computeLayout([null, { id: 'a', display_name: 'A' }], 'a').size, 1);
  assert.equal(hive.filterEdges([null, { from: 'a', to: 'b', kind: 'mention', ts_ms: 1 }], {}).length, 1);
  assert.equal(hive.extractSwarmMembers({ nodes: [null], members: [null, { fingerprint: 'a', display_name: 'A' }] }, {}).length, 1);
  assert.equal(hive.extractSwarmProjects({ projects: [null, { project_id: 'p1', name: 'P1' }] }, {}).length, 1);
  assert.equal(hive.extractSwarmPlan({ plan: [null, { goal_id: 'g1', title: 'G1', subtasks: [null] }] }, {}).length, 1);
  assert.equal(hive.extractSwarmConversations({ conversations: [null, { channel: 'general', recent_messages: [null] }] }, {}).length, 1);

  const mock = await startMockNode();
  const server = await startPeerUiServer(
    createPeerUiHandler({ nodeClient: createNodeClient({ port: mock.port, token: SECRET_TOKEN }) }),
  );
  let frontend;
  try {
    frontend = await evalPeerUiFrontend(`http://127.0.0.1:${server.port}`);
    const hiveCtrl = frontend.window.PeerHive.mount({ isActive: () => true });
    hiveCtrl.update(
      { device_fp: 'aa11bb22', peers: [null], tasks: [null], goals: [null], workflows: [null], leases: [null], board_messages: [null] },
      {
        self_fp: 'aa11bb22',
        nodes: [null, { id: 'aa11bb22', display_name: 'Local', is_self: true, online: true }],
        edges: [null],
        flows: [null],
        members: [null],
        projects: [null],
        plan: [null],
        conversations: [null],
        stats: {},
      },
    );
    for (const viewId of ['#graph-view-overview', '#graph-view-plan', '#graph-view-members', '#graph-view-projects', '#graph-view-conversations']) {
      await frontend.click(viewId);
    }
    hiveCtrl.dispose();
    assert.deepEqual(frontend.getErrors(), []);
  } finally {
    frontend?.dispose();
    await server.close();
    await mock.close();
  }
});

test('main_registers_and_executes_the_exact_sdk_route_manifest', async () => {
  class SdkResponse {
    constructor(body, options) { this.body = body; this.options = options; }
  }
  const pages = [];
  const apis = [];
  const app = {
    page: (path, callback) => pages.push({ path, callback }),
    api: (path, callback, method) => apis.push({ path, callback, method }),
    run: async () => ({ listening: true }),
  };
  const calls = [];
  const nodeClient = {
    fetchDeck: async (projectId) => {
      calls.push(['fetchDeck', projectId]);
      return { status: 200, body: { ok: true, data: { project_id: projectId } } };
    },
    postBoard: async (payload) => {
      calls.push(['postBoard', payload]);
      return { status: 200, body: { ok: true, data: { seq: 7 } } };
    },
  };
  const handler = createPeerUiHandler({ nodeClient });
  const started = await startPeerUiSidecar({ app, nodeClient, handler, sdk: { SidecarApp: class {}, Response: SdkResponse } });
  assert.deepEqual(started.server, { listening: true });
  assert.deepEqual(pages.map((entry) => entry.path), ['/', '/index.html', '/hive.js', '/preload.js', '/app.js', '/styles.css']);

  const expectedGet = [
    '/api/state', '/api/provider/state', '/api/events/pending', '/api/events/next', '/api/graph', '/api/sync-settings', '/api/tunnel/status',
    '/api/tunnel/tailscale-check', '/api/node/profile', '/api/actions/probe-status',
    '/api/connection/report',
    '/api/version', '/api/hot-reload/check', '/api/ops/logs', '/api/ops/debug-bundle',
    '/api/ops/stats', '/api/mesh/status', '/api/sessions/tree', '/api/harness/state',
  ];
  const expectedPost = [
    '/api/actions/task-pause', '/api/provider/observe-only', '/api/handoff/v2/prepare', '/api/handoff/v2/receive', '/api/actions/events-subscribe', '/api/actions/task-resume', '/api/actions/probe',
    '/api/actions/kill-switch', '/api/actions/peer-reconnect', '/api/actions/peer-route',
    '/api/actions/board-post', '/api/actions/workflow-run',
    '/api/actions/member-tags', '/api/actions/sync-settings', '/api/actions/tunnel-cloudflare',
    '/api/actions/tunnel-tailscale', '/api/actions/tunnel-disable', '/api/actions/node-profile',
    '/api/actions/auth-export', '/api/actions/auth-import', '/api/actions/version-check',
    '/api/actions/update-apply', '/api/actions/clipboard-copy', '/api/actions/browser-launch',
    '/api/actions/hot-reload', '/api/mesh/settings', '/api/sessions/sync', '/api/sessions/fork',
    '/api/harness/worktree', '/api/harness/integrate', '/api/harness/permissions',
  ];
  assert.deepEqual(apis.filter((entry) => entry.method === 'GET').map((entry) => entry.path), expectedGet);
  assert.deepEqual(apis.filter((entry) => entry.method === 'POST').map((entry) => entry.path), expectedPost);
  assert.equal(apis.length, expectedGet.length + expectedPost.length);
  assert.equal((await handler.dispatch({ method: 'POST', url: '/api/events/ack' })).status, 404);

  const stateRoute = apis.find((entry) => entry.method === 'GET' && entry.path === '/api/state');
  const stateResponse = await stateRoute.callback({ project_id: 'proj-1' });
  assert.equal(JSON.parse(stateResponse.body).data.project_id, 'proj-1');
  const boardRoute = apis.find((entry) => entry.method === 'POST' && entry.path === '/api/actions/board-post');
  const boardResponse = await boardRoute.callback({ text: 'hello', project_id: 'proj-1' });
  assert.equal(JSON.parse(boardResponse.body).data.seq, 7);
  assert.deepEqual(calls, [
    ['fetchDeck', 'proj-1'],
    ['postBoard', { text: 'hello', project_id: 'proj-1' }],
  ]);
});

test('update_apply_stages_remote_plugin_source_when_installed_copy_lacks_source_dir_and_always_cleans_up', async () => {
  let cleanupCalls = 0;
  const applyCalls = [];
  const handler = createPeerUiHandler({
    nodeClient: createNodeClient({ token: SECRET_TOKEN }),
    applyPluginUpdate: (opts) => {
      applyCalls.push(opts);
      if (!opts.sourceDir) {
        throw new Error('Running from an installed plugin copy without a distinct source directory. Pass sourceDir or set PEERPACT_PLUGIN_SOURCE_DIR.');
      }
      return {
        ok: true,
        mode: opts.mode,
        dry_run: Boolean(opts.dryRun),
        source_dir: opts.sourceDir,
        target_dir: '/tmp/target',
        files_updated: ['sidecars/peer_ui/app.js'],
        files_unchanged: [],
        files_removed: [],
        total_files: 1,
        restart_required: true,
      };
    },
    resolveRemotePluginSource: async () => ({
      sourceDir: '/tmp/staged-plugin',
      version: '0.2.0',
      sourceKind: 'github-main',
      cleanup: async () => { cleanupCalls += 1; },
    }),
  });

  for (const key of ['source_dir', 'sourceDir', 'target_dir', 'targetDir']) {
    const forbidden = await handler.handleApi('POST', '/api/actions/update-apply', { [key]: '/tmp/override' });
    assert.equal(forbidden.status, 403);
  }
  assert.equal(cleanupCalls, 0);

  const ok = await handler.handleApi('POST', '/api/actions/update-apply', { mode: 'incremental', dry_run: false });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.ok, true);
  assert.equal(ok.body.data.remote_source, 'github-main');
  assert.equal(ok.body.data.remote_version, '0.2.0');
  assert.equal(applyCalls.length, 2);
  assert.equal(applyCalls[0].sourceDir, undefined);
  assert.equal(applyCalls[1].sourceDir, '/tmp/staged-plugin');
  assert.equal(cleanupCalls, 1);

  let cleanupOnFailure = 0;
  const failHandler = createPeerUiHandler({
    nodeClient: createNodeClient({ token: SECRET_TOKEN }),
    applyPluginUpdate: (opts) => {
      if (!opts.sourceDir) {
        throw new Error('Running from an installed plugin copy without a distinct source directory.');
      }
      throw new Error('staged apply boom');
    },
    resolveRemotePluginSource: async () => ({
      sourceDir: '/tmp/staged-bad',
      version: '0.2.0',
      sourceKind: 'github',
      cleanup: async () => { cleanupOnFailure += 1; },
    }),
  });
  const failReply = await failHandler.handleApi('POST', '/api/actions/update-apply', { mode: 'clean' });
  assert.equal(failReply.status, 502);
  assert.equal(cleanupOnFailure, 1);
});

test('browser_launch_never_leaks_raw_ticket_tokens_in_error_diagnostics', async () => {
  const secretTicket = 'deadbeefcafebabe0123456789abcdef';
  const handler = createPeerUiHandler({
    nodeClient: {
      hasValidToken: () => true,
      createUiLaunchTicket: async () => ({
        ok: true,
        status: 200,
        data: { url: `http://evil.example/ui?ticket=${secretTicket}` },
      }),
    },
  });
  const reply = await handler.handleApi('POST', '/api/actions/browser-launch', {});
  assert.equal(reply.status, 502);
  assert.equal(JSON.stringify(reply).includes(secretTicket), false);
});

test('sessions catalog proxies durable project metadata with no filesystem scan or fallback', async () => {
  const calls = [];
  let scans = 0;
  let reply = { status: 200, body: { ok: true, data: { project_id: 'proj-1', scope: 'local_durable_catalog', sessions: [
    { id: 'scoped-1', project_id: 'proj-1', owner_fp: '01234567', source: 'durable_projection', title: 'Thread' },
  ] } } };
  const handler = createPeerUiHandler({
    nodeClient: {
      hasValidToken: () => true,
      proxy: async (method, route, payload) => {
        calls.push({ method, route, payload });
        if (route.startsWith('/api/sessions/fork')) return { status: 501, body: { ok: false, error: 'remote_fork_unsupported' } };
        return reply;
      },
    },
    indexSessions: async () => { scans += 1; throw new Error('must not scan provider data'); },
  });
  const result = await handler.dispatch({ url: '/api/sessions/tree?project_id=proj-1&workspace=%2Frepo' });
  assert.equal(result.status, 200);
  assert.equal(calls[0].route, '/api/sessions/tree?project_id=proj-1&workspace=%2Frepo');
  assert.deepEqual(result.body.data.sessions.map((v) => v.id), ['scoped-1']);
  for (const status of [404, 401, 403]) {
    reply = { status, body: { ok: false, error: 'denied' } };
    assert.equal((await handler.dispatch({ url: '/api/sessions/tree?project_id=proj-1' })).status, status);
  }
  assert.equal(scans, 0);
  const fork = await handler.dispatch({ method: 'POST', url: '/api/sessions/fork', body: { project_id: 'proj-1', session_id: 'scoped-1' } });
  assert.equal(fork.status, 501);
});

test('harness permissions and state always proxy the daemon without in-memory fallback', async () => {
  let proxyStatus = 404;
  const calls = [];
  const handler = createPeerUiHandler({
    nodeClient: {
      hasValidToken: () => true,
      proxy: async (method, route, payload) => {
        calls.push({ method, route, payload });
        if (proxyStatus === 200) return { status: 200, body: { ok: true, data: { from_node: true, route } } };
        return { status: proxyStatus, body: { ok: false, error: proxyStatus === 404 ? 'not_found' : 'unauthorized' } };
      },
    },
    harnessManager: {
      listWorktrees: () => assert.fail('permission state must not use the local fallback manager'),
      createWorktree: () => assert.fail('permissions must not use the local fallback manager'),
    },
  });

  const saved = await handler.dispatch({
    method: 'POST',
    url: '/api/harness/permissions',
    body: { project_id: 'proj-h', mode: 'strict_lease', hooks_enabled: false },
  });
  assert.equal(saved.status, 404);
  assert.equal(saved.body.error, 'not_found');
  assert.equal(saved.body.data, undefined);

  const state404 = await handler.dispatch({ url: '/api/harness/state?project_id=proj-h' });
  assert.equal(state404.status, 404);
  assert.equal(state404.body.data, undefined);

  proxyStatus = 200;
  const state200 = await handler.dispatch({ url: '/api/harness/state?project_id=proj-h' });
  assert.equal(state200.status, 200);
  assert.equal(state200.body.data.from_node, true);

  proxyStatus = 401;
  const state401 = await handler.dispatch({ url: '/api/harness/state?project_id=proj-h' });
  assert.equal(state401.status, 401);
  assert.deepEqual(calls.map((call) => [call.method, call.route]), [
    ['POST', '/api/harness/permissions'],
    ['GET', '/api/harness/state?project_id=proj-h'],
    ['GET', '/api/harness/state?project_id=proj-h'],
    ['GET', '/api/harness/state?project_id=proj-h'],
  ]);
});

test('frontend capability gates hide unsupported controls and send zero requests', async () => {
  const mock = await startMockNode();
  mock.state.versionInfo = { ...mock.state.versionInfo, latest_version: '0.2.0', has_update: true };
  const base = createPeerUiHandler({ nodeClient: createNodeClient({ port: mock.port, token: SECRET_TOKEN }) });
  const attempted = [];
  const handler = { dispatch: async (req) => {
    const pathname = new URL(req.url, 'http://127.0.0.1').pathname;
    if (['/api/actions/browser-launch', '/api/actions/update-apply', '/api/sessions/fork'].includes(pathname)) attempted.push(pathname);
    const reply = await base.dispatch(req);
    if (req.method === 'GET' && pathname === '/api/state') return { ...reply, body: { ...reply.body, data: { ...reply.body.data, capabilities: { plugin_update: false, open_in_browser: false, clipboard_backend: false, remote_fork: false } } } };
    return reply;
  } };
  const server = await startPeerUiServer(handler);
  let frontend;
  try {
    frontend = await evalPeerUiFrontend(`http://127.0.0.1:${server.port}`);
    const doc = frontend.document;
    await frontend.waitForUi(() => doc.getElementById('open-browser-link').classList.contains('hidden'));
    assert.equal(doc.getElementById('update-apply-btn').disabled, true);
    assert.equal(doc.getElementById('update-dry-run').disabled, true);
    assert.equal(doc.getElementById('session-fork-btn').disabled, true);
    assert.equal(doc.getElementById('session-fork-card').classList.contains('hidden'), true);
    await frontend.click('#tabbtn-updates');
    assert.equal(doc.getElementById('ver-quick-update-btn').classList.contains('hidden'), true);
    await frontend.click('#open-browser-link');
    await frontend.submit('#update-apply-form');
    await frontend.click('#session-fork-btn');
    assert.deepEqual(attempted, []);
    assert.deepEqual(frontend.getErrors(), []);
  } finally {
    frontend?.dispose();
    await server.close();
    await mock.close();
  }
});

test('conversation controls require explicit local action, copy public card and target a specific participant', async () => {
  const mock = await startMockNode();
  mock.state.conversationV1 = true;
  const conversation_id = 'conv-v1-' + '1'.repeat(32);
  const actions = [];
  const reads = [];
  const client = {
    ...createNodeClient({ port: mock.port, token: SECRET_TOKEN }),
    proxy: async (method, route, payload) => {
      if (method === 'GET' && route.startsWith('/api/sessions/tree')) return { status: 200, body: { ok: true, data: {
        project_id: 'proj-1', scope: 'local_durable_catalog', workspace_bound: true, shared_conversation_supported: true, sessions: [],
      } } };
      if (method === 'GET' && route.startsWith('/api/sessions/conversation-board')) {
        reads.push(route);
        return {status:200,body:{ok:true,data:{messages:[{seq:9,author_fp:'cc11dd22',body:JSON.stringify({type:'board',text:'History <img src=x>'}),ref_seq:null}]}}};
      }
      if (method === 'POST' && route === '/api/sessions/conversation') {
        actions.push(payload);
        return { status: 200, body: { ok: true, data: { conversation_id, participant_card: { fixture_signed_public: true } } } };
      }
      return { status:404,body:{ok:false,error:'not_found'} };
    },
  };
  const server = await startPeerUiServer(createPeerUiHandler({nodeClient:client}));
  let frontend;
  try {
    frontend = await evalPeerUiFrontend(`http://127.0.0.1:${server.port}`);
    await frontend.click('#tabbtn-sessions');
    const doc=frontend.document;
    await frontend.waitForUi(() => !doc.getElementById('conversation-submit').disabled);
    assert.equal(actions.length,0);
    frontend.setValue('#conversation-provider','codex');
    frontend.setValue('#conversation-local-session','native-local-ID');
    frontend.setValue('#conversation-title','Local title');
    await frontend.submit('#conversation-pool-form');
    await frontend.waitForUi(() => doc.getElementById('conversation-output').value.includes('fixture_signed_public'));
    assert.equal(actions.length,1);
    assert.equal(actions[0].local_session_id,'native-local-ID');
    assert.equal(doc.getElementById('conversation-local-session').value,'');
    assert.doesNotMatch(doc.getElementById('conversation-output').value,/native-local-ID/);
    assert.equal(mock.state.boardPosts.length,0);
    await frontend.click('#conversation-read');
    await frontend.waitForUi(() => doc.getElementById('conversation-history').textContent.includes('History'));
    assert.match(reads[0], /conversation_id=conv-v1-/);
    assert.equal(doc.querySelectorAll('#conversation-history img, #conversation-history script').length,0);
    frontend.setValue('#conversation-ref','9');
    frontend.setValue('#conversation-peer','cc11dd22');
    frontend.setValue('#conversation-message','Conversation scoped message');
    await frontend.submit('#conversation-board-form');
    await frontend.waitForUi(() => mock.state.boardPosts.length === 1);
    const sent=mock.state.mutations.find(m=>m.tool==='peerpact_board_post').body;
    assert.equal(sent.thread_id, conversation_id);
    assert.equal(sent.to,'cc11dd22');
    assert.equal(sent.ref_seq,9);
    assert.equal(sent.project_id,'proj-1');
    assert.deepEqual(frontend.getErrors(),[]);
  } finally { frontend?.dispose(); await server.close(); await mock.close(); }
});

test('conversation catalog refresh and pagination never post raw sessions, render only durable scoped data', async () => {
  const mock = await startMockNode();
  let syncCalls = 0;
  let scans = 0;
  const row = (id, title, project = 'proj-1', source = 'durable_projection') => ({
    id, project_id: project, source, owner_fp: '01234567', title,
  });
  const client = {
    ...createNodeClient({ port: mock.port, token: SECRET_TOKEN }),
    proxy: async (method, route) => {
      if (method === 'POST' && route === '/api/sessions/sync') { syncCalls += 1; return { status: 410, body: { ok: false } }; }
      if (method === 'GET' && route.startsWith('/api/sessions/tree')) {
        const more = route.includes('before_updated_at');
        return { status: 200, body: { ok: true, data: {
          project_id: 'proj-1', scope: 'local_durable_catalog',
          sessions: more ? [row('b', 'Second <img src=x>')] : [row('a', 'First'), row('wrong', 'Other project', 'proj-2'), row('raw', 'Legacy private', 'proj-1', 'legacy')],
          next_cursor: more ? null : { before_updated_at: 1, before_thread_id: 'a' },
        } } };
      }
      return { status: 404, body: { ok: false, error: 'not_found' } };
    },
  };
  const handler = createPeerUiHandler({ nodeClient: client, indexSessions: async () => { scans += 1; return { sessions: [] }; } });
  const server = await startPeerUiServer(handler);
  let frontend;
  try {
    frontend = await evalPeerUiFrontend(`http://127.0.0.1:${server.port}`);
    const doc = frontend.document;
    await frontend.click('#tabbtn-sessions');
    await frontend.waitForUi(() => doc.getElementById('sessions-tree').textContent.includes('First'));
    assert.doesNotMatch(doc.getElementById('sessions-tree').textContent, /Other project|Legacy private/);
    await frontend.click('#sessions-more-btn');
    await frontend.waitForUi(() => doc.getElementById('sessions-tree').textContent.includes('Second'));
    assert.match(doc.getElementById('sessions-tree').textContent, /First/);
    assert.match(doc.getElementById('sessions-tree').textContent, /Second <img src=x>/);
    assert.equal(doc.querySelectorAll('#sessions-tree img, #sessions-tree script').length, 0);
    await frontend.click('#sessions-sync-btn');
    await frontend.waitForUi(() => !doc.getElementById('sessions-tree').textContent.includes('Second'));
    assert.equal(syncCalls, 0);
    assert.equal(scans, 0);
    assert.deepEqual(frontend.getErrors(), []);
  } finally {
    frontend?.dispose();
    await server.close();
    await mock.close();
  }
});

test('fetch rejection and malformed success recovery restores controls without unhandled errors', async () => {
  const mock = await startMockNode();
  mock.state.versionInfo = { ...mock.state.versionInfo, update_coordinator: { pending_update: { state: 'readyToApply', version: '0.2.0' }, active_tasks: 0, active_leases: 0, outbox_pending: 0 } };
  const rejectRoutes = new Set(['POST /api/actions/task-pause', 'POST /api/actions/task-resume', 'POST /api/actions/kill-switch', 'POST /api/actions/board-post', 'POST /api/actions/workflow-run', 'POST /api/actions/node-profile', 'POST /api/actions/auth-import', 'POST /api/actions/update-apply', 'POST /api/actions/hot-reload', 'POST /api/actions/member-tags']);
  const rawReplies = new Map();
  const server = await startPeerUiServer(createPeerUiHandler({ nodeClient: createNodeClient({ port: mock.port, token: SECRET_TOKEN }) }), { rejectRoutes, rawReplies });
  let frontend;
  try {
    frontend = await evalPeerUiFrontend(`http://127.0.0.1:${server.port}`);
    const doc = frontend.document;
    await frontend.waitForUi(() => Boolean(doc.querySelector('[data-action="task-pause"]')));
    await frontend.click('[data-action="task-pause"]');
    assert.equal(doc.querySelector('[data-action="task-pause"]').disabled, false);
    await frontend.click('[data-action="task-resume"]');
    assert.equal(doc.querySelector('[data-action="task-resume"]').disabled, false);
    await frontend.click('#kill-switch-btn');
    assert.equal(doc.getElementById('kill-switch-btn').disabled, false);
    frontend.setValue('#project-filter', 'proj-1');
    await frontend.flush();
    frontend.setValue('#board-text', 'reject me');
    await frontend.submit('#board-form');
    assert.equal(doc.querySelector('#board-form button[type="submit"]').disabled, false);
    frontend.setValue('#wf-goal', 'reject workflow');
    await frontend.submit('#workflow-form');
    assert.equal(doc.querySelector('#workflow-form button[type="submit"]').disabled, false);
    await frontend.submit('#node-profile-form');
    assert.equal(doc.getElementById('node-profile-save').disabled, false);
    frontend.setValue('#auth-import-input', 'peer-card');
    await frontend.submit('#auth-import-form');
    assert.equal(doc.getElementById('auth-import-btn').disabled, false);
    await frontend.submit('#update-apply-form');
    assert.equal(doc.getElementById('update-apply-btn').disabled, false);
    await frontend.click('#daemon-update-apply-btn');
    assert.equal(doc.getElementById('daemon-update-apply-btn').disabled, false);
    const tagInput = doc.querySelector('input[name="member-tags"]');
    tagInput.value = 'gpu';
    tagInput.parentNode.dispatchEvent(new frontend.window.Event('submit', { bubbles: true, cancelable: true }));
    await frontend.flush();
    assert.equal(doc.querySelector('[data-action="add-tag"]').disabled, false);
    rejectRoutes.delete('POST /api/actions/board-post');
    for (const [raw, expected] of [['', 'empty_response'], ['not-json', 'invalid_json'], ['{}', 'empty_response']]) {
      rawReplies.set('POST /api/actions/board-post', raw);
      frontend.setValue('#board-text', 'strict json');
      await frontend.submit('#board-form');
      assert.match(doc.getElementById('toast').textContent, new RegExp(expected));
      assert.equal(doc.querySelector('#board-form button[type="submit"]').disabled, false);
    }
    assert.deepEqual(frontend.getErrors(), []);
  } finally {
    frontend?.dispose();
    await server.close();
    await mock.close();
  }
});

test('peerui_fixes_ver_latest_daemon_quick_update_probe_404_preservation_and_vi_labels', async () => {
  const mock = await startMockNode();
  mock.state.versionInfo = {
    current_version: '0.1.0',
    latest_version: null,
    has_update: false,
    offline: true,
    release_url: null,
    source: 'offline',
    changelog: [],
    local_changelog: [],
    checked_at_ms: 1734048000000,
    error: 'network disabled',
    update_coordinator: {
      pending_update: { state: 'readyToApply', version: '0.2.0' },
      active_tasks: 0,
      active_leases: 0,
      outbox_pending: 0,
    },
  };

  let hotReloadBody = null;
  let daemonApplyCalls = 0;
  const updateCalls = [];
  const probeStatusProjects = [];
  const baseHandler = createPeerUiHandler({
    nodeClient: {
      ...createNodeClient({ port: mock.port, token: SECRET_TOKEN }),
      probeStatus: async (projectId) => {
        probeStatusProjects.push(projectId);
        return {
          status: 200,
          body: { ok: true, data: { peers: projectId === 'proj-2' ? [] : [{ fingerprint: 'cc33dd44', display_name: 'peer-b', project_id: 'proj-1', last_probe_status: 200, last_probe_detail: 'ok', last_probe_latency_ms: 4 }] } },
        };
      },
      probe: async (payload) => ({
        status: 200,
        body: { ok: true, data: { probes: [{ to: payload.to || 'deadbeef', project_id: payload.project_id || 'proj-1', status: 404, detail: 'unpaired_peer', latency_ms: 0 }] } },
      }),
      applyPendingUpdate: async () => {
        daemonApplyCalls += 1;
        mock.state.versionInfo.update_coordinator.pending_update = null;
        return { ok: true, status: 200, data: { applied: true } };
      },
    },
    applyPluginUpdate: (opts) => {
      updateCalls.push(opts);
      return {
        ok: true,
        mode: opts.mode,
        dry_run: Boolean(opts.dryRun),
        target_dir: '/tmp/peerpact',
        files_updated: ['sidecars/peer_ui/app.js'],
        files_unchanged: [],
        files_removed: [],
        total_files: 1,
        restart_required: true,
      };
    },
    scheduleExit: () => {},
  });

  const wrappedHandler = {
    async dispatch(req) {
      if (req.method === 'POST' && req.url === '/api/actions/hot-reload') {
        hotReloadBody = req.body ? JSON.parse(req.body) : {};
      }
      return baseHandler.dispatch(req);
    },
  };

  const server = await startPeerUiServer(wrappedHandler);
  let frontend;
  try {
    frontend = await evalPeerUiFrontend(`http://127.0.0.1:${server.port}`);
    const doc = frontend.document;

    await frontend.click('#tabbtn-updates');
    await frontend.waitForUi(() => doc.getElementById('ver-source')?.textContent === 'offline');
    assert.equal(doc.getElementById('ver-current').textContent, '0.1.0');
    assert.equal(doc.getElementById('ver-latest').textContent, '---');
    assert.equal(doc.getElementById('ver-quick-update-btn').classList.contains('hidden'), true);

    assert.equal(doc.getElementById('hot-reload-pill').classList.contains('hidden'), false);
    assert.equal(doc.getElementById('daemon-update-apply-btn').classList.contains('hidden'), false);
    await frontend.click('#daemon-update-apply-btn');
    assert.equal(daemonApplyCalls, 1);
    assert.deepEqual(hotReloadBody, { apply_daemon_update: true });

    mock.state.versionInfo = { ...mock.state.versionInfo, latest_version: '0.2.0', has_update: true, offline: false, source: 'github-main', error: null };
    await frontend.click('#ver-check-btn');
    await frontend.waitForUi(() => !doc.getElementById('ver-quick-update-btn').classList.contains('hidden'));
    assert.equal(doc.getElementById('ver-latest').textContent, '0.2.0');
    assert.equal(doc.getElementById('ver-source').textContent, 'github-main');
    await frontend.click('#ver-quick-update-btn');
    await frontend.waitForUi(() => Boolean(doc.getElementById('update-hot-reload-btn')));
    assert.equal(updateCalls.at(-1)?.mode, 'incremental');

    await frontend.click('#tabbtn-peers');
    assert.ok(probeStatusProjects.includes('proj-1'));
    frontend.setValue('#probe-peer', '');
    await frontend.click('#probe-btn');
    await frontend.waitForUi(() => doc.getElementById('probe-table-body').textContent.includes('404'));
    await frontend.click('#refresh-btn');
    await frontend.flush();
    assert.match(doc.getElementById('probe-table-body').textContent, /404/);
    assert.match(doc.getElementById('probe-table-body').textContent, /deadbeef/);

    frontend.setValue('#project-filter', 'proj-2');
    await frontend.waitForUi(() => probeStatusProjects.at(-1) === 'proj-2');
    await frontend.flush();
    assert.doesNotMatch(doc.getElementById('probe-table-body').textContent, /deadbeef|404/);

    await frontend.click('#lang-vi-btn');
    assert.match(doc.getElementById('stats-quota-meta').textContent, /Chưa có máy đo/);
    assert.match(doc.getElementById('session-fork-card').textContent, /Chưa hỗ trợ thực thi từ xa \(501\)/);
    assert.deepEqual(frontend.getErrors(), []);
  } finally {
    frontend?.dispose();
    await server.close();
    await mock.close();
  }
});


test('handler installed-copy remote update uses real transactional updater with health proof and rollback', async (t) => {
  const root = mkdtempSync(join(tmpdir(), 'peerpact-handler-tx-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const pluginDir = join(root, 'home', '.gemini', 'config', 'plugins', 'peerpact');
  const binaryPath = join(root, 'home', 'bin', 'peerpact-node.exe');
  const releaseStateFile = join(root, 'home', 'bin', 'release-state.json');
  const stateDir = join(root, 'home', 'bin', '.peerpact-tx');
  mkdirSync(join(root, 'home', 'bin'), { recursive: true });
  writeFileSync(binaryPath, 'old remote binary\n');

  const { spawnSync } = await import('node:child_process');
  const { fileURLToPath } = await import('node:url');
  const pluginSource = fileURLToPath(new URL('..', import.meta.url));
  const refreshed = spawnSync(process.execPath, [join(pluginSource, 'scripts', 'install-antigravity.mjs'), '--apply', '--mode', 'copy', '--target', pluginDir], {
    encoding: 'utf8',
    env: { ...process.env, HOME: join(root, 'home'), USERPROFILE: join(root, 'home') },
  });
  assert.equal(refreshed.status, 0, refreshed.stdout + refreshed.stderr);
  const { createPeerUiHandler: createInstalledPeerUiHandler } = await import(pathToFileURL(join(pluginDir, 'sidecars', 'peer_ui', 'lib', 'handler.mjs')).href);
  const manifestBefore = readFileSync(join(pluginDir, 'plugin.json'), 'utf8');
  const { writeFileAtomic } = await import('./lib/atomic-write.mjs');
  const { createHash } = await import('node:crypto');
  const { readdirSync: readDir, statSync } = await import('node:fs');

  const corruptMarkerFile = () => {
    const markerPath = join(pluginDir, '.peerpact-install.json');
    const marker = JSON.parse(readFileSync(markerPath, 'utf8'));
    marker.files['sidecars/peer_ui/lib/handler.mjs'] = '0'.repeat(64);
    writeFileAtomic(markerPath, `${JSON.stringify(marker, null, 2)}\n`, { encoding: 'utf8' });
  };

  const commit = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678';
  const repo = 'SUGirlBae/PeerPact';

  const pluginEntries = {};
  const collect = (dir, rel = '') => {
    for (const name of readDir(dir).sort()) {
      const full = join(dir, name);
      const entryRel = rel ? `${rel}/${name}` : name;
      if (name === '.peerpact-install.json') continue;
      if (statSync(full).isDirectory()) collect(full, entryRel);
      else pluginEntries[`plugin/${entryRel}`] = readFileSync(full, 'utf8');
    }
  };
  collect(pluginSource);

  let failNextHealthChecks = 0;
  let corruptInstalledTree = false;
  let testNodeClient = {
    hasValidToken: () => true,
    fetchDeck: async () => {
      if (failNextHealthChecks > 0) {
        failNextHealthChecks -= 1;
        return { status: 503, ok: false, body: { ok: false, error: 'unhealthy' } };
      }
      return { status: 200, ok: true, body: { ok: true, data: { tasks: [] } } };
    },
  };
  const seedValidLkg = (runtimeSource, binaryContent) => {
    writeFileSync(join(pluginDir, 'scripts', 'runtime.mjs'), runtimeSource);
    writeFileSync(binaryPath, binaryContent);
    const markerPath = join(pluginDir, '.peerpact-install.json');
    const marker = JSON.parse(readFileSync(markerPath, 'utf8'));
    marker.files['scripts/runtime.mjs'] = createHash('sha256').update(runtimeSource).digest('hex');
    writeFileAtomic(markerPath, `${JSON.stringify(marker, null, 2)}\n`, { encoding: 'utf8' });
  };
  const handler = createInstalledPeerUiHandler({
    nodeClient: testNodeClient,
    applyPluginUpdate: (opts) => {
      if (!opts.sourceDir) throw new Error('Running from an installed plugin copy without a distinct source directory.');
      for (const [rel, content] of Object.entries(pluginEntries)) {
        const dest = join(pluginDir, rel.replace(/^plugin\//, ''));
        mkdirSync(join(dest, '..'), { recursive: true });
        writeFileSync(dest, content);
      }
      const record = JSON.parse(readFileSync(join(pluginDir, '.peerpact-install.json'), 'utf8'));
      for (const [rel, content] of Object.entries(pluginEntries)) {
        const relClean = rel.replace(/^plugin\//, '');
        record.files[relClean] = createHash('sha256').update(content).digest('hex');
      }
      writeFileSync(join(pluginDir, '.peerpact-install.json'), `${JSON.stringify(record, null, 2)}\n`);
      return { ok: true, mode: opts.mode, dry_run: false, files_updated: Object.keys(pluginEntries), files_unchanged: [], files_removed: [], total_files: Object.keys(pluginEntries).length, restart_required: true };
    },
    env: { HOME: join(root, 'home'), USERPROFILE: join(root, 'home') },
    releaseStateDir: stateDir,
    binaryPaths: [binaryPath],
    allowedPluginRoots: [join(root, 'home', '.gemini', 'config', 'plugins')],
    allowedBinaryRoots: [join(root, 'home', 'bin')],
    applyRemotePluginUpdate: async (opts) => {
      const { executeClusterTransaction } = await import('./lib/cluster-transaction.mjs');
      const result = await executeClusterTransaction({
        stateDir: opts.stateDir,
        pluginDir: opts.targetDir,
        binaryPaths: opts.binaryPaths,
        releaseStateFile,
        allowedPluginRoots: opts.allowedPluginRoots,
        allowedBinaryRoots: opts.allowedBinaryRoots,
        release: { tag: 'v2.0.0', version: '2.0.0', commit, digest: 'a'.repeat(64) },
        applyBinary: async () => { writeFileSync(binaryPath, 'new binary\n'); },
        applyPlugin: async () => {
          for (const [rel, content] of Object.entries(pluginEntries)) {
            const dest = join(pluginDir, rel.replace(/^plugin\//, ''));
            mkdirSync(join(dest, '..'), { recursive: true });
            writeFileSync(dest, content);
          }
          const record = JSON.parse(readFileSync(join(pluginDir, '.peerpact-install.json'), 'utf8'));
          for (const [rel, content] of Object.entries(pluginEntries)) {
            record.files[rel.replace(/^plugin\//, '')] = createHash('sha256').update(content).digest('hex');
          }
          writeFileAtomic(join(pluginDir, '.peerpact-install.json'), `${JSON.stringify(record, null, 2)}\n`, { encoding: 'utf8' });
          if (corruptInstalledTree) corruptMarkerFile();
        },
        verifyHealth: opts.verifyHealth,
      });
      return { ...result, version: 'v2.0.0', sourceKind: 'github', update: { ok: true } };
    },
  });

  const reply = await handler.handleApi('POST', '/api/actions/update-apply', { mode: 'incremental', dry_run: false });
  assert.equal(reply.status, 200, JSON.stringify(reply.body));
  assert.equal(reply.body.ok, true);
  assert.equal(reply.body.data.remote_version, 'v2.0.0');
  assert.equal(readFileSync(join(pluginDir, 'plugin.json'), 'utf8'), manifestBefore);
  assert.equal(readFileSync(join(pluginDir, 'hooks.json'), 'utf8'), pluginEntries['plugin/hooks.json']);
  const journal = JSON.parse(readFileSync(join(stateDir, 'transaction.json'), 'utf8'));
  assert.equal(journal.phase, 'ready');
  assert.equal(journal.snapshotManifest.entries.length > 0, true);
  const state = JSON.parse(readFileSync(releaseStateFile, 'utf8'));
  assert.equal(state.installedVersion, '2.0.0');
  assert.equal(state.lastKnownGood.channel, 'stable');
  assert.equal(readFileSync(join(pluginDir, 'plugin.json'), 'utf8'), manifestBefore);

  // Health failure case: seed valid LKG (runtime.mjs + binary marker with correct hashes in .peerpact-install.json)
  // Make post-apply fetchDeck return 503, but rollback verification healthy (REAL createDefaultHealthVerifier)
  const runtime2 = 'export const LKG = "lkg-2";\n';
  const binary2 = 'lkg binary 2\n';
  seedValidLkg(runtime2, binary2);
  failNextHealthChecks = 1;
  corruptInstalledTree = false;

  const failed = await handler.handleApi('POST', '/api/actions/update-apply', { mode: 'incremental', dry_run: false });
  assert.equal(failed.status, 502);
  const failedJournal = JSON.parse(readFileSync(join(stateDir, 'transaction.json'), 'utf8'));
  assert.equal(failedJournal.phase, 'rolled_back');
  assert.equal(readFileSync(join(pluginDir, 'scripts', 'runtime.mjs'), 'utf8'), runtime2);
  assert.equal(readFileSync(binaryPath, 'utf8'), binary2);
  assert.equal(readFileSync(join(pluginDir, 'plugin.json'), 'utf8'), manifestBefore);
  const markerPath = join(pluginDir, '.peerpact-install.json');
  const restoredMarker = JSON.parse(readFileSync(markerPath, 'utf8'));
  assert.equal(restoredMarker.files['scripts/runtime.mjs'], createHash('sha256').update(runtime2).digest('hex'));

  // Corrupted marker apply case: seed valid LKG similarly, assert strict rolled_back
  // and restored binary/runtime/plugin.json/install marker integrity
  const runtime3 = 'export const LKG = "lkg-3";\n';
  const binary3 = 'lkg binary 3\n';
  seedValidLkg(runtime3, binary3);
  failNextHealthChecks = 0;
  corruptInstalledTree = true;

  const drifted = await handler.handleApi('POST', '/api/actions/update-apply', { mode: 'incremental', dry_run: false });
  assert.equal(drifted.status, 502);
  assert.match(JSON.stringify(drifted.body), /missing or drifted|drifted/i);
  const driftedJournal = JSON.parse(readFileSync(join(stateDir, 'transaction.json'), 'utf8'));
  assert.equal(driftedJournal.phase, 'rolled_back');
  assert.equal(readFileSync(join(pluginDir, 'scripts', 'runtime.mjs'), 'utf8'), runtime3);
  assert.equal(readFileSync(binaryPath, 'utf8'), binary3);
  assert.equal(readFileSync(join(pluginDir, 'plugin.json'), 'utf8'), manifestBefore);
  const restoredMarker2 = JSON.parse(readFileSync(markerPath, 'utf8'));
  assert.equal(restoredMarker2.files['scripts/runtime.mjs'], createHash('sha256').update(runtime3).digest('hex'));
  assert.equal(
    restoredMarker2.files['sidecars/peer_ui/lib/handler.mjs'],
    createHash('sha256').update(readFileSync(join(pluginDir, 'sidecars', 'peer_ui', 'lib', 'handler.mjs'))).digest('hex'),
  );
});

test('handler installed-copy update fails closed when no health verifier is available', async (t) => {
  const root = mkdtempSync(join(tmpdir(), 'peerpact-handler-no-health-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const pluginDir = join(root, 'home', 'plugins', 'peerpact');
  mkdirSync(pluginDir, { recursive: true });
  writeFileSync(join(pluginDir, 'plugin.json'), JSON.stringify({
    name: 'PeerPact', author: 'fixture', homepage: 'https://example.test', repository: 'https://example.test',
  }));
  const handler = createPeerUiHandler({
    nodeClient: { hasValidToken: () => true },
    applyPluginUpdate: (opts) => {
      if (!opts.sourceDir) throw new Error('Running from an installed plugin copy without a distinct source directory.');
      return { ok: true };
    },
    env: { HOME: join(root, 'home'), USERPROFILE: join(root, 'home') },
    releaseStateDir: join(root, 'state'),
    applyRemotePluginUpdate: async (opts) => {
      const { executeClusterTransaction } = await import('./lib/cluster-transaction.mjs');
      const result = await executeClusterTransaction({
        stateDir: opts.stateDir,
        pluginDir,
        binaryPaths: [],
        release: { tag: 'v2.0.0', version: '2.0.0', commit: 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678', digest: 'a'.repeat(64) },
        verifyHealth: undefined,
      });
    },
  });
  const reply = await handler.handleApi('POST', '/api/actions/update-apply', { mode: 'incremental', dry_run: false });
  assert.equal(reply.status, 502);
  assert.match(JSON.stringify(reply.body), /missing_health_verifier|health/i);
});

test('embedded Board receives project events without Refresh and binds drafts/recipients to selected project', async () => {
  const mock = await startMockNode();
  const base = createNodeClient({ port: mock.port, token: SECRET_TOKEN });
  let posted = [], waits = [], deckCalls = 0, lastDeckDelay = null;
  const events = [];
  const client = {
    ...base,
    fetchDeck: async project => {
      deckCalls++;
      const reply = await base.fetchDeck(project);
      const data = reply.body.data;
      data.project_id = project || 'proj-1';
      data.event_head_seq = events.length;
      data.projection_epoch = 1;
      data.origin_device_fp = 'aa11bb22';
      if (lastDeckDelay && project === lastDeckDelay.project) {
        const delay = lastDeckDelay; lastDeckDelay = null;
        await delay.ready;
      }
      return reply;
    },
    fetchEventsNext: async ({ since, project_id }) => {
      waits.push({since, project_id});
      await new Promise(resolve => setTimeout(resolve, 80));
      const event = events.find(e => e.ui_event_seq > since && (!project_id || e.project_id === project_id)) || null;
      return {status:200, ok:true, body:{ok:true, event, projection_epoch:1, origin_device_fp:'aa11bb22'}};
    },
    postBoard: async payload => { posted.push(payload); return base.postBoard(payload); },
    createUiEventsTicket: async () => { throw new Error('embedded must not request viewer-loopback WebSocket'); },
  };
  const server = await startPeerUiServer(createPeerUiHandler({nodeClient:client}));
  let frontend;
  try {
    frontend = await evalPeerUiFrontend(`http://127.0.0.1:${server.port}`);
    const doc = frontend.document;
    await frontend.click('#tabbtn-board');
    frontend.setValue('#board-text','choose before sending');
    await frontend.submit('#board-form');
    assert.equal(posted.length,0);
    assert.match(doc.getElementById('toast').textContent,/Select a project/);
    frontend.setValue('#project-filter','#13 · peerpact-observe-1223:general');
    await frontend.flush();
    frontend.setValue('#board-text','bad pasted badge');
    await frontend.submit('#board-form');
    assert.equal(posted.length,0);
    assert.match(doc.getElementById('toast').textContent,/existing Project ID/);
    assert.ok(Array.from(doc.getElementById('project-filter-options').children).some(o=>o.value==='peerpact-observe-1223'));
    assert.ok(!Array.from(doc.getElementById('project-filter-options').children).some(o=>o.value.startsWith('#13')));
    assert.ok(Array.from(doc.getElementById('project-filter-options').children).some(o=>o.value==='legit: space'));
    frontend.setValue('#project-filter','unknown-project');
    await frontend.flush();
    frontend.setValue('#board-text','unknown');
    await frontend.submit('#board-form');
    assert.equal(posted.length,0);
    frontend.setValue('#project-filter','peerpact-observe-1223');
    await frontend.flush();
    frontend.setValue('#board-text','correct project');
    await frontend.submit('#board-form');
    assert.equal(posted.at(-1).project_id,'peerpact-observe-1223');

    frontend.setValue('#project-filter','proj-2');
    await frontend.waitForUi(() => doc.getElementById('board-project').value === 'proj-2' && waits.some(w=>w.project_id==='proj-2'));
    assert.equal(doc.getElementById('board-project').getAttribute('readonly'), '');
    frontend.setValue('#board-text','draft-two');
    frontend.setValue('#board-to','peer-two');
    const before = deckCalls;
    const remote = {msg_id:'incoming-two',seq:42,project_id:'proj-2',channel:'general',author_fp:'peer-two',text:'remote live marker <img src=x>'};
    mock.state.boardPosts.push(remote,remote,{...remote,msg_id:'distinct-two',text:'distinct same seq'},{...remote,msg_id:'wrong-project',project_id:'proj-1',text:'must not leak'});
    events.push({ui_event_seq:1,project_id:'proj-2',origin_device_fp:'aa11bb22',panel:'board',kind:'event.board'});
    await frontend.waitForUi(() => doc.getElementById('board-list').textContent.includes('remote live marker'), {timeoutMs:4000});
    assert.ok(deckCalls > before);
    assert.equal(doc.getElementById('count-board').textContent,'2');
    assert.equal(doc.querySelectorAll('img').length,0);
    assert.ok(doc.getElementById('board-msg-42'));
    assert.ok(doc.getElementById('board-msg-42-1'));
    assert.doesNotMatch(doc.getElementById('board-list').textContent,/must not leak/);
    assert.equal(doc.getElementById('board-text').value,'draft-two');
    assert.equal(doc.getElementById('board-to').value,'peer-two');
    const originalCard = doc.getElementById('board-msg-42');
    const unchangedBefore = deckCalls;
    events.push({ui_event_seq:2,project_id:'proj-2',origin_device_fp:'aa11bb22',panel:'board',kind:'event.board'});
    await frontend.waitForUi(() => deckCalls > unchangedBefore);
    await frontend.flush();
    assert.equal(doc.getElementById('board-msg-42'),originalCard);
    // A -> B -> A: old A snapshot is captured before switching away and back.
    let release;
    lastDeckDelay = {project:'proj-2',ready:new Promise(r=>{release=r})};
    events.push({ui_event_seq:3,project_id:'proj-2',origin_device_fp:'aa11bb22',panel:'board',kind:'event.board'});
    await frontend.waitForUi(() => lastDeckDelay === null);
    frontend.setValue('#project-filter','proj-1');
    frontend.setValue('#project-filter','proj-2');
    assert.equal(doc.getElementById('board-text').value,'draft-two');
    assert.equal(doc.getElementById('board-to').value,'peer-two');
    assert.doesNotMatch(doc.getElementById('board-list').textContent,/remote live marker/);
    mock.state.boardPosts.push({...remote,msg_id:'new-generation',seq:43,text:'new generation marker'});
    release();
    await frontend.waitForUi(() => doc.getElementById('board-list').textContent.includes('new generation marker'), {timeoutMs:4000});
    assert.match(doc.getElementById('board-list').textContent,/remote live marker/);
    await frontend.submit('#board-form');
    assert.equal(posted.at(-1).project_id,'proj-2');
    assert.equal(posted.at(-1).to,'peer-two');
    frontend.setValue('#board-text','broadcast here');
    frontend.setValue('#board-to','');
    await frontend.submit('#board-form');
    assert.equal(posted.at(-1).project_id,'proj-2');
    assert.equal(Object.hasOwn(posted.at(-1),'to'),false);
    assert.deepEqual(frontend.getErrors(),[]);
  } finally {
    frontend?.dispose(); await server.close(); await mock.close();
  }
});

test('two manual v2 UI panels exchange exact signed wrappers via typed auth routes; explicit project, role and unverified online state',async()=>{
  const a=await startMockNode(), b=await startMockNode();
  const identity=(fp,ch)=>({schema:1,format_version:'peerpact-peer-auth-v1',project_id:'team-lab',fingerprint:fp,signing_key:ch.repeat(64),static_key:'3'.repeat(64),display_name:'<img src=x>',os_arch:'linux-x86_64',auth_epoch_salt:'4'.repeat(32),expires_at_ms:Date.now()+300000,signature:'5'.repeat(128)});
  a.state.boundIdentity=identity('aa11bb22','1');b.state.boundIdentity=identity('ee33ff44','2');
  const aClient=createNodeClient({port:a.port,token:SECRET_TOKEN}),bClient=createNodeClient({port:b.port,token:SECRET_TOKEN});
  const as=await startPeerUiServer(createPeerUiHandler({nodeClient:aClient})),bs=await startPeerUiServer(createPeerUiHandler({nodeClient:bClient}));
  let af,bf;
  try {
    af=await evalPeerUiFrontend(`http://127.0.0.1:${as.port}`);bf=await evalPeerUiFrontend(`http://127.0.0.1:${bs.port}`);
    await af.click('#tabbtn-connect');await bf.click('#tabbtn-connect');
    for(const f of [af,bf]) {
      assert.equal(f.getById('bound-auth-controls').classList.contains('hidden'),false);
      f.setValue('#bound-project','team-lab');f.setValue('#bound-relay','https://relay.example.test');
    }
    await af.submit('#bound-open-form');
    const opening=af.getById('bound-auth-output').value;
    assert.equal(JSON.parse(opening).format,'peerpact-bound-opening-v2');
    assert.match(af.getById('bound-auth-result').textContent,/no remote peer is pinned/);
    assert.equal(a.state.mutations.filter(m=>m.tool==='bound_export').length,1);
    assert.equal(Object.hasOwn(a.state.mutations.find(m=>m.tool==='bound_export').body,'role'),false);
    bf.setValue('#bound-opening-input',opening);
    assert.match(bf.getById('bound-opening-preview').textContent,new RegExp('1'.repeat(64)));
    assert.equal(bf.querySelectorAll('img').length,0);
    await bf.submit('#bound-reply-form');
    assert.equal(b.state.mutations.filter(m=>m.tool==='bound_export').length,0);
    bf.setValue('#bound-project','other-project');
    bf.setValue('#bound-opening-input',opening);
    bf.getById('bound-opening-confirm').checked=true;
    await bf.submit('#bound-reply-form');
    assert.equal(b.state.mutations.filter(m=>m.tool==='bound_export').length,0);
    assert.match(bf.getById('bound-auth-result').textContent,/different-project/);
    bf.setValue('#bound-project','team-lab');bf.setValue('#bound-opening-input',opening);
    bf.setValue('#bound-reply-role','collaborator');
    assert.equal(bf.getById('bound-opening-confirm').checked,false);
    bf.getById('bound-opening-confirm').checked=true;
    await bf.submit('#bound-reply-form');
    const reply=bf.getById('bound-auth-output').value;
    assert.equal(JSON.parse(reply).format,'peerpact-bound-reply-v2');
    assert.equal(b.state.boundPinned,true);
    const reqB=b.state.mutations.find(m=>m.tool==='bound_export').body;
    assert.equal(reqB.bound_opening,opening);assert.equal(reqB.role,'collaborator');
    assert.equal(reqB.project_id,'team-lab');assert.equal(Object.hasOwn(reqB,'accept_pair'),false);
    assert.match(bf.getById('bound-auth-result').textContent,/must import it.*Online not verified/);
    af.setValue('#bound-reply-input',reply);
    assert.match(af.getById('bound-reply-preview').textContent,new RegExp('2'.repeat(64)));
    assert.equal(af.getById('bound-import-role').value,'observer');
    await af.submit('#bound-import-form');assert.equal(a.state.boundConsumed,undefined);
    af.getById('bound-reply-confirm').checked=true;await af.submit('#bound-import-form');
    const reqA=a.state.mutations.find(m=>m.tool==='bound_import').body;
    assert.equal(reqA.content,reply);assert.equal(reqA.role,'observer');assert.equal(reqA.project_id,'team-lab');
    assert.deepEqual(Object.keys(reqA).sort(),['bound_mode','content','project_id','role']);
    assert.match(af.getById('bound-auth-result').textContent,/session established and pinned.*Online delivery not verified/);
    af.getById('bound-reply-confirm').checked=true;await af.submit('#bound-import-form');
    assert.match(af.getById('bound-auth-result').textContent,/session established and pinned/);
    af.setValue('#bound-import-role','owner');
    assert.equal(af.getById('bound-reply-confirm').checked,false);
    af.getById('bound-reply-confirm').checked=true;await af.submit('#bound-import-form');
    assert.match(af.getById('bound-auth-result').textContent,/Pairing refused/);
    assert.doesNotMatch(af.getById('bound-auth-result').textContent,/raw-private-looking-value/);
    af.setValue('#auth-import-input',reply);await af.submit('#auth-import-form');
    assert.equal(a.state.importedCards.length,0);
    assert.match(af.getById('toast').textContent,/v2 pairing panel/);
    const count=a.state.mutations.length;
    const invalid=await aClient.authExport({format:'json',project_id:'team-lab',bound_mode:'open',ttl_secs:601});
    assert.equal(invalid.status,400);
    const mixed=await aClient.authImport({bound_mode:'reply',project_id:'team-lab',content:reply,role:'observer',accept_pair:true});
    assert.equal(mixed.status,400);
    const noRole=await aClient.authImport({bound_mode:'reply',project_id:'team-lab',content:reply});
    assert.equal(noRole.status,400);assert.equal(a.state.mutations.length,count);
    assert.deepEqual(af.getErrors(),[]);assert.deepEqual(bf.getErrors(),[]);
  }finally {af?.dispose();bf?.dispose();await as.close();await bs.close();await a.close();await b.close();}
});
