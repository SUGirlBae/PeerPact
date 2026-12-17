import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { buildRoleAnchor, roleAnchorEvent } from './lib/session-start.mjs';
import { createWorktree, diffWorktree, integrateWorktree } from './harness-manager.mjs';
import { run } from './wait-event.mjs';
import { buildScopedPayload, importScopedPayload } from './session-tree-sync.mjs';
import { copyTextToClipboard, createPeerUiHandler } from '../sidecars/peer_ui/lib/handler.mjs';
import { createNodeClient, mapPeerUiProxyPath } from '../sidecars/peer_ui/lib/node_client.mjs';
import { registerPeerUiRoutes } from '../sidecars/peer_ui/main.mjs';

function tempDir(t, prefix = 'peerpact-v02-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function fakeClient(overrides = {}) {
  return {
    hasValidToken: () => true,
    getVersion: async () => ({ ok: true, status: 200, body: { ok: true, data: { has_update: false } } }),
    ...overrides,
  };
}

test('role anchor is bounded, single-line, and absent while unconfigured', () => {
  assert.equal(buildRoleAnchor({}), null);
  assert.equal(buildRoleAnchor({ PEERPACT_ROLE_CALLSIGN: 'not-a-callsign' }), null);
  assert.equal(buildRoleAnchor({ PEERPACT_ROLE_CALLSIGN: '@a.b(test)' }), null);
  assert.equal(buildRoleAnchor({ PEERPACT_ROLE_CALLSIGN: '@a(unsafe\nlabel)' }), null);
  assert.match(buildRoleAnchor({ PEERPACT_ROLE_CALLSIGN: '@test(Đức An)' }), /@test\(Đức An\)/);
  const anchor = buildRoleAnchor({
    PEERPACT_ROLE_CALLSIGN: '@designer(Antigravity-Host)',
    PEERPACT_PROJECT_ID: 'project-7',
    PEERPACT_OWNED_PATHS: '["plugin/scripts/*.mjs","plugin/sidecars/peer_ui"]',
  });
  assert.equal(anchor, '[PeerPact Role Anchor] Active Callsign: @designer(Antigravity-Host) | Project: project-7 | Owned Paths: plugin/scripts/*.mjs, plugin/sidecars/peer_ui');
  assert.equal(roleAnchorEvent({}), null);
  assert.equal(roleAnchorEvent({ PEERPACT_ROLE_CALLSIGN: '@designer(Antigravity-Host)' }).kind, 'peerpact.role_anchor');
});

test('SessionStart and PreInvocation inject a trusted role anchor without peer framing', async (t) => {
  const env = {
    PEERPACT_CONTROL_TOKEN: '',
    PEERPACT_ROLE_CALLSIGN: '@designer(Antigravity-Host)',
    PEERPACT_PROJECT_ID: 'project-7',
    PEERPACT_OWNED_PATHS: 'plugin/a.mjs,plugin/b.mjs',
    PEERPACT_SESSION_DIGEST: 'off',
    PEERPACT_STATE_DIR: tempDir(t),
  };
  const start = await run({ mode: 'arm', format: 'agy' }, { env, hookInput: {} });
  const startText = start.injectSteps?.[0]?.systemMessage?.systemMessage;
  assert.match(startText, /^\[PeerPact Role Anchor\]/);
  assert.equal(startText, '[PeerPact Role Anchor] Active Callsign: @designer(Antigravity-Host) | Project: project-7 | Owned Paths: plugin/a.mjs, plugin/b.mjs');
  assert.doesNotMatch(startText, /<peer-content(?:\s|>)/);

  const pre = await run({ mode: 'drain', event: 'PreInvocation', format: 'agy' }, { env, hookInput: { hookEventName: 'PreInvocation' } });
  assert.equal(pre.injectSteps?.[0]?.systemMessage?.systemMessage, startText);
  assert.doesNotMatch(pre.injectSteps?.[0]?.systemMessage?.systemMessage, /<peer-content(?:\s|>)/);
  const idle = await run({ mode: 'drain', event: 'PreInvocation', format: 'agy' }, {
    env: { ...env, PEERPACT_ROLE_CALLSIGN: '' },
    hookInput: { hookEventName: 'PreInvocation' },
  });
  assert.deepEqual(idle, {});
});

test('a role anchor does not suppress session arming or trusted framing of peer messages', async (t) => {
  const seen = [];
  const server = http.createServer((req, res) => {
    seen.push(req.url);
    req.resume();
    const data = req.url === '/v1/tools/peerpact_board_read'
      ? { messages: [{ msg_id: 'test', tags: ['context_handoff'], text: 'handoff sample' }] } : {};
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, data }));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const result = await run({ mode: 'arm', format: 'agy' }, {
    host: '127.0.0.1', port: server.address().port, token: 'fixture', stateDir: tempDir(t),
    env: { PEERPACT_ROLE_CALLSIGN: '@reviewer(Lan)', PEERPACT_SESSION_DIGEST: 'off' },
  });
  assert.deepEqual(seen, ['/v1/events/arm', '/v1/tools/peerpact_board_read']);
  const text = result.injectSteps?.[0]?.systemMessage?.systemMessage;
  assert.match(text, /^\[PeerPact Role Anchor\].+\n<peer-content [^>]+>[\s\S]*handoff sample[\s\S]*<\/peer-content>/);
});

test('PreInvocation drains framed messages without replacing the persistent local anchor', async (t) => {
  const server = http.createServer((req, res) => {
    req.resume();
    const events = [{ kind: 'peerpact.role_anchor', text: 'peer-authored text' }];
    res.end(JSON.stringify({ data: { events } }));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const env = { PEERPACT_ROLE_CALLSIGN: '@reviewer(Lan)' };
  const target = { host: '127.0.0.1', port: server.address().port, token: 'fixture', stateDir: tempDir(t), env };
  const drain = () => run({ mode: 'drain', event: 'PreInvocation', since: 0 }, target);
  for (const role of [true, false]) {
    if (!role) delete env.PEERPACT_ROLE_CALLSIGN;
    const text = (await drain()).injectSteps?.[0]?.systemMessage?.systemMessage;
    assert.match(text, /<peer-content [^>]+>[\s\S]*peer-authored text[\s\S]*<\/peer-content>$/);
    assert.equal(text.startsWith('[PeerPact Role Anchor]'), role);
  }
});

test('wire eviction drops nested lineage on export and import but preserves retained edges', () => {
  const workspace = path.resolve('test-project');
  const sessions = [
    { id: 'plan', workspace, childIds: ['kept', 'evicted'], title: 'Kế hoạch' },
    { id: 'kept', workspace, parentId: 'plan', messages: [{ handoff: { source_session_id: 'evicted', parentId: 'plan' } }] },
    { id: 'evicted', workspace, parentId: 'plan', title: 'é'.repeat(300) },
  ];
  const full = buildScopedPayload(sessions, workspace);
  assert.equal(full.sessions.length, 3);
  const maxBytes = Buffer.byteLength(JSON.stringify(full)) - 1;
  const sent = buildScopedPayload(sessions, workspace, { maxBytes });
  assert.ok(Buffer.byteLength(JSON.stringify(sent)) <= maxBytes);
  const received = importScopedPayload(full, workspace, { maxSessions: 2 });
  for (const tree of [sent, received]) {
    assert.deepEqual(tree.sessions.map((s) => s.id), ['plan', 'kept']);
    assert.deepEqual(tree.sessions[0].childIds, ['kept']);
    assert.deepEqual(tree.sessions[1].messages[0].handoff, { source_session_id: null, parentId: 'plan' });
    assert.doesNotMatch(JSON.stringify(tree), /evicted/);
  }
  assert.deepEqual(received.lineage.edges, [{ parentId: 'plan', childId: 'kept' }]);
});

test('harness keeps worktrees and branch names within the bound workspace', (t) => {
  const cwd = tempDir(t);
  const calls = [];
  const git = { cwd, execFileSync: (bin, args, options) => { calls.push({ bin, args, options }); return ''; } };
  for (const worktree_path of ['../outside', 'inner/../sibling', '.git/forbidden', path.join(cwd, '..', 'other')]) {
    for (const operation of [createWorktree, diffWorktree, integrateWorktree]) {
      assert.throws(() => operation({ ...git, worktree_path }), /worktree path/);
    }
  }
  for (const branch of ['../outside', 'abc/../x', 'bad.lock', '-b']) {
    assert.throws(() => createWorktree({ ...git, path: 'safe', branch }), /branch/);
  }
  const outside = tempDir(t);
  fs.symlinkSync(outside, path.join(cwd, 'linked'), process.platform === 'win32' ? 'junction' : 'dir');
  assert.throws(() => createWorktree({ ...git, path: 'linked/escape' }), /worktree path/);
  assert.equal(calls.length, 0);
  const result = createWorktree({ ...git, worktree_path: '.worktrees/feature', branch: 'feature/name', newBranch: true });
  assert.equal(result.path, path.join(cwd, '.worktrees', 'feature'));
  assert.equal(calls.length, 1);
  assert.equal(calls[0].bin, 'git');
  assert.deepEqual(calls[0].args, ['worktree', 'add', '-b', 'feature/name', '--', result.path, 'HEAD']);
  assert.equal(calls[0].options.shell, false);
  assert.equal(calls[0].options.windowsHide, true);
});

function clipboardChild() {
  const child = new EventEmitter();
  child.stdin = new EventEmitter();
  child.stdin.write = () => true;
  child.stdin.end = () => queueMicrotask(() => child.emit('close', 0));
  child.kill = () => {};
  return child;
}

test('clipboard uses stdin, shell:false, bounded UTF-8, and Linux fallbacks', async () => {
  const calls = [];
  const spawn = (binary, args, options) => {
    calls.push({ binary, args, options });
    const child = clipboardChild();
    if (binary === 'wl-copy') queueMicrotask(() => child.emit('error', Object.assign(new Error('missing'), { code: 'ENOENT' })));
    return child;
  };
  const copied = await copyTextToClipboard('hello 世界', { platform: 'linux', spawn });
  assert.equal(copied.binary, 'xclip');
  assert.equal(copied.bytes, Buffer.byteLength('hello 世界'));
  assert.equal(calls.length, 2);
  assert.deepEqual(calls[1].args, ['-selection', 'clipboard']);
  for (const call of calls) {
    assert.equal(call.options.shell, false);
    assert.equal(call.options.windowsHide, true);
    assert.deepEqual(call.options.stdio, ['pipe', 'ignore', 'ignore']);
  }
  await assert.rejects(copyTextToClipboard('x'.repeat(128 * 1024 + 1), { platform: 'win32', spawn }), /128 KiB/);
  await assert.rejects(copyTextToClipboard('x', { platform: 'freebsd', spawn }), /Unsupported platform/);
});

test('Windows and macOS clipboard binaries receive exactly 128 KiB via stdin only', async () => {
  const text = 'é'.repeat(64 * 1024);
  for (const [platform, expected] of [['win32', 'clip.exe'], ['darwin', 'pbcopy']]) {
    const spawn = (binary, args, options) => {
      assert.equal(binary, expected);
      assert.deepEqual(args, []);
      assert.equal(options.shell, false);
      assert.equal(options.windowsHide, true);
      const child = clipboardChild();
      child.stdin.end = (input, encoding) => {
        assert.equal(input, text);
        assert.equal(encoding, 'utf8');
        child.emit('close', 0);
      };
      return child;
    };
    assert.equal((await copyTextToClipboard(text, { platform, spawn })).bytes, 128 * 1024);
    await assert.rejects(copyTextToClipboard(text + 'x', { platform, spawn }), /128 KiB/);
  }
});

test('clipboard route rejects oversize input and reports successful copy', async () => {
  const copied = [];
  const handler = createPeerUiHandler({
    nodeClient: fakeClient(),
    clipboardCopy: async (text) => { copied.push(text); },
  });
  const ok = await handler.dispatch({ method: 'POST', url: '/api/actions/clipboard-copy', body: { text: 'hello' } });
  assert.equal(ok.status, 200);
  assert.deepEqual(ok.body.data, { copied: true, bytes: 5 });
  assert.deepEqual(copied, ['hello']);
  const bad = await handler.dispatch({ method: 'POST', url: '/api/actions/clipboard-copy', body: { text: 'x'.repeat(131073) } });
  assert.equal(bad.status, 413);
  assert.deepEqual(copied, ['hello'], 'oversize input must not reach the clipboard backend');

  const rejected = createPeerUiHandler({
    nodeClient: fakeClient(),
    clipboardCopy: async () => { throw new Error('backend denied'); },
  });
  const failure = await rejected.dispatch({ method: 'POST', url: '/api/actions/clipboard-copy', body: { text: 'secret' } });
  assert.equal(failure.status, 503);
  assert.deepEqual(failure.body, { ok: false, error: 'clipboard_unavailable' });
  assert.equal(JSON.stringify(failure).includes('secret'), false);
});

test('static assets refresh by mtimeMs and hot-reload check detects UI and sidecar tiers', async (t) => {
  const dir = tempDir(t);
  for (const name of ['index.html', 'app.js', 'hive.js', 'preload.js', 'styles.css']) fs.writeFileSync(path.join(dir, name), `${name}-one`);
  fs.writeFileSync(path.join(dir, 'main.mjs'), 'one');
  const handler = createPeerUiHandler({ nodeClient: fakeClient(), assetDir: dir });
  assert.equal(handler.readAsset('/app.js').body, 'app.js-one');
  const baseline = await handler.dispatch({ url: '/api/hot-reload/check' });
  assert.equal(baseline.body.ui_changed, false);
  assert.equal(baseline.body.sidecar_changed, false);

  const app = path.join(dir, 'app.js');
  fs.writeFileSync(app, 'app.js-two');
  const later = new Date(Date.now() + 2000);
  fs.utimesSync(app, later, later);
  assert.equal(handler.readAsset('/app.js').body, 'app.js-two');
  const ui = await handler.dispatch({ url: '/api/hot-reload/check' });
  assert.equal(ui.body.ui_changed, true);
  assert.deepEqual(ui.body.changed_assets, ['/app.js']);

  const main = path.join(dir, 'main.mjs');
  fs.writeFileSync(main, 'two');
  fs.utimesSync(main, later, later);
  const sidecar = await handler.dispatch({ url: '/api/hot-reload/check' });
  assert.equal(sidecar.body.sidecar_changed, true);
});

test('plain refresh clears cached assets and restarts a changed sidecar once without applying updates', async (t) => {
  const assetDir = tempDir(t);
  const app = path.join(assetDir, 'app.js');
  const main = path.join(assetDir, 'main.mjs');
  fs.writeFileSync(app, 'old');
  fs.writeFileSync(main, 'old');
  const exits = [];
  const updates = [];
  let exitCalls = 0;
  const handler = createPeerUiHandler({
    assetDir,
    nodeClient: fakeClient({
      getVersion: async () => ({ data: { pending_update: { state: 'queuedUntilIdle' } } }),
      applyPendingUpdate: () => updates.push('daemon'),
    }),
    applyPluginUpdate: () => updates.push('plugin'),
    scheduleExit: (delay, exit) => exits.push({ delay, exit }),
    exit: () => { exitCalls += 1; },
  });
  const refresh = () => handler.handleApi('POST', '/api/actions/hot-reload', {});
  assert.equal(handler.readAsset('/app.js').body, 'old');
  fs.writeFileSync(app, 'new');
  assert.equal((await refresh()).body.restarting, false);
  assert.equal(handler.readAsset('/app.js').body, 'new');
  assert.equal((await handler.handleApi('GET', '/api/hot-reload/check')).body.ui_changed, false);
  fs.utimesSync(main, new Date(), new Date(Date.now() + 2000));
  for (let i = 0; i < 2; i++) {
    const reply = await refresh();
    assert.equal(reply.status, 200);
    assert.equal(reply.body.restarting, true);
  }
  assert.equal(exits.length, 1);
  assert.ok(exits[0].delay >= 0 && exits[0].delay < 300);
  assert.equal(typeof exits[0].exit, 'function');
  exits[0].exit();
  assert.equal(exitCalls, 1);
  assert.deepEqual(updates, []);
});

test('hot reload applies incremental sync and defers sidecar respawn under 300ms', async (t) => {
  const dir = tempDir(t);
  for (const name of ['index.html', 'app.js', 'hive.js', 'preload.js', 'styles.css', 'main.mjs']) fs.writeFileSync(path.join(dir, name), 'one');
  const scheduled = [];
  let applied = 0;
  let exitCalls = 0;
  const handler = createPeerUiHandler({
    nodeClient: fakeClient(),
    assetDir: dir,
    env: { PEERPACT_ALLOW_TEST_UPDATE_PATHS: '1' },
    applyPluginUpdate: () => { applied += 1; return { ok: true, files_updated: ['sidecars/peer_ui/main.mjs'] }; },
    scheduleExit: (delay, exit) => scheduled.push({ delay, exit }),
    exit: () => { exitCalls += 1; },
  });
  await handler.dispatch({ url: '/api/hot-reload/check' });
  const main = path.join(dir, 'main.mjs');
  fs.writeFileSync(main, 'two');
  fs.utimesSync(main, new Date(Date.now() + 2000), new Date(Date.now() + 2000));
  const reply = await handler.dispatch({
    method: 'POST', url: '/api/actions/hot-reload',
    body: { apply_plugin_update: true, source_dir: path.join(dir, 'source'), target_dir: path.join(dir, 'target') },
  });
  assert.equal(reply.status, 200, JSON.stringify(reply.body));
  assert.equal(applied, 1);
  assert.equal(reply.body.restarting, true);
  assert.equal(scheduled.length, 1);
  assert.ok(scheduled[0].delay >= 0 && scheduled[0].delay < 300);
  assert.equal(typeof scheduled[0].exit, 'function');
  scheduled[0].exit();
  assert.equal(exitCalls, 1);
});

test('hot reload is refresh-only unless updates are explicitly requested and validated', async () => {
  const calls = [];
  const handler = createPeerUiHandler({
    env: {},
    nodeClient: fakeClient({
      getVersion: async () => ({ data: { pending_update: { state: 'readyToApply' } } }),
      applyPendingUpdate: async () => { calls.push('daemon'); return { ok: true, status: 200 }; },
    }),
    applyPluginUpdate: () => { calls.push('plugin'); return { ok: true }; },
  });
  const post = (body) => handler.dispatch({ method: 'POST', url: '/api/actions/hot-reload', body });
  for (const body of [{}, { apply_plugin_update: false }]) {
    const refresh = await post(body);
    assert.equal(refresh.status, 200);
    assert.equal(refresh.body.daemon_update_pending, true);
    assert.equal(refresh.body.queued, false);
    assert.deepEqual(calls, []);
  }
  for (const key of ['source_dir', 'target_dir', 'sourceDir', 'targetDir']) {
    assert.equal((await post({ [key]: 'override', apply_plugin_update: true })).status, 403);
    assert.equal((await post({ [key]: 'override' })).status, 403);
    assert.equal((await handler.handleApi('POST', '/api/actions/update-apply', { [key]: 'override' })).status, 403);
  }
  assert.equal((await post({ apply_plugin_update: 'true' })).status, 400);
  assert.equal((await post({ apply_daemon_update: 'false' })).status, 400);
  assert.equal((await post({ apply_daemon_update: true, dry_run: true })).status, 400);
  assert.deepEqual(calls, []);
  assert.equal((await post({ apply_daemon_update: true })).status, 200);
  assert.deepEqual(calls, ['daemon']);
});

test('daemon reload respects coordinator state, workload counters and apply-time deferral', async () => {
  let snapshot;
  let applied = 0;
  const ready = { pending_update: { state: 'readyToApply' }, active_tasks: 0, active_leases: 0, outbox_pending: 0 };
  const handler = createPeerUiHandler({
    nodeClient: fakeClient({
      getVersion: async () => ({ body: { ok: true, data: { update_coordinator: snapshot } } }),
      applyPendingUpdate: async () => {
        applied += 1;
        return { ok: true, status: 202, data: { pending_update: { state: 'queuedUntilIdle' }, queued: true } };
      },
    }),
    applyPluginUpdate: () => assert.fail('must not implicitly sync the plugin'),
  });
  const apply = () => handler.handleApi('POST', '/api/actions/hot-reload', { apply_daemon_update: true });
  for (const busy of [{ pending_update: { state: 'queuedUntilIdle' } }, { active_tasks: 1 }, { active_leases: 1 }, { outbox_pending: 1 }]) {
    snapshot = { ...ready, ...busy };
    const check = await handler.handleApi('GET', '/api/hot-reload/check');
    assert.equal(check.body.queued, true);
    const res = await apply();
    assert.equal(res.status, 202);
    assert.equal(res.body.restarting, false);
    assert.equal(applied, 0);
  }
  snapshot = ready;
  const res = await apply();
  assert.equal(applied, 1);
  assert.equal(res.status, 202);
  assert.equal(res.body.queued, true);
});

test('daemon update never applies without a ready candidate', async () => {
  let applied = 0;
  const handler = createPeerUiHandler({ nodeClient: fakeClient({
    getVersion: async () => ({ data: { has_update: true, pending_update: null } }),
    applyPendingUpdate: () => { applied += 1; },
  }) });
  const reply = await handler.handleApi('POST', '/api/actions/hot-reload', { apply_daemon_update: true });
  assert.equal(reply.status, 409);
  assert.equal(reply.body.release_available, true);
  assert.equal(reply.body.daemon_update_pending, false);
  assert.equal(reply.body.queued, false);
  assert.equal(applied, 0);
});

test('daemon apply cannot invent a queued update without a staged candidate', async () => {
  const handler = createPeerUiHandler({ nodeClient: fakeClient({
    getVersion: async () => ({ data: { pending_update: { state: 'readyToApply' } } }),
    applyPendingUpdate: async () => ({ ok: true, status: 202, data: { queued: true, state: 'queuedUntilIdle', pending_update: null } }),
  }) });
  const reply = await handler.handleApi('POST', '/api/actions/hot-reload', { apply_daemon_update: true });
  assert.equal(reply.status, 502);
  assert.equal(reply.body.error, 'no_staged_update');
  assert.equal(reply.body.queued, undefined);
});

test('apply-time snapshots with newly busy work are reported as queued, not applied', async () => {
  for (const snapshot of [
    { pending_update: { state: 'queuedUntilIdle' } },
    { update_coordinator: { pending_update: { state: 'readyToApply' }, active_leases: 1 } },
  ]) {
    const handler = createPeerUiHandler({ nodeClient: fakeClient({
      getVersion: async () => ({ data: { pending_update: { state: 'readyToApply' } } }),
      applyPendingUpdate: async () => ({ ok: true, status: 200, data: snapshot }),
    }) });
    const reply = await handler.handleApi('POST', '/api/actions/hot-reload', { apply_daemon_update: true });
    assert.equal(reply.status, 202);
    assert.equal(reply.body.state, 'queuedUntilIdle');
    assert.equal(reply.body.restarting, false);
  }
});

test('browser-launch forwards only the daemon-issued loopback URL', async () => {
  const launch = (url) => createPeerUiHandler({ nodeClient: fakeClient({
    createUiLaunchTicket: async () => ({ ok: true, status: 200, data: { url, extra: 'private' } }),
  }) }).dispatch({ method: 'POST', url: '/api/actions/browser-launch', body: {} });
  for (const url of ['http://127.0.0.1:8787/ui/', 'http://localhost:8787/ui/']) {
    const reply = await launch(url);
    assert.equal(reply.status, 200);
    assert.deepEqual(reply.body, { ok: true, data: { url } });
    assert.equal(reply.headers['cache-control'], 'no-store');
  }
  for (const url of [undefined, '/ui/', 'file:///ui/', 'http://[::1]:8787/ui/', 'https://example.invalid/', 'http://localhost.example.invalid/', 'http://user@localhost/', 'javascript:alert(1)']) {
    const reply = await launch(url);
    assert.equal(reply.status, 502);
    assert.equal(reply.body.ok, false);
    assert.equal(reply.body.data, undefined);
  }
});

test('browser launch only accepts empty POST and never exposes daemon error details', async () => {
  let requests = 0;
  const handler = createPeerUiHandler({ nodeClient: fakeClient({
    createUiLaunchTicket: async () => {
      requests += 1;
      if (requests === 1) return { ok: false, status: 429, body: { error: 'private' } };
      throw new Error('private');
    },
  }) });
  const route = '/api/actions/browser-launch';
  assert.equal((await handler.handleApi('GET', route)).status, 405);
  assert.equal((await handler.handleApi('POST', route, { url: 'http://localhost/' })).status, 400);
  assert.equal(requests, 0);
  for (const status of [429, 502]) {
    const reply = await handler.handleApi('POST', route, {});
    assert.equal(reply.status, status);
    assert.doesNotMatch(JSON.stringify(reply), /private/);
  }
});

test('mesh and worktree proxies validate callsigns, branches and relative paths', async () => {
  const proxied = [];
  const handler = createPeerUiHandler({ nodeClient: fakeClient({
    proxy: async (_, route, data) => { proxied.push([route, data]); return { status: 200, body: { ok: true } }; },
  }) });
  const post = (endpoint, args) => handler.handleApi('POST', `/api/${endpoint}`, { project_id: 'proj', ...args });
  for (const role_callsign of ['@bad.role(Agy)', '@user(x) more', 'a'.repeat(33), '@role(A\ngent)']) {
    assert.equal((await post('mesh/settings', { role_callsign })).status, 400);
  }
  for (const worktree_path of ['../elsewhere', '..\\outside', '/outside', 'C:\\elsewhere', 'local/../other']) {
    assert.equal((await post('harness/integrate', { branch: 'feat/ok', worktree_path })).status, 400);
  }
  assert.equal((await post('harness/worktree', { branch: 'bad/../branch', path: 'work' })).status, 400);
  assert.equal(proxied.length, 0);
  assert.equal((await post('mesh/settings', { role_callsign: '@owner(Agy)' })).status, 200);
  assert.equal((await post('mesh/settings', { auto_mesh: false })).status, 200);
  assert.equal((await post('harness/worktree', { branch: 'feat/ok', path: '.worktrees/ok' })).status, 200);
  assert.deepEqual(proxied, [
    ['/api/mesh/settings', { project_id: 'proj', role_callsign: '@owner(Agy)' }],
    ['/api/mesh/settings', { project_id: 'proj', auto_mesh: false }],
    ['/api/harness/worktree', { project_id: 'proj', branch: 'feat/ok', path: '.worktrees/ok' }],
  ]);
});

test('node client rejects empty and non-JSON success replies and scopes probe status', async (t) => {
  const replies = ['', 'not-json', '{}', JSON.stringify({ ok: true, data: { peers: [] } })];
  const seen = [];
  const server = http.createServer((req, res) => {
    seen.push(req.url);
    req.resume();
    const body = replies.shift() ?? '';
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end(body);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const client = createNodeClient({ port: server.address().port, token: 'fixture' });
  const empty = await client.getVersion();
  assert.equal(empty.ok, false);
  assert.equal(empty.status, 502);
  assert.equal(empty.body.error, 'empty_response');
  const malformed = await client.getVersion();
  assert.equal(malformed.ok, false);
  assert.equal(malformed.status, 502);
  assert.equal(malformed.body.error, 'invalid_json');
  const emptyObject = await client.getVersion();
  assert.equal(emptyObject.ok, false);
  assert.equal(emptyObject.status, 502);
  assert.equal(emptyObject.body.error, 'empty_response');
  const probe = await client.probeStatus('project one');
  assert.equal(probe.ok, true);
  assert.deepEqual(seen, ['/v1/version', '/v1/version', '/v1/version', '/v1/probe/status?project_id=project%20one']);
});

test('proxy mapping preserves namespaces and rejects traversal', async (t) => {
  assert.equal(mapPeerUiProxyPath('/api/sessions/tree'), '/v1/sessions/tree');
  assert.equal(mapPeerUiProxyPath('/api/ops/logs'), '/v1/ops/logs');
  assert.equal(mapPeerUiProxyPath('/api/state'), null);
  assert.equal(mapPeerUiProxyPath('/api/ops/../version'), null);

  const seen = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      seen.push({ method: req.method, url: req.url, body });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, data: { proxied: true } }));
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const client = createNodeClient({ port: server.address().port, token: 'test-token' });
  const handler = createPeerUiHandler({
    nodeClient: client,
    indexSessions: async () => ({ sessions: [{ id: 'local-1', title: 'Local Session', workspace: 'D:\\work' }] }),
  });
  const get = await handler.dispatch({ url: '/api/sessions/tree?project_id=a%20b&workspace=D%3A%5Cwork' });
  assert.equal(get.status, 200);
  assert.equal(get.body.data.sessions.length, 1);
  assert.equal(get.body.data.sessions[0].session_id, 'local-1');
  const post = await handler.dispatch({ method: 'POST', url: '/api/harness/permissions', body: { mode: 'read_only' } });
  assert.equal(post.status, 200);
  assert.equal(seen[0].url, '/v1/sessions/tree?project_id=a+b&workspace=D%3A%5Cwork');
  assert.deepEqual(seen[1], { method: 'POST', url: '/v1/harness/permissions', body: '{"mode":"read_only"}' });
  assert.equal((await handler.dispatch({ url: '/api/ops/debug-bundle' })).status, 200);
  assert.equal((await handler.dispatch({ method: 'POST', url: '/api/ops/debug-bundle' })).status, 405);
  await client.createUiLaunchTicket();
  await client.applyPendingUpdate();
  await client.applyPendingUpdate({ version: '0.2.0' });
  for (const key of ['source_dir', 'target_dir', 'sourceDir', 'targetDir']) {
    assert.equal((await client.applyPendingUpdate({ [key]: 'override' })).status, 403);
  }
  assert.deepEqual(seen.slice(2), [
    { method: 'GET', url: '/v1/ops/debug-bundle', body: '' },
    { method: 'POST', url: '/v1/ui/ticket', body: '{}' },
    { method: 'POST', url: '/v1/version/apply', body: '{}' },
    { method: 'POST', url: '/v1/version/apply', body: '{"version":"0.2.0"}' },
  ]);
  const unauthenticated = createNodeClient({ token: null });
  assert.equal((await unauthenticated.createUiLaunchTicket()).status, 401);
  assert.equal((await unauthenticated.applyPendingUpdate()).status, 401);
});

test('main exposes executable preload, proxy namespace, clipboard and hot-reload registrations', async () => {
  class Response {
    constructor(body, options) { this.body = body; this.options = options; }
  }
  const pages = new Map();
  const apis = new Map();
  const app = {
    page: (route, callback) => pages.set(route, callback),
    api: (route, callback, method) => apis.set(`${method} ${route}`, callback),
  };
  const handler = {
    readAsset: (route) => ({ status: 200, contentType: 'application/javascript', body: `asset:${route}` }),
    handleApi: async (method, route, data) => ({ status: 200, body: { ok: true, method, route, data } }),
  };
  registerPeerUiRoutes(app, handler, Response);
  assert.equal(pages.get('/preload.js')().body, 'asset:/preload.js');
  for (const route of [
    'POST /api/actions/clipboard-copy', 'POST /api/actions/hot-reload',
    'POST /api/actions/browser-launch', 'GET /api/hot-reload/check',
    'GET /api/ops/debug-bundle', 'GET /api/mesh/status', 'POST /api/mesh/settings',
    'GET /api/sessions/tree', 'POST /api/sessions/sync', 'GET /api/harness/state',
    'POST /api/harness/worktree', 'POST /api/harness/integrate', 'POST /api/harness/permissions',
  ]) {
    assert.equal(typeof apis.get(route), 'function', `main.mjs missing executable ${route}`);
  }
  const reply = await apis.get('POST /api/actions/clipboard-copy')({ text: 'hello' });
  assert.deepEqual(JSON.parse(reply.body).data, { text: 'hello' });
});
