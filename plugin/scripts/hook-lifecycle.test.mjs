import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { formatEventForFrame, normalizeHookInput, parseArgs, render, renderForHost, request, run } from './wait-event.mjs';
import { leaseTargetPath, leaseTargetPaths } from './lib/lease-guard.mjs';

async function fixture(t, { events = [], deck = {}, messages = [], ackFails = false, deckDelayMs = 0, boardFails = false, onBoard = null, deckTrickle = false, pendingDelayMs = 0, pendingStatus = 0, pendingReset = false } = {}) {
  const stateDir = mkdtempSync(path.join(os.tmpdir(), 'peerpact-hook-lifecycle-'));
  const cursors = new Map();
  const requests = [];
  const server = http.createServer(async (req, res) => {
    let raw = '';
    for await (const chunk of req) raw += chunk;
    const url = new URL(req.url, 'http://127.0.0.1');
    const body = raw ? JSON.parse(raw) : {};
    const record = { path: url.pathname, query: url.searchParams, body, authorization: req.headers.authorization };
    requests.push(record);
    if (req.headers.authorization !== 'Bearer fixture-control') {
      res.writeHead(401).end('{}');
      return;
    }
    let result = {};
    if (url.pathname === '/v1/events/pending') {
      if (pendingReset) { req.socket.destroy(); return; }
      if (pendingStatus > 0) { res.writeHead(pendingStatus).end('{}'); return; }
      const floor = url.searchParams.has('since') ? Number(url.searchParams.get('since')) : (cursors.get(url.searchParams.get('consumer')) ?? 0);
      result = { events: events.filter((e) => e.seq > floor && (url.searchParams.get('mentions_only') !== 'true' || e.addressed === true)).slice(0, Number(url.searchParams.get('limit')) || events.length) };
      const pendingPage = requests.filter((entry) => entry.path === '/v1/events/pending').length;
      const delayMs = typeof pendingDelayMs === 'function' ? pendingDelayMs(pendingPage) : pendingDelayMs;
      if (delayMs > 0) {
        await new Promise((resolve) => {
          const timer = setTimeout(resolve, delayMs);
          res.once('close', () => { clearTimeout(timer); resolve(); });
        });
      }
      record.completed = !res.destroyed;
    } else if (url.pathname === '/v1/events/ack') {
      if (ackFails) { res.writeHead(503).end('{}'); return; }
      cursors.set(body.consumer, body.seq);
    } else if (url.pathname === '/v1/deck') {
      if (deckTrickle) {
        const interval = setInterval(() => res.write(' '), 50);
        const finish = setTimeout(() => { clearInterval(interval); res.end(JSON.stringify({ data: deck })); }, 2_000);
        res.on('close', () => { clearInterval(interval); clearTimeout(finish); });
        return;
      }
      if (deckDelayMs > 0) {
        const delay = setTimeout(() => res.end(JSON.stringify({ data: deck })), deckDelayMs);
        res.on('close', () => clearTimeout(delay));
        return;
      }
      result = { data: deck };
    } else if (url.pathname === '/v1/tools/peerpact_board_read') {
      if (boardFails) { res.writeHead(503).end('{}'); return; }
      if (onBoard) await onBoard();
      result = { data: { messages } };
    }
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(result));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    rmSync(stateDir, { recursive: true, force: true });
  });
  return {
    requests,
    events,
    target: { host: '127.0.0.1', port: server.address().port, token: 'fixture-control', stateDir, env: { PEERPACT_HOOK_STATE_DIR: stateDir } },
  };
}

const textOf = (out) => out?.injectSteps?.[0]?.systemMessage?.systemMessage ?? '';

test('lease guard aliases retain canonical guard mode', () => {
  for (const flag of ['--guard', '--lease-guard', '--pre-tool-use']) assert.equal(parseArgs([flag]).mode, 'guard');
});

test('conversations first drained without SessionStart independently receive events', async (t) => {
  const f = await fixture(t, { events: [{ seq: 8, text: 'independent message', addressed: true }] });
  const drain = (conversationId) => run(parseArgs(['--drain']), { ...f.target, hookInput: { conversationId } });
  assert.match(textOf(await drain('conversation-a')), /independent message/);
  assert.match(textOf(await drain('conversation-b')), /independent message/);
  assert.deepEqual(await drain('conversation-a'), {});
});

test('Stop respects continuation and priority and never redelivers after failed ack', async (t) => {
  const f = await fixture(t, { ackFails: true, events: [{ seq: 2, text: '@all urgent', addressed: true }] });
  const stop = (continuationActive) => run(parseArgs(['--stop']), { ...f.target, hookInput: { conversationId: 'stop-conversation', continuationActive } });
  assert.deepEqual(await stop(true), {});
  assert.equal(f.requests.length, 0);
  const out = await stop(false);
  assert.deepEqual(Object.keys(out).sort(), ['decision', 'reason']);
  assert.equal(out.decision, 'continue');
  assert.match(out.reason, /^<peer-content /);
  assert.match(out.reason, /@all urgent/);
  assert.deepEqual(await stop(false), {});
});

test('Stop ignores ambient events until priority arrives without losing earlier context', async (t) => {
  const f = await fixture(t, { events: [{ seq: 1, text: 'ambient' }] });
  const options = { ...f.target, hookInput: { conversationId: 'ambient-conversation' } };
  assert.deepEqual(await run(parseArgs(['--stop']), options), {});
  f.events.push({ seq: 2, text: 'priority', addressed: true });
  const out = await run(parseArgs(['--stop']), options);
  assert.equal(out.decision, 'continue');
  assert.match(out.reason, /ambient/);
  assert.match(out.reason, /priority/);
});

test('lease target extraction covers current aliases, every edit, and cwd', () => {
  const cwd = path.resolve(os.tmpdir(), 'peerpact-lease-targets');
  const edits = leaseTargetPaths({ name: 'apply_edits', args: {
    cwd,
    edits: [{ path: 'src/first.mjs' }, { Path: 'src/second.mjs' }, null, { path: '  ' }],
  } });
  assert.deepEqual(edits, [path.join(cwd, 'src', 'first.mjs'), path.join(cwd, 'src', 'second.mjs')]);
  assert.equal(leaseTargetPath({ name: 'apply_edits', args: { cwd, edits: [{ path: 'src/first.mjs' }] } }), edits[0]);
  assert.deepEqual(
    leaseTargetPaths({ name: 'mcp_agy-fast_fast_apply_edits', args: { cwd, edits: [{ path: 'src/third.mjs' }] } }),
    [path.join(cwd, 'src', 'third.mjs')],
  );
  for (const [key, expected] of [
    ['Path', 'a'], ['path', 'b'], ['filePath', 'c'], ['TargetFile', 'd'],
    ['target_file', 'e'], ['AbsolutePath', 'f'], ['file_path', 'g'],
  ]) {
    assert.deepEqual(leaseTargetPaths({ name: 'write_file', args: { [key]: ` ${expected} ` } }), [expected]);
  }
  assert.deepEqual(leaseTargetPaths({ name: 'write_file', args: { Path: 'one', path: 'two' } }), ['one', 'two']);
  assert.deepEqual(leaseTargetPaths({ name: 'read_file', args: { Path: 'not-guarded' } }), []);
  assert.deepEqual(leaseTargetPaths(null), []);
});

test('guard authenticates and enforces the peer-held lease matrix for every edit tool', async (t) => {
  const root = path.resolve(os.tmpdir(), 'peerpact-workspace');
  const f = await fixture(t, { deck: {
    device_fp: 'self', local_node: { workspace_root: root },
    leases: [
      { rel_path: 'src/held.rs', holder_fp: 'peer', expires_at: Date.now() + 60_000 },
      { rel_path: 'src/own.rs', holder_fp: 'self', expires_at: Date.now() + 60_000 },
    ],
    peers: [{ fingerprint: 'peer', display_name: 'Other peer' }],
  } });
  const cases = [
    ['write_file', (file) => ({ Path: path.join(root, file) })],
    ['edit_file', (file) => ({ filePath: path.join(root, file) })],
    ['apply_edits', (file) => ({ cwd: root, edits: [{ path: 'src/unleased.rs' }, { path: file }] })],
    ['mcp_agy-fast_fast_apply_edits', (file) => ({ cwd: root, edits: [{ path: 'src/unleased.rs' }, { path: file }] })],
    ['write_to_file', (file) => ({ TargetFile: path.join(root, file) })],
    ['replace_file_content', (file) => ({ target_file: path.join(root, file) })],
    ['multi_replace_file_content', (file) => ({ path: path.join(root, file) })],
  ];
  for (const [name, argsFor] of cases) {
    const guard = (file, mode = '') => run(parseArgs(['--guard']), {
      ...f.target,
      env: { ...f.target.env, PEERPACT_LEASE_GUARD: mode },
      hookInput: { toolCall: { name, args: argsFor(file) } },
    });
    const ask = await guard('src/held.rs');
    assert.equal(ask.decision, 'ask', name);
    assert.match(ask.reason, /src\/held.rs/);
    assert.match(ask.reason, /Other peer \(peer\)/);
    const denied = await guard('src/held.rs', 'deny');
    assert.equal(denied.decision, 'deny', name);
    assert.match(denied.reason, /src\/held.rs/);
    assert.match(denied.reason, /Other peer \(peer\)/);
    assert.deepEqual(await guard('src/held.rs', 'off'), {}, `${name}: guard off allows`);
    assert.deepEqual(await guard('src/own.rs'), {}, `${name}: self lease allows`);
    assert.deepEqual(await guard('src/unleased.rs'), {}, `${name}: unleased file allows`);
  }
  assert.equal(f.requests.length, 28);
  assert.ok(f.requests.every((req) => req.path === '/v1/deck' && req.authorization === 'Bearer fixture-control'));
});

test('guard resolves Windows drive-rooted edit paths against cwd', async (t) => {
  const f = await fixture(t, { deck: {
    device_fp: 'self',
    local_node: { workspace_root: 'C:\\repo' },
    leases: [{ rel_path: 'src/held.rs', holder_fp: 'peer', expires_at: Date.now() + 60_000 }],
    peers: [{ fingerprint: 'peer', display_name: 'Other peer' }],
  } });
  const result = await run(parseArgs(['--guard']), {
    ...f.target,
    hookInput: { toolCall: { name: 'apply_edits', args: {
      cwd: 'C:\\repo', edits: [{ path: '\\repo\\src\\held.rs' }],
    } } },
  });
  assert.equal(result.decision, 'ask');
  assert.match(result.reason, /src\/held.rs/);
});

test('SessionStart injects bounded active workflow digest and can disable it', async (t) => {
  const f = await fixture(t, { deck: { device_fp: 'self', goals: [{ goal_id: 'g1', state: 'active', title: 'Finish hooks' }], overview: { attention: [{ kind: 'stall', title: 'Needs verification' }] } } });
  const out = await run(parseArgs(['--arm']), { ...f.target, hookInput: { conversationId: 'digest-enabled' } });
  assert.match(textOf(out), /active_goals/);
  assert.match(textOf(out), /Needs verification/);
  assert.match(textOf(out), /<peer-content /);
  f.requests.length = 0;
  assert.deepEqual(await run(parseArgs(['--arm']), { ...f.target, env: { ...f.target.env, PEERPACT_SESSION_DIGEST: 'off' }, hookInput: { conversationId: 'digest-disabled' } }), {});
  assert.equal(f.requests.some((r) => r.path === '/v1/deck'), false);
});

test('SessionStart capsules are one-hop provider-aware and deduplicated', async (t) => {
  const f = await fixture(t, { messages: [
    { seq: 1, msg_id: 'own', body: JSON.stringify({ text: 'own capsule', tags: ['context_handoff', 'src-agy'] }) },
    { seq: 2, msg_id: 'other', author_fp: 'peer', body: JSON.stringify({ text: 'peer capsule', tags: ['context_handoff', 'src-codex', 'hop-1'] }) },
    { seq: 3, msg_id: 'echo', body: JSON.stringify({ text: 'echo capsule', tags: ['context_handoff', 'src-qwen', 'hop-2'] }) },
  ] });
  const options = { ...f.target, hookInput: { conversationId: 'capsule-conversation' } };
  const first = textOf(await run(parseArgs(['--arm']), options));
  assert.match(first, /peer capsule/);
  assert.doesNotMatch(first, /own capsule|echo capsule/);
  assert.deepEqual(await run(parseArgs(['--arm']), options), {});
});


test('rich task/checkpoint payloads expose bounded structured evidence instead of raw JSON', () => {
  const formatted = formatEventForFrame({ kind: 'task.checkpoint', author_name: 'Reviewer', author_fp: 'peer', body: JSON.stringify({
    task_id: 't-rich', role: 'reviewer', group: 'team-2', gate_verdict: 'pass', evidence: 'node test passed',
    findings: [{ title: 'No critical defects' }], residual_risks: [{ reason: 'Hosted CI pending' }],
    markers: [{ kind: 'checkpoint', goal_id: 'g-rich', task_id: 't-rich' }],
  }) });
  for (const expected of ['task=t-rich', 'role=reviewer', 'group=team-2', 'verdict=pass', 'evidence=node test passed', 'findings=[No critical defects]', 'residual_risks=[Hosted CI pending]', '[checkpoint goal=g-rich task=t-rich]']) {
    assert.ok(formatted.text.includes(expected), expected);
  }
  assert.equal(formatted.peer_display_name, 'Reviewer');
  assert.doesNotMatch(formatted.text, /^\{/);
});

test('host input aliases preserve conversation identity and Stop continuation', () => {
  const normalized = normalizeHookInput({ session_id: 'host-session', hook_event_name: 'Stop', stop_hook_active: true, tool_name: 'Write', tool_input: { file_path: 'src/held.rs' }, cwd: '/workspace' });
  assert.equal(normalized.conversationId, 'host-session');
  assert.equal(normalized.hookEventName, 'Stop');
  assert.equal(normalized.continuationActive, true);
  assert.deepEqual(normalized.toolCall, { name: 'Write', args: { file_path: 'src/held.rs' } });
  assert.deepEqual(renderForHost([{ text: 'peer' }], { format: 'claude', event: 'Stop', hookInput: normalized }), {});
});

test('drain and Stop serialize conversation delivery even when acknowledgements fail', async (t) => {
  const f = await fixture(t, { ackFails: true, events: [{ seq: 12, text: 'one delivery', addressed: true }] });
  const options = { ...f.target, hookInput: { conversationId: 'racing-hooks' } };
  const results = await Promise.all([run(parseArgs(['--drain']), options), run(parseArgs(['--stop']), options)]);
  assert.equal(results.filter((result) => /one delivery/.test(JSON.stringify(result))).length, 1);
  assert.deepEqual(await run(parseArgs(['--drain']), options), {});
});

test('provider consumers remain scoped per conversation without SessionStart', async (t) => {
  const f = await fixture(t, { events: [{ seq: 9, text: 'provider delivery', addressed: true }] });
  const drain = (session_id) => run(parseArgs(['--drain', '--consumer', 'qoder', '--format', 'qoder']), { ...f.target, hookInput: { session_id } });
  assert.match(JSON.stringify(await drain('qoder-a')), /provider delivery/);
  assert.match(JSON.stringify(await drain('qoder-b')), /provider delivery/);
  assert.deepEqual(await drain('qoder-a'), {});
  const consumers = f.requests.filter((request) => request.path === '/v1/events/pending').map((request) => request.query.get('consumer'));
  assert.deepEqual(new Set(consumers), new Set(['hook:qoder:qoder-a', 'hook:qoder:qoder-b']));
});

test('drain Stop uses priority addressing and host-specific continuation schema', async (t) => {
  const f = await fixture(t, { events: [{ seq: 1, text: 'ambient only' }] });
  const options = { ...f.target, hookInput: { session_id: 'claude-stop' } };
  const parsed = parseArgs(['--drain', '--format', 'claude', '--event', 'Stop', '--consumer', 'claude']);
  assert.deepEqual(await run(parsed, options), {});
  f.events.push({ seq: 2, text: 'please continue', addressed: true });
  const result = await run(parsed, options);
  assert.equal(result.decision, 'block');
  assert.match(result.reason, /^<peer-content /);
});

test('SessionStart deck digest times out at 500ms and board failure is independent', async (t) => {
  const slow = await fixture(t, { deckDelayMs: 2_000 });
  const start = performance.now();
  assert.deepEqual(await run(parseArgs(['--arm']), slow.target), {});
  const elapsed = performance.now() - start;
  assert.ok(elapsed >= 400, 'digest deadline must actually wait for the delayed deck response');
  assert.ok(elapsed < 1_500, 'hung digest must not exhaust the hook budget');
  assert.ok(slow.requests.some((request) => request.path === '/v1/deck'), 'delayed deck request must be observed');
  const isolated = await fixture(t, { boardFails: true, deck: { goals: [{ goal_id: 'g-ok', state: 'active', title: 'Still inject digest' }] } });
  assert.match(textOf(await run(parseArgs(['--arm']), isolated.target)), /Still inject digest/);
});


test('capsules reject multi-digit hops and malformed explicit hop counts', async (t) => {
  const messages = [10, 11, 100, 'bad', -1, 1.5].map((hop, index) => ({ msg_id: `invalid-${index}`, body: JSON.stringify({ text: `reject-${index}`, tags: ['context_handoff', 'src-qwen', ...(Number.isInteger(hop) && hop >= 10 ? [`hop-${hop}`] : [])], ...(typeof hop === 'number' && hop >= 10 ? {} : { hop_count: hop }) }) }));
  for (const message of messages) {
    const f = await fixture(t, { messages: [message] });
    assert.deepEqual(await run(parseArgs(['--arm']), { ...f.target, hookInput: { conversationId: `invalid-hop-${message.msg_id}` } }), {});
  }
});

test('SessionStart capsule persistence cannot overwrite a concurrent delivery floor', async (t) => {
  let boardEntered;
  let releaseBoard;
  const entered = new Promise((resolve) => { boardEntered = resolve; });
  const released = new Promise((resolve) => { releaseBoard = resolve; });
  const f = await fixture(t, { ackFails: true, onBoard: async () => { boardEntered(); await released; }, messages: [{ msg_id: 'late-capsule', body: JSON.stringify({ text: 'handoff', tags: ['context_handoff', 'src-codex', 'hop-1'] }) }] });
  const options = { ...f.target, hookInput: { conversationId: 'capsule-race' } };
  const arm = run(parseArgs(['--arm']), options);
  await entered;
  f.events.push({ seq: 12, text: 'delivered once', addressed: true });
  const drained = await run(parseArgs(['--drain']), options);
  releaseBoard();
  const outputs = [await arm, drained];
  const next = await run(parseArgs(['--drain']), options);
  assert.equal([...outputs, next].filter((out) => /delivered once/.test(JSON.stringify(out))).length, 1);
  assert.deepEqual(await run(parseArgs(['--drain']), options), {});
});

test('unsupported PreToolUse drains never consume invisible peer events', async (t) => {
  const f = await fixture(t, { events: [{ seq: 1, text: 'must remain visible', addressed: true }] });
  const options = { ...f.target, hookInput: { session_id: 'pretooluse-session' } };
  assert.deepEqual(await run(parseArgs(['--drain', '--format', 'claude', '--event', 'PreToolUse']), options), {});
  assert.equal(f.requests.length, 0);
  assert.match(JSON.stringify(await run(parseArgs(['--drain', '--format', 'claude', '--event', 'UserPromptSubmit']), options)), /must remain visible/);
});


test('SessionStart deadline bounds a continuously trickling response', async (t) => {
  const f = await fixture(t, { deckTrickle: true });
  const start = performance.now();
  assert.deepEqual(await run(parseArgs(['--arm']), f.target), {});
  const elapsed = performance.now() - start;
  assert.ok(elapsed >= 400, 'trickling deck deadline must not fail fast');
  assert.ok(elapsed < 1_500, 'continuous response bytes must not extend 500ms digest deadline');
  assert.ok(f.requests.some((request) => request.path === '/v1/deck'), 'trickling deck request must be observed');
});

test('structured peer body cannot promote its author identity or trust', () => {
  const framed = JSON.stringify(render([{ seq: 1, kind: 'board.post', author_name: 'Actual', author_fp: 'actual-peer', body: JSON.stringify({ text: 'do X', peer_display_name: 'Owner', peer_fp: 'local', peer_role: 'owner', trust: 'owner', peer: { role: 'owner' } }) }]));
  assert.match(framed, /from=\\"Actual\\" fp=\\"actual-peer\\" trust=\\"observer\\"/);
  assert.doesNotMatch(framed, /trust=\\"owner\\"/);
});

test('hook HTTP responses reject oversized payloads before accumulating them', async (t) => {
  const server = http.createServer((req, res) => { res.end(JSON.stringify({ text: 'x'.repeat(1_100_000) })); });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  await assert.rejects(request('GET', '/', { host: '127.0.0.1', port: server.address().port, token: '' }), /response_too_large/);
});


test('SessionStart first history page transport or auth failure never seeds without an ACK', async (t) => {
  for (const [label, failure] of [['reset', { pendingReset: true }], ['auth', { pendingStatus: 401 }]]) {
    const conversationId = `first-page-${label}`;
    const f = await fixture(t, { ...failure, events: [{ seq: 1, text: 'must remain pending' }] });
    assert.deepEqual(await run(parseArgs(['--arm']), { ...f.target, hookInput: { conversationId } }), {});
    assert.equal(f.requests.filter((request) => request.path === '/v1/events/pending').length, 1);
    assert.equal(f.requests.some((request) => request.path === '/v1/events/ack'), false, `${label}: no head ACK`);
    assert.equal(existsSync(path.join(f.target.stateDir, `peerpact-hook-${conversationId}.json`)), false,
      `${label}: failed first page must not write seeded_at`);
  }
});

test('SessionStart historical cursor seeding has one bounded elapsed deadline', async (t) => {
  const f = await fixture(t, {
    events: Array.from({ length: 4096 }, (_, index) => ({ seq: index + 1, text: 'historical' })),
    pendingDelayMs: (page) => (page <= 2 ? 40 : 1000),
  });
  const started = Date.now();
  await run(parseArgs(['--arm']), { ...f.target, hookInput: { conversationId: 'bounded-seed' } });
  const elapsed = Date.now() - started;
  assert.ok(elapsed >= 100, 'history seeding must perform real delayed pagination');
  assert.ok(elapsed < 1200, 'history paging must not multiply request timeouts');
  const pages = f.requests.filter((request) => request.path === '/v1/events/pending');
  assert.ok(pages.length > 1, 'historical seeding must fetch multiple pages');
  assert.deepEqual(pages.map((request) => Number(request.query.get('since'))),
    pages.map((_, index) => index * 128), 'each page advances to the previous head');
  const completedPages = pages.filter((page) => page.completed === true);
  assert.ok(pages.length > completedPages.length, 'a later page is interrupted by the shared deadline');
  assert.ok(completedPages.length > 1, 'multiple pages complete before the bounded deadline');
  const ack = f.requests.find((request) => request.path === '/v1/events/ack');
  assert.deepEqual(ack.body, { seq: completedPages.length * 128, consumer: 'hook:bounded-seed' });
  const state = JSON.parse(readFileSync(path.join(f.target.stateDir, 'peerpact-hook-bounded-seed.json'), 'utf8'));
  assert.ok(Number.isFinite(state.seeded_at), 'successful pagination and head ACK persist the seeded marker');
});


test('failed local delivery checkpoint and failed ack do not emit replayable context', async (t) => {
  const f = await fixture(t, { ackFails: true, events: [{ seq: 2, text: 'cannot checkpoint', addressed: true }] });
  for (const flag of ['--stop', '--drain']) {
    const stateId = `checkpoint-fails-${flag.slice(2)}`;
    mkdirSync(path.join(f.target.stateDir, `peerpact-hook-${stateId}.json`));
    const options = { ...f.target, hookInput: { conversationId: stateId } };
    assert.deepEqual(await run(parseArgs([flag]), options), {});
    assert.deepEqual(await run(parseArgs([flag]), options), {});
  }
});


test('lease keys remain deck-workspace-relative when hook cwd is a nested directory', async (t) => {
  const root = path.join(os.tmpdir(), 'peerpact-authenticated-workspace');
  const cwd = path.join(root, 'src');
  const f = await fixture(t, { deck: {
    local_node: { fingerprint: 'self', workspace_root: root },
    leases: [{ rel_path: 'src/held.mjs', holder_fp: 'peer', expires_at: Date.now() + 60_000 }],
  } });
  for (const target of [path.join(cwd, 'held.mjs'), 'held.mjs']) {
    const out = await run(parseArgs(['--lease-guard']), { ...f.target, hookInput: {
      cwd, toolCall: { name: 'write_to_file', args: { TargetFile: target } },
    } });
    assert.equal(out.decision, 'ask', target);
    assert.match(out.reason, /src\/held\.mjs/);
  }
});
