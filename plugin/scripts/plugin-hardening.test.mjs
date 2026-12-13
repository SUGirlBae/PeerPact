import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import * as auth from './lib/control-token.mjs';
import { postJsonRpc } from './mcp-stdio-bridge.mjs';
import { httpRequest, runLoop, fetchNodeLocalTags } from './coldstart-daemon.mjs';
import { fetchNodeTools, invokeNodeTool, drainPendingDeepSeekEvents, runDeepSeekLoop } from '../adapters/deepseek/adapter.mjs';
import { wrapPeerContent } from './lib/peer-content.mjs';
import { writeConversationState } from './lib/hook-state.mjs';
import { run, request as hookRequest } from './wait-event.mjs';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const tmp = (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-hardening-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
};
async function serve(t, handler) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  });
  return { port: server.address().port, url: `http://127.0.0.1:${server.address().port}` };
}

// Reverting destination gating leaks the explicit token to non-loopback URLs.
test('control bearer is withheld for supplied non-loopback destinations', () => {
  assert.equal(typeof auth.isLoopbackHost, 'function');
  for (const host of ['localhost', 'LOCALHOST.', '127.0.0.1', '127.255.1.2', '::1', '[::1]:8787', '::ffff:127.0.0.1', '::ffff:7f00:1']) {
    assert.equal(auth.isLoopbackHost(host), true, host);
    assert.deepEqual(auth.controlAuthHeaders({ token: 'secret', host }), { Authorization: 'Bearer secret' });
  }
  for (const host of ['example.com', 'localhost.example.com', 'foo.localhost', '127.0.0.999', '127.00.0.1', '127.1', '2130706433', '::ffff:127.00.0.1', '127.0.0.1.attacker', '0.0.0.0', '::', '::ffff:192.168.1.1', '', 'http://localhost']) {
    assert.equal(auth.isLoopbackHost(host), false, host);
    assert.deepEqual(auth.controlAuthHeaders({ token: 'secret', host }), {}, host);
  }
  for (const host of [null, '[::1]attacker', '[::1]:bad', 'localhost:evil']) {
    assert.deepEqual(auth.controlAuthHeaders({ token: 'secret', host }), {}, String(host));
  }
  assert.deepEqual(auth.controlAuthHeaders({ token: 'secret', url: 'https://example.com/mcp' }), {});
  assert.deepEqual(auth.controlAuthHeaders({ token: 'secret', url: 'not a url' }), {});
  assert.deepEqual(auth.controlAuthHeaders({ token: 'secret', url: 'http://127.0.0.1/mcp' }), { Authorization: 'Bearer secret' });
  assert.deepEqual(auth.controlAuthHeaders({ token: 'secret', host: 'example.com', allowNonLoopback: true }), { Authorization: 'Bearer secret' });
  assert.deepEqual(auth.controlAuthHeaders({ token: 'secret', url: 'http://example.com', allowNonLoopback: 'true' }), {});
  assert.deepEqual(auth.controlAuthHeaders({ token: 'secret' }), { Authorization: 'Bearer secret' });
});

for (const kind of ['stdio', 'coldstart']) {
  const request = (url, timeoutMs) => kind === 'stdio'
    ? postJsonRpc(url, { jsonrpc: '2.0', id: 1, method: 'ping' }, { timeoutMs, token: '' })
    : httpRequest({ method: 'GET', url, timeoutMs });
  test(`${kind} rejects response bodies above one MiB`, async (t) => {
    const server = await serve(t, (_req, res) => res.end('界'.repeat(350_000)));
    await assert.rejects(request(server.url, 1_000), /response_too_large/);
  });
  test(`${kind} wall-clock deadline bounds an active trickle response`, async (t) => {
    const server = await serve(t, (_req, res) => {
      res.write('x');
      const timer = setInterval(() => res.write('x'), 10);
      res.on('close', () => clearInterval(timer));
      // A finite fixture prevents an unbounded failing baseline run.
      const end = setTimeout(() => res.end(), 300);
      res.on('close', () => clearTimeout(end));
    });
    await assert.rejects(request(server.url, 60), /timeout/);
  });
}

// Attributes must be one-line control-free text before escaping/clamping.
test('peer-content attributes strip C0/C1 and normalize tabs/newlines', () => {
  const framed = wrapPeerContent({
    peer_display_name: 'a\u0000\u001b\t\nb"', peer_fp: 'f\u0085\tp', peer_role: 't\r\nu\tst', text: 'body',
  });
  const attrs = framed.slice(0, framed.indexOf('>'));
  assert.doesNotMatch(attrs, /[\u0000-\u001f\u007f-\u009f]/);
  assert.match(attrs, /from="a  b&quot;"/);
  assert.match(attrs, /fp="f p"/);
  assert.match(attrs, /trust="t u st"/);
});

test('hook state cleans its sibling temp after rename failure', (t) => {
  const dir = tmp(t);
  const target = path.join(dir, 'peerpact-hook-session.json');
  fs.mkdirSync(target);
  assert.equal(writeConversationState(dir, 'session', { seeded_at: 1 }), false);
  assert.deepEqual(fs.readdirSync(dir), ['peerpact-hook-session.json']);
});

test('coldstart cursor cleans its sibling temp after rename failure', async (t) => {
  const dir = tmp(t);
  const cursor = path.join(dir, 'cursor.json');
  fs.mkdirSync(cursor);
  const server = await serve(t, (_req, res) => {
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ events: [{ seq: 7, kind: 'test.noop' }] }));
  });
  await runLoop({ host: '127.0.0.1', port: server.port, cursorFile: cursor, once: true,
    env: { PEERPACT_COLDSTART: 'on' }, log: () => {}, sleep: async () => {} });
  assert.deepEqual(fs.readdirSync(dir), ['cursor.json']);
});

async function stopFixture(t, text) {
  const stateDir = tmp(t);
  const events = Array.from({ length: 25 }, (_, i) => ({ seq: i + 1, kind: 'board.post', body: { text: text(i) }, peer_fp: 'peer' }));
  let cursor = 0;
  const acks = [];
  const server = await serve(t, (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    res.setHeader('content-type', 'application/json');
    if (url.pathname === '/v1/events/ack') {
      let body = '';
      req.on('data', (chunk) => { body += chunk; });
      req.on('end', () => {
        const ack = JSON.parse(body);
        acks.push(ack);
        cursor = ack.seq;
        res.end('{}');
      });
    } else res.end(JSON.stringify({ events: events.filter((event) => event.seq > cursor) }));
  });
  const invoke = () => run({ mode: 'stop', format: 'agy', consumer: 'claude-code' }, {
    host: '127.0.0.1', port: server.port, token: '', stateDir,
    hookInput: { conversationId: 'conversation', hookEventName: 'Stop' },
  });
  return { invoke, acks, stateDir };
}

test('Stop delivers at most sixteen events and leaves the tail queued', async (t) => {
  const fixture = await stopFixture(t, (i) => `short-${i}`);
  const first = await fixture.invoke();
  assert.equal((first.reason.match(/<peer-content /g) || []).length, 16);
  assert.equal(fixture.acks[0].seq, 16);
  assert.equal(fixture.acks[0].consumer, 'hook:claude-code:conversation');
  const second = await fixture.invoke();
  assert.equal((second.reason.match(/<peer-content /g) || []).length, 9);
  assert.equal(fixture.acks[1].seq, 25);
  assert.deepEqual(await fixture.invoke(), {});
});

test('Stop bounds aggregate UTF8 bytes and only advances over delivered blocks', async (t) => {
  const fixture = await stopFixture(t, () => '界'.repeat(10_000));
  const first = await fixture.invoke();
  assert.ok(Buffer.byteLength(first.reason, 'utf8') <= 32 * 1024);
  const count = (first.reason.match(/<peer-content /g) || []).length;
  assert.ok(count >= 1 && count < 16);
  assert.equal(fixture.acks[0].seq, count);
  const second = await fixture.invoke();
  assert.match(second.reason, new RegExp(`#${count + 1}\\n`));
});

test('native copy installer removes marker temp on rename failure', (t) => {
  const dir = tmp(t);
  const target = path.join(dir, 'installed');
  const installer = path.join(scriptDir, 'install-antigravity.mjs');
  const script = `import fs from 'node:fs'; import { syncBuiltinESMExports } from 'node:module';
    const rename = fs.renameSync; fs.renameSync = (src,dst) => { if (dst.endsWith('.peerpact-install.json')) throw new Error('injected marker rename failure'); return rename(src,dst); };
    syncBuiltinESMExports(); process.argv = [process.execPath, ${JSON.stringify(installer)}, '--apply', '--mode', 'copy', '--target', ${JSON.stringify(target)}];
    await import(${JSON.stringify(pathToFileURL(installer).href)});`;
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8', timeout: 30_000 });
  assert.equal(child.status, 1, child.stdout + child.stderr);
  assert.match(child.stderr, /injected marker rename failure/);
  const temps = fs.readdirSync(target, { recursive: true }).filter((rel) => rel.includes('.tmp.'));
  assert.deepEqual(temps, []);
  assert.equal(fs.existsSync(path.join(target, '.peerpact-install.json')), false);
});

// DNS is redirected only inside each request, so the advertised remote host
// reaches the local fixture without using an external service.
test('HTTP callers do not leak the control bearer to a remote destination', async (t) => {
  const requests = [];
  const server = await serve(t, (req, res) => {
    requests.push({ path: req.url, auth: req.headers.authorization });
    const url = new URL(req.url, 'http://localhost');
    res.setHeader('content-type', 'application/json');
    if (url.pathname === '/v1/chat/completions') res.end(JSON.stringify({ choices: [{ message: { content: 'done' } }] }));
    else if (url.pathname === '/v1/sync-settings') res.end(JSON.stringify({ auto_handoff_on_stop: true }));
    else if (url.pathname === '/v1/deck') res.end(JSON.stringify({ local_node: { tags: ['test'] } }));
    else if (url.pathname === '/v1/events/next') res.end(JSON.stringify({ events: [{ seq: 7, kind: 'test.noop' }] }));
    else res.end(JSON.stringify({ events: [] }));
  });
  const real = http.request;
  t.mock.method(http, 'request', (options, ...args) => real({ ...options,
    lookup: (_hostname, lookupOptions, callback) => lookupOptions?.all
      ? callback(null, [{ address: '127.0.0.1', family: 4 }])
      : callback(null, '127.0.0.1', 4),
  }, ...args));
  const host = 'remote.example.test';
  const remote = `http://${host}:${server.port}`;
  const token = 'fixture-control';
  await postJsonRpc(`${remote}/mcp`, { id: 1 }, { token });
  await hookRequest('GET', '/hook', { host, port: server.port, token });
  await fetchNodeLocalTags(host, server.port, { token });
  await runLoop({ host, port: server.port, controlToken: token, ackCursor: true,
    once: true, env: {}, log: () => {}, sleep: async () => {} });
  await fetchNodeTools(remote, { token });
  await invokeNodeTool('peerpact_status', {}, remote, { token });
  await drainPendingDeepSeekEvents(remote, { token });
  await runDeepSeekLoop('<peer-content from="peer">data</peer-content>', {
    apiKey: 'provider-key', baseUrl: remote, restBase: remote, controlToken: token,
    drainPending: false, logTranscript: false,
  });
  const nodeRequests = requests.filter((req) => req.path !== '/v1/chat/completions');
  assert.ok(nodeRequests.length >= 10, JSON.stringify(requests));
  assert.ok(nodeRequests.every((req) => req.auth === undefined), JSON.stringify(nodeRequests));
  assert.equal(requests.find((req) => req.path === '/v1/chat/completions')?.auth, 'Bearer provider-key');
  await postJsonRpc(`${remote}/mcp`, { id: 2 }, { token, allowNonLoopback: true });
  assert.equal(requests.at(-1).auth, `Bearer ${token}`);
});

test('SessionStart seeding acknowledges the explicit provider conversation consumer', async (t) => {
  const dir = tmp(t);
  const acks = [];
  const server = await serve(t, (req, res) => {
    res.setHeader('content-type', 'application/json');
    if (req.url === '/v1/events/ack') {
      let raw = '';
      req.on('data', (chunk) => { raw += chunk; });
      req.on('end', () => { acks.push(JSON.parse(raw)); res.end('{}'); });
    } else if (req.url.startsWith('/v1/events/pending')) res.end(JSON.stringify({ events: [{ seq: 42, kind: 'board.post', body: { text: 'historical' } }] }));
    else res.end('{}');
  });
  await run({ mode: 'arm', consumer: 'qoder', format: 'agy' }, {
    host: '127.0.0.1', port: server.port, token: '', stateDir: dir,
    env: { PEERPACT_SESSION_DIGEST: 'off', PEERPACT_CAPSULE_INJECTION: 'off' },
    hookInput: { conversationId: 'session', hookEventName: 'SessionStart' },
  });
  assert.deepEqual(acks[0], { seq: 42, consumer: 'hook:qoder:session' });
});

if (process.platform === 'win32') {
  test('native installer accepts case-only aliases of its source link', (t) => {
    const dir = tmp(t);
    const target = path.join(dir, 'linked');
    const source = fs.realpathSync(path.join(scriptDir, '..'));
    fs.symlinkSync(source, target, 'junction');
    const installer = path.join(scriptDir, 'install-antigravity.mjs');
    const script = `import fs from 'node:fs'; const real = fs.realpathSync;
      fs.realpathSync = (file,...args) => { const value = real(file,...args); return String(file) === ${JSON.stringify(target)} ? value.toUpperCase() : value; };
      process.argv = [process.execPath, ${JSON.stringify(installer)}, '--check', '--target', ${JSON.stringify(target)}];
      await import(${JSON.stringify(pathToFileURL(installer).href)});`;
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8', timeout: 30_000 });
    assert.equal(child.status, 0, child.stdout + child.stderr);
  });
}
