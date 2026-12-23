#!/usr/bin/env node
// Three real daemons. In --ssh mode each worker runs on a separate host.
// SSH carries only test control and public cards. Message traffic goes over
// PeerPact's own transports. No control token leaves the worker.
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const script = fileURLToPath(import.meta.url);
const project = 'mesh-check';
const channel = 'general';
const scope = { project_id: project, channel };
const remote = process.argv.includes('--ssh');
const labels = ['A', 'B', 'C'];
function check(condition, reason) {
  if (!condition) throw new Error(reason);
}

async function until(test, reason, timeout = 20000) {
  const end = Date.now() + timeout;
  do {
    const value = await test();
    if (value) return value;
    await delay(350);
  } while (Date.now() < end);
  throw new Error(reason);
}

async function ports() {
  const listeners = [];
  try {
    for (let i = 0; i < 4; i++) {
      const server = createServer().listen(0, '127.0.0.1');
      listeners.push(server);
      await once(server, 'listening');
    }
    return listeners.map(server => server.address().port);
  } finally {
    for (const server of listeners) server.close();
  }
}

async function worker() {
  const bin = path.resolve(process.env.PEERPACT_LAB_BIN || './bin/peerpact-node');
  const [control, peer, ingress, metrics] = await ports();
  const root = await mkdtemp(path.join(tmpdir(), 'peerpact-mesh-'));
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('PEERPACT_')));
  Object.assign(env, {
    PEERPACT_DATA_DIR: root, PEERPACT_TUNNEL_AUTO_RESTORE: '0',
    PEERPACT_PROBE_INTERVAL_S: '0', PEERPACT_COLDSTART: 'off',
    PEERPACT_CLOUDFLARED_BIN: path.join(path.dirname(bin), 'cloudflared'),
    PEERPACT_PORT_MCP: String(control), PEERPACT_PORT_PEER: String(peer),
    PEERPACT_PORT_METRICS: String(metrics),
  });
  const opts = { cwd: root, env, windowsHide: true };
  const base = 'http://127.0.0.1:' + control;
  let daemon;
  let token;
  let fp;
  function cli(args, input = '') {
    return new Promise((resolve, reject) => {
      const child = execFile(bin, args, { ...opts, timeout: 70000, maxBuffer: 8 << 20 }, (error, stdout) => {
        try {
          const value = JSON.parse(stdout);
          if (!error) return resolve(value.data ?? value);
          reject(new Error(args[0] + ' ' + (value.error?.code || 'failed')));
        } catch {
          reject(new Error(args[0] + ' failed or invalid JSON'));
        }
      });
      child.stdin.on('error', () => {});
      child.stdin.end(input);
    });
  }
  async function mcp(tool, args) {
    const res = await fetch(base + '/mcp', {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(65000),
      headers: { 'content-type': 'application/json', authorization: 'Bearer ' + token },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call',
        params: { name: 'peerpact_' + tool, arguments: args } }),
    });
    check(res.ok, 'MCP HTTP ' + res.status);
    const rpc = await res.json();
    check(rpc.id === 1 && !rpc.error, 'MCP protocol error');
    const reply = JSON.parse(rpc.result.content[0].text);
    check(reply.ok && !rpc.result.isError, tool + ' ' + reply.error?.code);
    return reply.data;
  }
  async function start(alias) {
    check(!daemon, 'already running');
    if (!fp) fp = (await cli(['init', '--name', alias])).device_fp;
    daemon = spawn(bin, ['--tunnel-ingress-port', String(ingress), 'serve'], { ...opts, stdio: 'ignore' });
    await until(async () => {
      check(daemon.exitCode === null, 'daemon exited');
      try {
        token = (await readFile(path.join(root, 'control.token'), 'utf8')).trim();
        return (await mcp('status', {})).device_fp === fp;
      } catch { return false; }
    }, 'daemon readiness');
    return { fp, peer };
  }
  async function stop() {
    if (!daemon) return;
    if (daemon.exitCode === null && daemon.signalCode === null) {
      const exited = once(daemon, 'exit');
      daemon.kill();
      const timer = setTimeout(() => daemon?.kill('SIGKILL'), 6000);
      try { await exited; } finally { clearTimeout(timer); }
    }
    daemon = null;
  }
  async function stdio(tool, args) {
    const rpc = await cli(['mcp-stdio', '--connect'], JSON.stringify({
      jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'peerpact_' + tool, arguments: args },
    }) + '\n');
    check(rpc.id === 1 && rpc.result && !rpc.result.isError, 'stdio ' + tool);
    const reply = JSON.parse(rpc.result.content[0].text);
    check(reply.ok, 'stdio MCP error');
    return reply.data;
  }
  async function routeMatches(peer, expected) {
    const { DatabaseSync } = await import('node:sqlite');
    const db = new DatabaseSync(path.join(root, 'replica.db'), { readOnly: true });
    try {
      const row = db.prepare('SELECT v FROM local_device WHERE k = ?').get('peer_relay.' + peer);
      return row?.v === expected.replace(/\/$/, '');
    } finally { db.close(); }
  }
  const actions = { start, stop, mcp, cli, stdio, routeMatches };
  const input = createInterface({ input: process.stdin });
  const close = () => input.close();
  process.once('SIGTERM', close);
  process.once('SIGINT', close);
  try {
    for await (const line of input) {
      const { action, args } = JSON.parse(line);
      try {
        check(Object.hasOwn(actions, action), 'unsupported action');
        const result = await actions[action](...args);
        process.stdout.write(JSON.stringify({ result }) + '\n');
      } catch (err) {
        process.stdout.write(JSON.stringify({ error: err.message }) + '\n');
      }
    }
  } finally {
    await stop();
    await rm(root, { recursive: true, force: true });
  }
}

function client(label) {
  const host = process.env['PEERPACT_LAB_' + label];
  const dir = process.env.PEERPACT_LAB_DIR;
  const port = process.env.PEERPACT_LAB_SSH_PORT || '22';
  const env = { ...process.env, PEERPACT_LAB_BIN: process.env.PEERPACT_LAB_BIN ||
    path.resolve('target/debug/peerpact-node' + (process.platform === 'win32' ? '.exe' : '')) };
  if (remote) {
    check(host && /^[\w.]+[\w.@-]*$/.test(host) && dir && /^\/[\w./-]+$/.test(dir) &&
      /^\d+$/.test(port), 'set SSH lab host, directory and port');
  }
  const child = remote
    ? spawn('ssh', ['-T', '-p', port, '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15',
        '-o', 'ServerAliveInterval=10', '-o', 'ServerAliveCountMax=3', host,
        'cd ' + dir + ' && node agent-mesh.mjs --worker'], { windowsHide: true })
    : spawn(process.execPath, [script, '--worker'], { env, windowsHide: true });
  const pending = [];
  const closed = once(child, 'close');
  child.stderr.resume();
  child.stdin.on('error', () => {});
  const lines = createInterface({ input: child.stdout });
  lines.on('line', line => {
    const item = pending.shift();
    if (!item) return;
    try {
      const { result, error } = JSON.parse(line);
      if (error) item.reject(new Error(label + ' ' + error));
      else item.resolve(result);
    } catch { item.reject(new Error(label + ' invalid worker reply')); }
  });
  lines.on('close', () => {
    for (const item of pending.splice(0)) item.reject(new Error(label + ' worker disconnected'));
  });
  function call(action, ...args) {
    return new Promise((resolve, reject) => {
      check(child.stdin.writable, label + ' worker down');
      const timer = setTimeout(() => reject(new Error(label + ' ' + action + ' timed out')), 90000);
      pending.push({
        resolve: value => { clearTimeout(timer); resolve(value); },
        reject: err => { clearTimeout(timer); reject(err); },
      });
      child.stdin.write(JSON.stringify({ action, args }) + '\n');
    });
  }
  return {
    label, call,
    cli: (...args) => call('cli', args),
    mcp: (tool, args) => call('mcp', tool, args),
    async close() {
      child.stdin.end();
      const timer = setTimeout(() => child.kill(), 15000);
      try { check((await closed)[0] === 0, label + ' cleanup failed'); } finally { clearTimeout(timer); }
    },
  };
}

async function probe(from, to, firstAttempt = false) {
  const route = from.label + '->' + to.label;
  const p = await until(async () => {
    const started = Date.now();
    const { probes } = await from.mcp('probe', { project_id: project, to: to.fp, timeout_ms: 5000 });
    const row = probes.find(item => item.to === to.fp && item.project_id === project);
    if (row?.status !== 200 && firstAttempt) {
      console.log(route, 'probe expired after', Date.now() - started, 'ms');
      await Promise.all([[from, to], [to, from]].map(async ([node, peer]) => {
        const report = await doctor(node);
        const peerState = report.peers.find(p => p.fingerprint === peer.fp);
        const links = report.relays.filter(r => !r.peer_fp || r.peer_fp === peer.fp)
          .map(r => [r.route, r.mode, r.ws_frames, r.drain_requests, r.failures]);
        const waits = report.cooldowns.filter(c => c.peer_fp === peer.fp)
          .map(c => [c.route, c.last_error, c.retry_in_ms]);
        console.log(node.label, 'route', peerState?.route, 'pending', peerState?.outbox_pending,
          'links', JSON.stringify(links), 'cooldowns', JSON.stringify(waits));
      }));
    }
    if (firstAttempt) check(row?.status === 200, route + ' first ACK failed ' + row?.status);
    if (row?.status !== 200) console.log(route, 'probe retry', row?.status);
    return row?.status === 200 && row;
  }, route + ' no signed ACK', 30000);
  console.log(route, 'ACK', p.status, p.latency_ms + 'ms');
}

const doctor = node => node.cli('connect', 'doctor', '--project-id', project);
const peerRow = async (from, to) => (await doctor(from)).peers.find(row => row.fingerprint === to.fp);
const importCard = (from, to, hello) => from.call('cli',
  ['auth', 'import', '--role', 'collaborator', '--in', '-', ...(hello ? ['--accept-pair'] : [])], to.card);

async function enableTunnel(node) {
  await node.cli('tunnel', 'enable');
  return until(async () => {
    const t = await node.cli('tunnel', 'status', '--refresh');
    if (t.healthy && t.public_probe_status === 200) return t.effective_url;
    await delay(650);
    return false;
  }, node.label + ' tunnel not healthy', 45000);
}

async function offlineCheck([a, b, c]) {
  const repair = remote ? '--clear-relay-url' : '--clear-endpoint';
  await c.cli('connect', 'set-route', '--peer', a.fp, repair);
  const text = 'Gửi khi mất kết nối ' + crypto.randomUUID();
  const post = await c.call('cli', ['message', 'send', '--to', a.fp, '--project-id', project, '--stdin'], text);
  const offline = await peerRow(c, a);
  check(offline.outbox_pending > 0 && offline.route === 'offline_outbox', 'sender did not queue');
  await probe(c, b);
  await c.call('stop');
  check((await c.call('start', 'AgentC')).fp === c.fp, 'changed identity');
  check((await peerRow(c, a)).outbox_pending > 0, 'restart lost the outbox');
  const before = await a.mcp('board_read', scope);
  check(!before.messages.some(row => row.msg_id === post.msg_id), 'offline message unexpectedly arrived');
  await importCard(c, a, false);
  const reconnect = await c.cli('connect', 'reconnect', '--peer', a.fp, '--project-id', project, '--timeout-ms', '10000');
  check(reconnect.probe.status === 200, 'reconnect did not receive an ACK');
  await until(async () => !(await peerRow(c, a)).outbox_pending, 'outbox not empty');
  const { messages } = await a.cli('message', 'read', '--project-id', project);
  const matches = messages.filter(row => row.msg_id === post.msg_id);
  check(matches.length === 1 && JSON.parse(matches[0].body).text === text && matches[0].author_fp === c.fp,
    'outbox recovery mismatch');
  check(!(await b.mcp('board_read', scope)).messages.some(row => row.msg_id === post.msg_id), 'unicast leaked');
  console.log('offline queue survived sender restart, delivered once, third peer unaffected');
}

async function pathSummary(from, to) {
  const report = await doctor(from);
  const peer = report.peers.find(p => p.fingerprint === to.fp);
  const relays = report.relays.filter(r => r.peer_fp === to.fp || !r.peer_fp)
    .map(r => [r.route, r.mode, r.ws_frames, r.failures]);
  const waits = report.cooldowns.filter(c => c.peer_fp === to.fp)
    .map(c => [c.route, c.last_error, c.retry_in_ms]);
  console.log(from.label + '->' + to.label, peer.route, 'pending', peer.outbox_pending,
    'links', JSON.stringify(relays), 'cooldowns', JSON.stringify(waits));
}

async function rotationCheck([a, b, c]) {
  // C started behind NAT with no advertised ingress. Bring its relay online
  // before rotating A, so both B and C have an independent path to A.
  await enableTunnel(c);
  await until(async () => (await peerRow(a, c)).last_voucher_at_ms &&
    (await peerRow(b, c)).last_voucher_at_ms, 'C signed route did not propagate', 40000);
  const prior = await Promise.all([b, c].map(node => peerRow(node, a)));
  check(await a.call('routeMatches', c.fp, (await c.cli('tunnel', 'status')).effective_url), 'C advertised wrong route to A');
  await a.cli('tunnel', 'disable');
  await probe(b, a, true);
  check((await peerRow(b, a)).route === 'local_ingress', 'no fallback onto B relay');
  const replacement = await enableTunnel(a);
  check(replacement !== a.url, 'tunnel URL did not change');
  await Promise.all([b, c].map(async (node, i) => {
    await until(async () => (await peerRow(node, a)).last_voucher_at_ms > (prior[i].last_voucher_at_ms || 0) &&
      await node.call('routeMatches', a.fp, replacement),
      'rotated URL did not propagate to ' + node.label, 45000).catch(async error => {
        const row = await peerRow(node, a);
        console.log(node.label, 'voucher newer', row.last_voucher_at_ms > (prior[i].last_voucher_at_ms || 0),
          'url match', await node.call('routeMatches', a.fp, replacement),
          'old route', await node.call('routeMatches', a.fp, a.url));
        await Promise.all([pathSummary(node, a), pathSummary(a, node)]);
        throw error;
      });
    await probe(node, a);
    const report = await doctor(node);
    const route = report.peers.find(p => p.fingerprint === a.fp).route;
    if (route !== 'peer_relay') {
      console.log(node.label, route, report.relays.filter(r => r.peer_fp === a.fp).map(r => [r.mode, r.failures]),
        report.cooldowns.filter(c => c.peer_fp === a.fp).map(c => [c.route, c.last_error, c.retry_in_ms]));
    }
    check(route === 'peer_relay', 'new route inactive on ' + node.label);
  }));
  console.log('relay failover and signed URL rotation reached both peers');
}

async function mesh(nodes) {
  await Promise.all(nodes.map(async (node, i) => {
    Object.assign(node, await node.call('start', 'Agent' + node.label));
    const args = ['auth', 'export', '--format', 'json', '--project-id', project, '--ttl-secs', '600'];
    if (!remote) args.push('--endpoint', '127.0.0.1:' + node.peer);
    if (remote && i < 2) node.url = await enableTunnel(node);
    const card = await node.cli(...args);
    check(card.card.fingerprint === node.fp && (!remote || i === 2 || card.tunnel_injected), 'invalid exported card');
    node.card = card.content;
    console.log(node.label, 'ready', !remote ? 'TCP' : i === 2 ? 'outbound only' : 'tunnel');
  }));
  check(new Set(nodes.map(n => n.fp)).size === 3, 'identity collision');
  for (const [i, j] of [[0, 1], [0, 2], [1, 2]]) {
    for (const [from, to] of [[nodes[i], nodes[j]], [nodes[j], nodes[i]]]) {
      const result = await importCard(from, to, from === nodes[j]);
      check(result.fingerprint === to.fp && result.trust_state === 'pinned' && result.session_established, 'pairing failed');
    }
  }
  console.log('three mutual pins installed');
  for (const step of [1, 2]) {
    await Promise.all(nodes.map((node, i) => probe(node, nodes[(i + step) % 3])));
    const posts = await Promise.all(nodes.map(async (node, i) => {
      const to = nodes[(i + step) % 3];
      if (step === 2) check(node.incoming.author_fp === to.fp, 'reply would go to another peer');
      const text = step === 1
        ? 'Tin nhắn ' + node.label + ' → ' + to.label + ' ' + crypto.randomUUID()
        : 'Đã nhận ' + node.incoming.msg_id + ' từ ' + to.label;
      const { msg_id, seq } = step === 1
        ? await node.call('stdio', 'board_post', { ...scope, text, to: to.fp, mentions: ['@' + to.fp] })
        : await node.call('cli', ['message', 'send', '--project-id', project, '--to', to.fp,
          '--ref-seq', String(node.incoming.seq), '--stdin'], text);
      if (step === 1) node.sent = { msg_id, seq };
      return { from: node.fp, to: to.fp, text, msg_id };
    }));
    await Promise.all(nodes.map(async node => {
      const post = posts.find(p => p.to === node.fp);
      const { event } = step === 1
        ? await node.cli('message', 'wait', '--project-id', project, '--mentions-only', '--timeout-s', '20')
        : await node.call('stdio', 'wait', { ...scope, mentions_only: true, since_seq: node.cursor,
            kinds: ['board.post'], timeout_s: 20 });
      check(event?.author_fp === post.from && event.body === post.text, node.label + ' missing addressed event');
      node.cursor = event.seq;
      const { messages } = await node.mcp('board_read', scope);
      const received = messages.filter(row => row.author_fp !== node.fp);
      check(received.length === step && received.some(row => row.msg_id === post.msg_id &&
        JSON.parse(row.body).text === post.text && row.author_fp === post.from), node.label + ' delivery mismatch');
      node.incoming = received.find(row => row.msg_id === post.msg_id);
      if (step === 2) {
        check(post.text.includes(node.sent.msg_id), node.label + ' unmatched reply');
        check(node.incoming.ref_seq === node.sent.seq && event.ref_seq === node.sent.seq,
          node.label + ' replied to wrong local message');
      }
    }));
    console.log('round', step, '3/3 targeted MCP / CLI messages and events');
  }
  await offlineCheck(nodes);
  if (remote) await rotationCheck(nodes);
  for (const node of nodes) {
    const report = await doctor(node);
    check(report.peers.length === 2 && report.peers.every(p => p.last_probe_status === 200), 'probe report mismatch');
    check(report.outbox_pending === 0, node.label + ' pending rows');
    console.log(node.label, report.peers.map(p => p.route).join(' / '), 'pending', report.outbox_pending);
  }
}

if (process.argv.includes('--worker')) {
  await worker();
} else {
  const nodes = [];
  try {
    for (const label of labels) nodes.push(client(label));
    await mesh(nodes);
  } catch (err) {
    console.error('Mesh check failed:', err.message);
    process.exitCode = 1;
  } finally {
    const cleanup = await Promise.allSettled(nodes.map(n => n.close()));
    if (cleanup.some(r => r.status === 'rejected')) {
      console.error('Check worker shutdown');
      process.exitCode = 1;
    }
  }
}
