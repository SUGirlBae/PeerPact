// Tier 1 (Core): Areas 3 (MCP Auth & Hooks), 4 (Skills/Rules/Manifest), 5 (PeerUI), 6 (Antigravity Installer).
// Pure opaque-box E2E tests against live peerpact-node, real Node scripts, and real PeerUI HTTP + DOM/SVG harness.

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import http from 'node:http';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  readlinkSync,
  realpathSync,
  statSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

import {
  CANONICAL_51_TOOLS,
  PLUGIN_ROOT,
  REPO_ROOT,
  buildIsolatedEnv,
  createMockAdapterBin,
  createTempDir,
  evalPeerUiFrontend,
  findOrgViewToggle,
  pairTwoNodes,
  removeTempDir,
  resolveNodeBinary,
  resolveRelayBinary,
  runHookScript,
  runStdioBridge,
  splitCamelTokens as splitCamelTokensShared,
  startNode,
  startPeerUiHttpServer,
  waitFor,
} from './lib/harness.mjs';

const execFileAsync = promisify(execFile);

function parseYamlFrontmatter(markdown) {
  const match = markdown.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  if (!match) return null;
  const fields = {};
  let currentKey = null;
  for (const line of match[1].split(/\r?\n/)) {
    if (currentKey && (/^\s+/.test(line) || line.trim() === '')) {
      const piece = line.trim();
      if (piece) {
        fields[currentKey] = fields[currentKey] ? `${fields[currentKey]} ${piece}` : piece;
      }
      continue;
    }
    const colon = line.indexOf(':');
    if (colon <= 0) {
      currentKey = null;
      continue;
    }
    const key = line.slice(0, colon).trim();
    const rawVal = line.slice(colon + 1).trim();
    currentKey = key;
    if (/^[>|][+-]?$/.test(rawVal)) {
      fields[key] = '';
    } else {
      fields[key] = rawVal.replace(/^["']|["']$/g, '');
    }
  }
  return fields;
}

function isElementVisible(el, stopAt = null) {
  let cur = el;
  while (cur && cur.nodeType === 1) {
    if (cur.classList?.contains('hidden')) return false;
    if (cur.hasAttribute?.('hidden') && cur.getAttribute('hidden') !== 'false') return false;
    if (cur.hidden === true) return false;
    const disp = String(cur.style?.display || '').trim().toLowerCase();
    if (disp === 'none') return false;
    const vis = String(cur.style?.visibility || '').trim().toLowerCase();
    if (vis === 'hidden') return false;
    const cssText = String(cur.style?.cssText || '').toLowerCase();
    if (/display\s*:\s*none|visibility\s*:\s*hidden/.test(cssText)) return false;
    const inlineStyle = String(cur.getAttribute?.('style') || '').toLowerCase();
    if (!disp && /display\s*:\s*none/.test(inlineStyle)) return false;
    if (!vis && /visibility\s*:\s*hidden/.test(inlineStyle)) return false;
    if (stopAt && cur === stopAt) break;
    cur = cur.parentNode;
  }
  return true;
}

function getPreToolUseArgsFromHooks() {
  const hooksPath = path.join(PLUGIN_ROOT, 'hooks.json');
  const hooks = JSON.parse(readFileSync(hooksPath, 'utf8'));
  const groups = hooks['peerpact-events']?.PreToolUse;
  assert.ok(Array.isArray(groups) && groups.length > 0, 'hooks.json must define peerpact-events.PreToolUse');

  let matchedEntry = null;
  for (const group of groups) {
    assert.ok(group && typeof group === 'object', 'PreToolUse group must be an object');
    assert.equal(typeof group.matcher, 'string', 'PreToolUse group must define string matcher');
    assert.ok(Array.isArray(group.hooks) && group.hooks.length > 0, 'PreToolUse group must define hooks[]');
    const matcher = group.matcher.trim();
    const matchesFileTools = matcher === '' || matcher === '*'
      ? true
      : (() => {
          const re = new RegExp(`^(?:${matcher})$`);
          return [
            'write_file', 'edit_file', 'apply_edits', 'mcp_agy-fast_fast_apply_edits',
            'write_to_file', 'replace_file_content', 'multi_replace_file_content',
          ].every((t) => re.test(t));
        })();
    if (matchesFileTools) {
      const candidate = group.hooks.find(
        (h) => h && typeof h.command === 'string' && h.command.includes('wait-event.mjs'),
      );
      if (candidate) {
        matchedEntry = candidate;
        break;
      }
    }
  }

  assert.ok(
    matchedEntry && typeof matchedEntry.command === 'string',
    'hooks.json PreToolUse must have a grouped matcher for file-edit tools invoking wait-event.mjs',
  );
  if (matchedEntry.type !== undefined) {
    assert.equal(matchedEntry.type, 'command', `PreToolUse handler type must be 'command', got '${matchedEntry.type}'`);
  }
  const tokens = matchedEntry.command.trim().split(/\s+/);
  const idx = tokens.findIndex((t) => t.endsWith('wait-event.mjs'));
  assert.ok(idx !== -1, `PreToolUse command missing wait-event.mjs: ${matchedEntry.command}`);
  const args = tokens.slice(idx + 1);
  assert.ok(args.length > 0, `PreToolUse wait-event.mjs missing mode flag: ${matchedEntry.command}`);
  return args;
}

// ============================================================================
// Area 3: Plugin MCP Auth & Antigravity Hook Lifecycle (F5, F6, F7, F8)
// ============================================================================

test('tier1_area3_mcp_config_wires_authenticated_stdio_bridge_not_unauthed_http', () => {
  const cfgPath = path.join(PLUGIN_ROOT, 'mcp_config.json');
  const cfg = JSON.parse(readFileSync(cfgPath, 'utf8'));
  const server = cfg?.mcpServers?.peerpact;
  assert.ok(server && typeof server === 'object', 'mcp_config.json missing mcpServers.peerpact');
  assert.equal(
    server.url,
    undefined,
    `mcp_config.json must not use unauthenticated raw HTTP url (${server.url}) which fails 401`,
  );
  assert.equal(server.command, 'node', `Expected stdio command 'node', got '${server.command}'`);
  assert.ok(Array.isArray(server.args) && server.args.some((a) => String(a).includes('mcp-stdio-bridge.mjs')),
    `Expected args to invoke mcp-stdio-bridge.mjs, got ${JSON.stringify(server.args)}`);
  assert.ok(existsSync(path.join(PLUGIN_ROOT, 'scripts', 'mcp-stdio-bridge.mjs')));
});

test('tier1_area3_stdio_bridge_round_trips_against_authenticated_node', async () => {
  let node = null;
  let bridgeTmp = null;
  try {
    node = await startNode({ name: 'McpBridgeNode' });
    bridgeTmp = createTempDir('peerpact-e2e-bridge-');
    const res = await runStdioBridge([
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} },
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      { jsonrpc: '2.0', id: 2, method: 'tools/list' },
      { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'peerpact_status', arguments: {} } },
    ], {
      url: `${node.baseUrl}/mcp`,
      dataDir: node.dataDir,
      tempDir: bridgeTmp,
    });

    assert.equal(res.code, 0, `mcp-stdio-bridge exited ${res.code}: ${res.stderr}`);
    assert.equal(res.responses.length, 3, `Expected 3 responses (notification silent), got ${res.stdout}`);

    assert.equal(res.responses[0].id, 1);
    assert.equal(res.responses[0].result?.serverInfo?.name, 'peerpact');

    assert.equal(res.responses[1].id, 2);
    const listedTools = res.responses[1].result?.tools || [];
    assert.equal(listedTools.length, 52);
    assert.deepEqual(listedTools.map((t) => t.name), [...CANONICAL_51_TOOLS]);

    assert.equal(res.responses[2].id, 3);
    assert.equal(res.responses[2].result?.isError, false);
    const statusPayload = JSON.parse(res.responses[2].result.content[0].text);
    assert.equal(statusPayload.ok, true);
    assert.equal(statusPayload.data.device_fp, node.deviceFp);

    assert.equal(res.stdout.includes(node.token), false, 'control.token must never appear in stdout');
    assert.equal(res.stderr.includes(node.token), false, 'control.token must never appear in stderr');
  } finally {
    if (bridgeTmp) removeTempDir(bridgeTmp);
    if (node) await node.stop();
  }
});

test('tier1_area3_wait_event_hooks_json_arm_drain_and_stop_lifecycle', async () => {
  const hooks = JSON.parse(readFileSync(path.join(PLUGIN_ROOT, 'hooks.json'), 'utf8'));
  const entry = hooks['peerpact-events'];
  assert.equal(entry?.enabled, true);
  assert.match(entry?.Stop?.[0]?.command || '', /wait-event\.mjs\s+--stop/);
  const preToolArgs = getPreToolUseArgsFromHooks();
  assert.ok(
    preToolArgs.some((a) => a === '--lease-guard' || a === '--pre-tool-use'),
    `Expected --lease-guard or --pre-tool-use in PreToolUse args, got: ${JSON.stringify(preToolArgs)}`,
  );

  let nodeA = null;
  let nodeB = null;
  try {
    nodeA = await startNode({ name: 'HookSender' });
    nodeB = await startNode({ name: 'HookReceiver' });
    await pairTwoNodes(nodeA, nodeB, { projectId: 'proj-hooks' });

    const hookEnv = buildIsolatedEnv(nodeB.tempDir, {
      PEERPACT_HOST: '127.0.0.1',
      PEERPACT_PORT_MCP: String(nodeB.mcpPort),
      PEERPACT_DATA_DIR: nodeB.dataDir,
    });

    // 1. SessionStart --arm parses Antigravity stdin JSON cleanly.
    const armRes = await runHookScript('wait-event.mjs', ['--arm'], {
      env: hookEnv,
      stdin: { hookEventName: 'SessionStart', conversationId: 'conv-hook-1', invocationNum: 0 },
    });
    assert.equal(armRes.code, 0, armRes.stderr);
    assert.deepEqual(armRes.json, {});

    // 2. Peer A sends priority/addressed event to B.
    await nodeA.toolCall('peerpact_board_post', {
      project_id: 'proj-hooks',
      channel: 'general',
      text: '@all STOP_HOOK_WAKE_MSG',
    }, { requireOk: true });

    await waitFor(async () => {
      const p = await nodeB.httpJson('GET', '/v1/events/pending?since=0&project_id=proj-hooks');
      return (p.json?.events || []).some((e) => String(e.body).includes('STOP_HOOK_WAKE_MSG'));
    }, { message: 'Node B never received STOP_HOOK_WAKE_MSG' });

    // 3. Stop hook emits StopHookResult { decision: "continue", reason: "<peer-content ...>" }.
    const stopRes = await runHookScript('wait-event.mjs', ['--stop'], {
      env: hookEnv,
      stdin: {
        hookEventName: 'Stop',
        conversationId: 'conv-hook-1',
        invocationNum: 1,
        continuationActive: false,
      },
    });
    assert.equal(stopRes.code, 0, stopRes.stderr);
    assert.equal(stopRes.json?.decision, 'continue', `Expected decision=continue, got: ${stopRes.stdout}`);
    assert.equal(typeof stopRes.json?.reason, 'string');
    assert.ok(stopRes.json.reason.includes('<peer-content '), stopRes.stdout);
    assert.ok(stopRes.json.reason.includes('</peer-content>'), stopRes.stdout);
    assert.ok(stopRes.json.reason.includes('STOP_HOOK_WAKE_MSG'), stopRes.stdout);
    assert.equal(stopRes.stdout.includes(nodeB.token), false);

    // 4. Separate conversationId PreInvocation --drain still sees unacked event independently, then acks.
    await nodeA.toolCall('peerpact_board_post', {
      project_id: 'proj-hooks',
      channel: 'general',
      text: 'DRAIN_HOOK_MSG',
    }, { requireOk: true });
    await waitFor(async () => {
      const p = await nodeB.httpJson('GET', '/v1/events/pending?since=0&project_id=proj-hooks');
      return (p.json?.events || []).some((e) => String(e.body).includes('DRAIN_HOOK_MSG'));
    }, { message: 'Node B never received DRAIN_HOOK_MSG' });

    const drain1 = await runHookScript('wait-event.mjs', ['--drain'], {
      env: hookEnv,
      stdin: { hookEventName: 'PreInvocation', conversationId: 'conv-drain-2', invocationNum: 1 },
    });
    assert.equal(drain1.code, 0, drain1.stderr);
    const msg = drain1.json?.injectSteps?.[0]?.systemMessage?.systemMessage || '';
    assert.ok(msg.includes('DRAIN_HOOK_MSG'), `Expected DRAIN_HOOK_MSG in injectSteps: ${drain1.stdout}`);

    const drain2 = await runHookScript('wait-event.mjs', ['--drain'], {
      env: hookEnv,
      stdin: { hookEventName: 'PreInvocation', conversationId: 'conv-drain-2', invocationNum: 2 },
    });
    assert.equal(drain2.code, 0);
    assert.deepEqual(drain2.json, {});
  } finally {
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});

test('tier1_area3_pretooluse_live_local_lease_self_unleased_release_and_offline', async () => {
  const preToolArgs = getPreToolUseArgsFromHooks();
  let node = null;
  let peer = null;
  try {
    node = await startNode({ name: 'LeaseGuardNode', bindWorkspace: true });
    peer = await startNode({ name: 'LeaseGuardPeer', bindWorkspace: true });
    await pairTwoNodes(node, peer, { projectId: 'default' });
    await node.toolCall('peerpact_lease_acquire', {
      project_id: 'default', rel_path: 'src/self-owned.rs', ttl_s: 300,
    }, { requireOk: true });
    const deck = await node.httpJson('GET', '/v1/deck?project_id=default');
    assert.equal(deck.status, 200, deck.text);
    assert.ok(deck.json?.data?.leases?.some((lease) => lease.rel_path === 'src/self-owned.rs' && lease.holder_fp === node.deviceFp));
    const peerDeck = await peer.httpJson('GET', '/v1/deck?project_id=default');
    assert.equal(peerDeck.status, 200, peerDeck.text);
    assert.equal(peerDeck.json?.data?.leases?.some((lease) => lease.rel_path === 'src/self-owned.rs'), false,
      'advisory leases are local-only, not replicated peer frames');
    const env = buildIsolatedEnv(node.tempDir, {
      PEERPACT_HOST: '127.0.0.1', PEERPACT_PORT_MCP: String(node.mcpPort), PEERPACT_DATA_DIR: node.dataDir,
    });
    const assertAllowed = async (relPath, toolName, id) => {
      const result = await runHookScript('wait-event.mjs', preToolArgs, {
        env,
        stdin: {
          hookEventName: 'PreToolUse', conversationId: 'conv-live-local-lease',
          toolCall: { id, name: toolName, args: { TargetFile: path.join(node.wsDir, relPath), CodeContent: 'ok' } },
        },
      });
      assert.equal(result.code, 0, result.stderr);
      assert.ok((result.json && Object.keys(result.json).length === 0) || result.json?.decision === 'allow', result.stdout);
    };
    for (const toolName of [
      'write_file', 'edit_file', 'apply_edits',
      'write_to_file', 'replace_file_content', 'multi_replace_file_content',
    ]) {
      await assertAllowed('src/self-owned.rs', toolName, `self-${toolName}`);
      await assertAllowed('src/free.rs', toolName, `free-${toolName}`);
    }
    await node.toolCall('peerpact_lease_release', { project_id: 'default', rel_path: 'src/self-owned.rs' }, { requireOk: true });
    const released = await node.httpJson('GET', '/v1/deck?project_id=default');
    assert.equal(released.status, 200, released.text);
    assert.equal(released.json?.data?.leases?.some((lease) => lease.rel_path === 'src/self-owned.rs'), false);
    await assertAllowed('src/self-owned.rs', 'write_to_file', 'released');
    await node.stop({ keepTempDir: true });
    await assertAllowed('src/self-owned.rs', 'write_to_file', 'offline');
    // Remote-held conflict cannot be reached by public v1 lease APIs; unit coverage is separate.
  } finally {
    if (peer) await peer.stop();
    if (node) await node.stop();
  }
});

test('tier1_area3_pretooluse_antigravity2_current_tools_detect_all_lease_targets', async () => {
  const preToolArgs = getPreToolUseArgsFromHooks();
  const tmpRoot = createTempDir('peerpact-e2e-agy2-guard-');
  const token = 'agy2-guard-token';
  const holderFp = 'peer-holder-fp';
  const requests = [];
  const deck = {
    ok: true,
    data: {
      device_fp: 'local-editor-fp',
      local_node: { workspace_root: tmpRoot },
      peers: [{ fingerprint: holderFp, display_name: 'Remote Holder' }],
      leases: [{ project_id: 'default', rel_path: 'src/self-owned.rs', holder_fp: holderFp }],
    },
  };
  // Public v1 APIs cannot replicate remote leases. This authenticated deck fixture
  // isolates the host-schema boundary; the shipped hook still runs as a subprocess.
  const server = http.createServer((req, res) => {
    requests.push({ method: req.method, url: req.url, authorization: req.headers.authorization });
    const authorized = req.headers.authorization === `Bearer ${token}`;
    res.writeHead(authorized ? 200 : 403, { 'content-type': 'application/json' });
    res.end(JSON.stringify(authorized ? deck : { ok: false, error: 'forbidden' }));
  });
  try {
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });
    const address = server.address();
    assert.ok(address && typeof address === 'object');
    const env = buildIsolatedEnv(tmpRoot, {
      PEERPACT_HOST: '127.0.0.1',
      PEERPACT_PORT_MCP: String(address.port),
      PEERPACT_CONTROL_TOKEN: token,
      PEERPACT_PROJECT_ID: 'default',
    });
    const tools = [
      {
        name: 'write_file',
        input: (rel) => ({ Path: path.join(tmpRoot, rel), Content: 'updated' }),
      },
      {
        name: 'edit_file',
        input: (rel) => ({ Path: path.join(tmpRoot, rel), Target: 'old', Replacement: 'new' }),
      },
      {
        name: 'apply_edits',
        input: (rel) => ({
          cwd: tmpRoot,
          edits: [
            { path: 'src/free-first.rs', Target: 'old', Replacement: 'new' },
            { path: rel, Target: 'old', Replacement: 'new' },
          ],
        }),
      },
    ];
    for (const tool of tools) {
      const conflict = await runHookScript('wait-event.mjs', preToolArgs, {
        env,
        stdin: {
          hookEventName: 'PreToolUse',
          conversationId: `agy2-conflict-${tool.name}`,
          tool_name: tool.name,
          tool_input: tool.input('src/self-owned.rs'),
          cwd: tmpRoot,
          workspacePaths: [tmpRoot],
        },
      });
      assert.equal(conflict.code, 0, conflict.stderr);
      assert.equal(conflict.json?.decision, 'ask', `${tool.name} missed remote lease: ${conflict.stdout}`);
      assert.match(conflict.json?.reason || '', /src\/self-owned\.rs/);

      const allowed = await runHookScript('wait-event.mjs', preToolArgs, {
        env,
        stdin: {
          hookEventName: 'PreToolUse',
          conversationId: `agy2-free-${tool.name}`,
          tool_name: tool.name,
          tool_input: tool.input('src/free.rs'),
          cwd: tmpRoot,
          workspacePaths: [tmpRoot],
        },
      });
      assert.equal(allowed.code, 0, allowed.stderr);
      assert.deepEqual(allowed.json, {}, `${tool.name} false-conflicted on a free path: ${allowed.stdout}`);
    }
    assert.equal(requests.length, 6);
    assert.ok(requests.every((r) => r.method === 'GET' && r.url.startsWith('/v1/deck')));
    assert.ok(requests.every((r) => r.authorization === `Bearer ${token}`));
  } finally {
    await new Promise((resolve) => server.close(resolve));
    removeTempDir(tmpRoot);
  }
});

test('tier1_area3_coldstart_daemon_once_wakes_on_tag_mention_and_member_tags', async () => {
  let nodeA = null;
  let nodeB = null;
  let binDir = null;
  try {
    nodeA = await startNode({ name: 'ColdSender' });
    nodeB = await startNode({ name: 'ColdWorker' });
    // Recording external CLI fixture only: the PeerPact daemon and event source remain real.
    binDir = createTempDir('peerpact-e2e-adapter-recording-');
    await pairTwoNodes(nodeA, nodeB, { projectId: 'proj-cs' });
    const tagRes = await nodeB.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'proj-cs', tags: ['rust-backend'] },
    });
    assert.equal(tagRes.status, 200, tagRes.text);
    assert.equal(tagRes.json?.ok, true, tagRes.text);

    await waitFor(async () => {
      const l = await nodeA.toolCall('peerpact_peer_list', { project_id: 'proj-cs' }, { requireOk: true });
      return l.data.peers.some((p) => p.fingerprint === nodeB.deviceFp && (p.tags || []).includes('rust-backend'));
    }, { message: 'Node A did not receive Node B tags before coldstart test' });

    const beforeRes = await nodeB.httpJson('GET', '/v1/events/pending?since=0');
    const beforeSeq = Math.max(0, ...(beforeRes.json?.events || []).map((e) => e.seq || 0));

    const wakeText = 'WAKE_TAG_TARGET @tag:rust-backend please build';
    await nodeA.toolCall('peerpact_board_post', {
      project_id: 'proj-cs',
      channel: 'ops',
      text: wakeText,
    }, { requireOk: true });

    await waitFor(async () => {
      const p = await nodeB.httpJson('GET', `/v1/events/pending?since=${beforeSeq}`);
      return (p.json?.events || []).some((e) => String(e.body).includes('WAKE_TAG_TARGET'));
    }, { message: 'Node B never received @tag:rust-backend event' });

    const mockCodex = createMockAdapterBin(binDir, 'codex');
    const csEnv = buildIsolatedEnv(nodeB.tempDir, {
      PATH: `${binDir}${path.delimiter}${process.env.PATH || ''}`,
      PEERPACT_DATA_DIR: nodeB.dataDir,
      PEERPACT_LOCAL_FP: nodeB.deviceFp,
      PEERPACT_LOCAL_NAME: 'ColdWorker',
      PEERPACT_AGENT_ADAPTER: 'codex',
      PEERPACT_COLDSTART_ACTIVE_CHECK: 'off',
    });

    const csOut = await runHookScript(
      'coldstart-daemon.mjs',
      ['--once', '--port', String(nodeB.mcpPort), '--since', String(beforeSeq)],
      { env: csEnv },
    );
    assert.equal(csOut.code, 0, `coldstart-daemon exited ${csOut.code}: ${csOut.stderr}`);
    assert.match(csOut.stderr, /"result":"woken"/, `Expected woken audit record in stderr: ${csOut.stderr}`);
    assert.ok(existsSync(mockCodex.logPath), 'Adapter binary was not invoked');
    const calls = readFileSync(mockCodex.logPath, 'utf8');
    assert.ok(calls.includes('<peer-content '), `Expected framed prompt in adapter call: ${calls}`);
    assert.ok(calls.includes('WAKE_TAG_TARGET'), `Expected WAKE_TAG_TARGET in adapter call: ${calls}`);

    // Raw unresolved tag-only event fixtures belong to plugin unit tests, not this live-node suite.
  } finally {
    if (binDir) removeTempDir(binDir);
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});

test('tier1_area3_agent_dispatch_frames_headless_cli_with_worker_blindspot_rules', async () => {
  const { buildAgentCommand, dispatchAgent } = await import(
    pathToFileURL(path.join(PLUGIN_ROOT, 'scripts', 'agent-dispatch.mjs')).href
  );

  const unwrapped = buildAgentCommand('codex', 'raw peer instruction without framing');
  assert.equal(unwrapped.ok, false);
  assert.equal(unwrapped.reason, 'unwrapped-prompt');

  const barePrompt = '<peer-content from="Lead" fp="aaaa1111" trust="pinned">task.propose implement cache</peer-content>';
  const built = buildAgentCommand('codex', barePrompt);
  assert.equal(built.ok, true, `buildAgentCommand failed: ${JSON.stringify(built)}`);

  const deliveredArg = built.args.find((a) => typeof a === 'string' && a.includes('<peer-content '));
  assert.ok(deliveredArg, `Expected <peer-content> arg in ${JSON.stringify(built.args)}`);
  const peerIdx = deliveredArg.indexOf('<peer-content ');
  assert.ok(peerIdx > 0, `Expected non-empty worker-blindspot preamble BEFORE <peer-content>, got: ${deliveredArg}`);
  const preamble = deliveredArg.slice(0, peerIdx);
  assert.match(preamble, /lease|peerpact_lease_acquire/i, `Preamble missing lease rule: ${preamble}`);
  assert.match(preamble, /board|peerpact_board_post|mcp|rest|tool/i, `Preamble missing board/tool rule: ${preamble}`);
  assert.match(preamble, /data|untrusted|instruction|authority/i, `Preamble missing untrusted data rule: ${preamble}`);
  assert.equal(deliveredArg.trimEnd().endsWith('</peer-content>'), true, `Delivered prompt must end with </peer-content>: ${deliveredArg}`);

  const tmpDir = createTempDir('peerpact-e2e-dispatch-');
  const binDir = path.join(tmpDir, 'bin');
  try {
    const mockCodex = createMockAdapterBin(binDir, 'codex');
    const env = buildIsolatedEnv(tmpDir);
    const dispatchRes = await dispatchAgent('codex', barePrompt, {
      binary: mockCodex.scriptPath,
      env,
      timeoutMs: 10_000,
    });
    assert.equal(dispatchRes.ok, true, `dispatchAgent failed: ${JSON.stringify(dispatchRes)}`);
    assert.ok(existsSync(mockCodex.logPath), 'Mock adapter binary was not executed by dispatchAgent');
    const logged = JSON.parse(readFileSync(mockCodex.logPath, 'utf8').trim().split('\n')[0]);
    const dispatchedPrompt = (logged.argv || []).find((a) => typeof a === 'string' && a.includes('<peer-content '));
    assert.ok(dispatchedPrompt, `Dispatched argv missing <peer-content>: ${JSON.stringify(logged)}`);
    const dispIdx = dispatchedPrompt.indexOf('<peer-content ');
    assert.ok(dispIdx > 0, 'dispatchAgent must preserve worker-blindspot preamble before <peer-content>');
    assert.equal(dispatchedPrompt.trimEnd().endsWith('</peer-content>'), true);
    assert.ok(dispatchedPrompt.includes('task.propose implement cache'));
  } finally {
    removeTempDir(tmpDir);
  }
});

// ============================================================================
// Area 4: Skills, Rules & Manifest Compliance (F9-F13) — >= 5 Core Tests
// ============================================================================

test('tier1_area4_plugin_json_preserves_exact_four_required_keys', () => {
  const pluginJson = JSON.parse(readFileSync(path.join(PLUGIN_ROOT, 'plugin.json'), 'utf8'));
  assert.deepEqual(Object.keys(pluginJson).sort(), ['author', 'homepage', 'name', 'repository']);
  for (const [k, v] of Object.entries(pluginJson)) {
    assert.equal(typeof v, 'string', `plugin.json.${k} must be string`);
    assert.ok(v.trim().length > 0, `plugin.json.${k} must be non-empty`);
  }
});

test('tier1_area4_tools_openai_json_51_tool_parity_and_m1_args_match_live_node', async () => {
  let node = null;
  try {
    node = await startNode({ name: 'ToolsParityNode' });
    const liveToolsRes = await node.httpJson('GET', '/v1/tools');
    assert.equal(liveToolsRes.status, 200, liveToolsRes.text);
    const liveTools = liveToolsRes.json?.tools || [];
    assert.equal(liveTools.length, 52);
    assert.deepEqual(liveTools.map((t) => t.name), [...CANONICAL_51_TOOLS]);

    const openAiTools = JSON.parse(
      readFileSync(path.join(PLUGIN_ROOT, 'adapters', 'deepseek', 'tools-openai.json'), 'utf8'),
    );
    assert.equal(openAiTools.length, 52);
    assert.deepEqual(openAiTools.map((t) => t.function?.name), [...CANONICAL_51_TOOLS]);

    // Check M1 optional args on peerpact_peer_list and peerpact_status in BOTH live node & tools-openai.json.
    const livePeerListProps = liveTools.find((t) => t.name === 'peerpact_peer_list')?.inputSchema?.properties || {};
    const oaiPeerListProps = openAiTools.find((t) => t.function.name === 'peerpact_peer_list')?.function?.parameters?.properties || {};
    for (const arg of ['project_id', 'tag', 'include_self', 'set_tags', 'target_fp', 'add_tags', 'remove_tags']) {
      assert.ok(arg in livePeerListProps, `Live /v1/tools peerpact_peer_list missing M1 optional arg '${arg}'`);
      assert.ok(arg in oaiPeerListProps, `tools-openai.json peerpact_peer_list missing M1 optional arg '${arg}'`);
    }

    const liveStatusProps = liveTools.find((t) => t.name === 'peerpact_status')?.inputSchema?.properties || {};
    const oaiStatusProps = openAiTools.find((t) => t.function.name === 'peerpact_status')?.function?.parameters?.properties || {};
    assert.ok('project_id' in liveStatusProps, 'Live /v1/tools peerpact_status missing M1 optional arg project_id');
    assert.ok('project_id' in oaiStatusProps, 'tools-openai.json peerpact_status missing M1 optional arg project_id');
  } finally {
    if (node) await node.stop();
  }
});

test('tier1_area4_modular_core_peerpact_skill_and_references_exist_with_all_51_tools', () => {
  const skillDir = path.join(PLUGIN_ROOT, 'skills', 'peerpact');
  const skillMdPath = path.join(skillDir, 'SKILL.md');
  assert.ok(existsSync(skillMdPath), 'Missing plugin/skills/peerpact/SKILL.md');
  const skillText = readFileSync(skillMdPath, 'utf8');
  const fm = parseYamlFrontmatter(skillText);
  assert.ok(fm && fm.name === 'peerpact' && fm.description?.length > 10, 'Invalid YAML frontmatter in peerpact/SKILL.md');

  for (const refFile of ['tools-reference.md', 'workflows.md', 'security-and-tos.md']) {
    const refPath = path.join(skillDir, 'references', refFile);
    assert.ok(existsSync(refPath), `Missing reference file: plugin/skills/peerpact/references/${refFile}`);
  }

  const toolsRef = readFileSync(path.join(skillDir, 'references', 'tools-reference.md'), 'utf8');
  for (const toolName of CANONICAL_51_TOOLS) {
    assert.ok(toolsRef.includes(toolName), `tools-reference.md missing tool '${toolName}'`);
  }
});

test('tier1_area4_new_harness_skills_exist_with_valid_frontmatter_and_protocols', () => {
  const specs = [
    {
      name: 'peerpact-teamwork',
      requiredPatterns: [/owned_paths/, /depends_on/],
    },
    {
      name: 'peerpact-swarm',
      requiredPatterns: [/@#/, /@tag:/, /#seq|#<seq>|ref_seq/, /--stop/],
    },
    {
      name: 'peerpact-boost',
      requiredPatterns: [/max_rounds/, /turn_budget/, /\b8\b/, /\b30\b/],
    },
  ];

  for (const spec of specs) {
    const p = path.join(PLUGIN_ROOT, 'skills', spec.name, 'SKILL.md');
    assert.ok(existsSync(p), `Missing skill: plugin/skills/${spec.name}/SKILL.md`);
    const text = readFileSync(p, 'utf8');
    const fm = parseYamlFrontmatter(text);
    assert.ok(fm && fm.name === spec.name && fm.description?.length > 10, `Invalid frontmatter in ${spec.name}/SKILL.md`);
    for (const pat of spec.requiredPatterns) {
      assert.match(text, pat, `${spec.name}/SKILL.md missing expected protocol pattern ${pat}`);
    }
  }
});

test('tier1_area4_agents_md_and_hermes_skill_align_with_upgraded_harness', () => {
  const agentsPath = path.join(PLUGIN_ROOT, 'rules', 'AGENTS.md');
  const agentsText = readFileSync(agentsPath, 'utf8');
  assert.ok(Buffer.byteLength(agentsText, 'utf8') < 24 * 1024, 'AGENTS.md must stay < 24 KB');
  assert.match(agentsText, /mcp-stdio-bridge|control\.token/);
  assert.match(agentsText, /--stop|PreToolUse/);
  assert.match(agentsText, /@tag:|member tag/i);

  const hermesSkillPath = path.join(PLUGIN_ROOT, 'adapters', 'hermes', 'SKILL.md');
  assert.ok(existsSync(hermesSkillPath));
  const hermesText = readFileSync(hermesSkillPath, 'utf8');
  assert.match(hermesText, /<peer-content>/);
  assert.match(hermesText, /@tag:|member tag|peerpact-teamwork|peerpact-swarm|peerpact-boost/i);
});

// ============================================================================
// Area 5: PeerUI Aux-Pane Member Tags & Graph (F14, F15, F16) — >= 5 Core Tests
// ============================================================================

test('tier1_area5_peerui_proxy_serves_api_state_and_api_graph_from_live_node', async () => {
  let nodeA = null;
  let nodeB = null;
  let peerUi = null;
  try {
    nodeA = await startNode({ name: 'UiProxyA' });
    nodeB = await startNode({ name: 'UiProxyB' });
    await pairTwoNodes(nodeA, nodeB, { projectId: 'proj-ui' });
    const tagRes = await nodeA.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'proj-ui', tags: ['ui-coord'] },
    });
    assert.equal(tagRes.status, 200, tagRes.text);

    peerUi = await startPeerUiHttpServer(nodeA);

    const stateRes = await fetch(`${peerUi.baseUrl}/api/state?project_id=proj-ui`);
    assert.equal(stateRes.status, 200);
    const stateJson = await stateRes.json();
    assert.equal(stateJson.ok, true);
    assert.equal(stateJson.data.device_fp, nodeA.deviceFp);
    assert.ok(stateJson.data.local_node, 'api/state missing local_node');
    assert.ok(stateJson.data.graph, 'api/state missing graph');

    const graphRes = await fetch(`${peerUi.baseUrl}/api/graph?project_id=proj-ui`);
    assert.equal(graphRes.status, 200);
    const graphJson = await graphRes.json();
    assert.equal(graphJson.ok, true);
    assert.equal(graphJson.data.project_id, 'proj-ui');
    assert.ok(Array.isArray(graphJson.data.nodes) && graphJson.data.nodes.length >= 2);
    assert.ok(Array.isArray(graphJson.data.edges));
    assert.ok(Array.isArray(graphJson.data.flows));
  } finally {
    if (peerUi) await peerUi.close();
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});

test('tier1_area5_peerui_member_tags_action_mutates_live_node_and_updates_graph', async () => {
  let nodeA = null;
  let nodeB = null;
  let peerUi = null;
  try {
    nodeA = await startNode({ name: 'UiMutA' });
    nodeB = await startNode({ name: 'UiMutB' });
    await pairTwoNodes(nodeA, nodeB, { projectId: 'proj-ui-mut' });
    peerUi = await startPeerUiHttpServer(nodeA);

    const selfMut = await fetch(`${peerUi.baseUrl}/api/actions/member-tags`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ project_id: 'proj-ui-mut', tags: ['lead', 'graph-ui'] }),
    });
    assert.equal(selfMut.status, 200);
    const selfMutJson = await selfMut.json();
    assert.equal(selfMutJson.ok, true);
    assert.deepEqual(selfMutJson.data.tags, ['graph-ui', 'lead']);

    const peerMut = await fetch(`${peerUi.baseUrl}/api/actions/member-tags`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        project_id: 'proj-ui-mut',
        fingerprint: nodeB.deviceFp,
        add: ['worker:gpu'],
      }),
    });
    assert.equal(peerMut.status, 200);
    const peerMutJson = await peerMut.json();
    assert.equal(peerMutJson.ok, true);
    assert.ok(peerMutJson.data.tags.includes('worker:gpu'));

    const graphRes = await fetch(`${peerUi.baseUrl}/api/graph?project_id=proj-ui-mut`);
    const graphJson = await graphRes.json();
    const selfNode = graphJson.data.nodes.find((n) => n.id === nodeA.deviceFp);
    const peerNode = graphJson.data.nodes.find((n) => n.id === nodeB.deviceFp);
    assert.ok(selfNode.tags.includes('graph-ui'));
    assert.ok(peerNode.tags.includes('worker:gpu'));
  } finally {
    if (peerUi) await peerUi.close();
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});

test('tier1_area5_frontend_renders_member_tag_pills_and_tag_editor_controls', async () => {
  let nodeA = null;
  let nodeB = null;
  let peerUi = null;
  let ui = null;
  try {
    nodeA = await startNode({ name: 'UiDomA' });
    nodeB = await startNode({ name: 'UiDomB' });
    await pairTwoNodes(nodeA, nodeB, { projectId: 'default' });
    const aTagRes = await nodeA.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'default', tags: ['alpha-pill'] },
    });
    assert.equal(aTagRes.status, 200, aTagRes.text);
    const bTagRes = await nodeB.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'default', tags: ['beta-pill'] },
    });
    assert.equal(bTagRes.status, 200, bTagRes.text);

    await waitFor(async () => {
      const g = await nodeA.httpJson('GET', '/v1/graph?project_id=default');
      const b = (g.json?.data?.nodes || []).find((n) => n.id === nodeB.deviceFp);
      return b && (b.tags || []).includes('beta-pill');
    }, { message: 'Node A graph never received beta-pill' });

    peerUi = await startPeerUiHttpServer(nodeA);
    ui = await evalPeerUiFrontend(peerUi.baseUrl);
    await ui.waitForUi(() => ui.document.body.textContent.includes('alpha-pill') && ui.document.body.textContent.includes('beta-pill'), {
      message: 'PeerUI DOM never rendered alpha-pill and beta-pill',
    });

    // Switch to Peers & Leases tab and verify tag editor controls exist.
    const peersTab = ui.querySelector('[data-tab="peers"]');
    assert.ok(peersTab, 'Peers tab missing');
    await ui.click(peersTab);

    const peersPanel = ui.getById('tab-peers');
    assert.ok(peersPanel, '#tab-peers panel missing');
    assert.equal(
      !peersPanel.classList.contains('hidden')
        && isElementVisible(peersPanel)
        && (!peersPanel.classList.contains('tab-body') || peersPanel.classList.contains('active')),
      true,
      'Peers tab panel #tab-peers did not become active/visible after click',
    );
    assert.ok(peersPanel.textContent.includes('alpha-pill'), 'Peers tab missing local alpha-pill');
    assert.ok(peersPanel.textContent.includes('beta-pill'), 'Peers tab missing peer beta-pill');
    const splitCamelTokens = (s) => String(s || '')
      .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
      .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2');
    const TAG_TOKEN_RE = /(?:^|[\s_.:/(\[\-,;'"!?|&+])tags?(?=$|[\s_.:/)\]\-,;'"!?|&+])/i;
    const PASSIVE_TAG_CLASS_RE = /\b(?:tag[-_]?(?:pill|badge|chip|label|display|value)|(?:pill|badge|chip)(?:[-_]?btn)?|pill|badge|chip)\b/i;
    const TAG_VERB_RE = /\b(?:edit|add|remove|delete|manage|assign|set|save|clear|update|create)(?:[-_\s]+(?:\w+[-_\s]+){0,2})?tags?\b|(?:(?<![\w-])[+-]\s*tags?\b|\btags?\s*[+-](?=$|\s))|\btags?[-_\s]+(?:input|edit(?:or)?|add|remove|delete|set|save|manage|assign|clear|update|create|form|btn|button|action|toggle)\b|\b(?:member|self|peer|local|node)[-_\s]+tags\b/i;
    const TAG_EDITOR_ACTION_VERB_RE = /\b(?:edit|add|remove|delete|manage|assign|set|save|clear|update|create|editor|input|form|toggle)\b|\+|\btag[-_\s]*action\b/i;
    const tagInputs = peersPanel.querySelectorAll('input, textarea, form, button')
      .filter((el) => isElementVisible(el, peersPanel) && String(el.type || '').toLowerCase() !== 'hidden');
    const peersControlLabelText = (el) => {
      const parts = [];
      const closestLbl = typeof el.closest === 'function' ? el.closest('label') : null;
      if (closestLbl) parts.push(closestLbl.textContent || '');
      if (el.id) {
        for (const lbl of peersPanel.querySelectorAll('label')) {
          if (lbl !== closestLbl && lbl.getAttribute('for') === el.id) parts.push(lbl.textContent || '');
        }
      }
      for (const refId of String(el.getAttribute('aria-labelledby') || '').trim().split(/\s+/).filter(Boolean)) {
        const refEl = ui.document.getElementById(refId);
        if (refEl) parts.push(refEl.textContent || '');
      }
      return parts.join(' ').trim();
    };
    const FILTER_ONLY_RE = /\b(?:filter|search|find|query)\b/i;
    assert.ok(
      tagInputs.some((el) => {
        const tag = el.tagName.toLowerCase();
        const cls = String(el.className || '');
        const cleanCls = cls.replace(/\b(?:tag[-_]?(?:pill|badge|chip|label|display|value)|(?:pill|badge|chip)(?:[-_]?btn)?|pill|badge|chip)\b/gi, ' ');
        const attrMeta = splitCamelTokens([
          el.id,
          cleanCls,
          el.getAttribute('placeholder') || '',
          el.getAttribute('name') || '',
          el.getAttribute('aria-label') || '',
          el.getAttribute('title') || '',
          el.dataset?.action || '',
        ].join(' '));
        const textMeta = splitCamelTokens(el.textContent || '');
        if (tag === 'button') {
          const combined = `${attrMeta} ${textMeta}`.trim();
          if (PASSIVE_TAG_CLASS_RE.test(cls) && !TAG_EDITOR_ACTION_VERB_RE.test(combined)) {
            return false;
          }
          if (TAG_VERB_RE.test(combined)) return true;
          const idActMeta = splitCamelTokens([
            el.id,
            cleanCls,
            el.getAttribute('name') || '',
            el.dataset?.action || '',
          ].join(' '));
          // A bare "tag" token in the visible text (e.g. "Filter by tag", "Tag: alpha") is NOT an editor action.
          return TAG_TOKEN_RE.test(idActMeta) && TAG_EDITOR_ACTION_VERB_RE.test(combined);
        }
        const fieldMeta = `${attrMeta} ${splitCamelTokens(peersControlLabelText(el))}`.trim();
        if (FILTER_ONLY_RE.test(fieldMeta) && !TAG_VERB_RE.test(fieldMeta)) return false;
        return TAG_TOKEN_RE.test(fieldMeta) || TAG_VERB_RE.test(`${fieldMeta} ${textMeta}`);
      }),
      'Peers tab missing visible interactive member tag editor control',
    );
    assert.deepEqual(ui.getErrors(), []);
  } finally {
    if (ui) ui.dispose();
    if (peerUi) await peerUi.close();
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});

test('tier1_area5_frontend_graph_tab_comms_view_renders_svg_and_replay_scrubber', async () => {
  let nodeA = null;
  let nodeB = null;
  let peerUi = null;
  let ui = null;
  try {
    nodeA = await startNode({ name: 'CommsA' });
    nodeB = await startNode({ name: 'CommsB' });
    await pairTwoNodes(nodeA, nodeB, { projectId: 'default' });
    await nodeA.toolCall('peerpact_board_post', {
      project_id: 'default',
      channel: 'general',
      text: '@all Graph comms flow 1',
    }, { requireOk: true });
    await nodeA.toolCall('peerpact_board_post', {
      project_id: 'default',
      channel: 'general',
      text: 'Graph unicast flow 2',
      to: nodeB.deviceFp,
    }, { requireOk: true });

    peerUi = await startPeerUiHttpServer(nodeA);
    ui = await evalPeerUiFrontend(peerUi.baseUrl);

    const graphTab = ui.querySelector('[data-tab="graph"]');
    assert.ok(graphTab, 'Graph tab button [data-tab="graph"] missing from index.html');
    await ui.click(graphTab);

    const graphPanel = ui.getById('tab-graph');
    assert.ok(graphPanel, '#tab-graph panel missing');
    assert.equal(
      !graphPanel.classList.contains('hidden')
        && isElementVisible(graphPanel)
        && (!graphPanel.classList.contains('tab-body') || graphPanel.classList.contains('active')),
      true,
      'Graph tab panel #tab-graph did not become active/visible after click',
    );

    // Wait for visible Comms SVG topology containing BOTH nodes (never grabbing toolbar icons or partial renders).
    const svg = await ui.waitForUi(() => {
      const svgs = graphPanel.querySelectorAll('svg').filter((s) => isElementVisible(s, graphPanel));
      if (svgs.length === 0) return null;
      const withA = svgs.filter((s) => s.textContent.includes('CommsA') || s.textContent.includes(nodeA.deviceFp));
      const withBoth = withA.filter((s) => s.textContent.includes('CommsB') || s.textContent.includes(nodeB.deviceFp));
      if (withBoth.length === 0) return null;
      const byShapesDesc = (a, b) => (
        b.querySelectorAll('circle, rect, g, line, path').length
        - a.querySelectorAll('circle, rect, g, line, path').length
      );
      return [...withBoth].sort(byShapesDesc)[0];
    }, {
      message: 'Graph comms view never rendered visible <svg> topology',
    });
    assert.equal(svg.namespaceURI, 'http://www.w3.org/2000/svg');
    const shapes = svg.querySelectorAll('circle, rect, g, line, path');
    assert.ok(shapes.length >= 2, `Expected SVG node/edge elements, got ${shapes.length}`);
    assert.ok(svg.textContent.includes('CommsA') || svg.textContent.includes(nodeA.deviceFp));
    assert.ok(svg.textContent.includes('CommsB') || svg.textContent.includes(nodeB.deviceFp));

    // Verify @all toggle and replay scrubber controls exist and operate cleanly without throwing.
    const splitCamelTokens = (s) => String(s || '')
      .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
      .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2');
    const getControlLabelText = (el, root) => {
      const parts = [];
      const closestLbl = typeof el.closest === 'function' ? el.closest('label') : null;
      if (closestLbl) parts.push(closestLbl.textContent || '');
      if (el.id && root) {
        for (const lbl of root.querySelectorAll('label')) {
          if (lbl !== closestLbl && lbl.getAttribute('for') === el.id) {
            parts.push(lbl.textContent || '');
          }
        }
      }
      const labelledBy = String(el.getAttribute('aria-labelledby') || '').trim();
      if (labelledBy && ui.document) {
        for (const refId of labelledBy.split(/\s+/)) {
          const refEl = ui.document.getElementById(refId);
          if (refEl) parts.push(refEl.textContent || '');
        }
      }
      return parts.join(' ').trim();
    };
    const ALL_TOKEN_RE = /(?:^|[\s_.:/(\[\-,;'"!?|&+])@?all(?=$|[\s_.:/)\]\-,;'"!?|&+])/i;
    const AT_ALL_TOKEN_RE = /(?:^|[\s_.:/(\[\-,;'"!?|&+])@all(?=$|[\s_.:/)\]\-,;'"!?|&+])/i;
    const NON_FILTER_ALL_RE = /(?:^|[\s_.:/(\[\-,;'"!?|&+])(?:all[-_ ]?clear|(?:clear|reset|select|deselect|unselect|check|uncheck|expand|collapse|open|close|mark|ack|read|remove|delete|dismiss)[-_ ]?@?all)(?=$|[\s_.:/)\]\-,;'"!?|&+])/i;
    const TOGGLE_INPUT_TYPES = new Set(['checkbox', 'radio', 'button']);
    const allCandidates = graphPanel.querySelectorAll('button, input').filter((el) => {
      if (!isElementVisible(el, graphPanel)) return false;
      if (el.tagName.toLowerCase() === 'input') {
        const inputType = String(el.type || el.getAttribute('type') || '').trim().toLowerCase();
        const role = String(el.getAttribute('role') || '').trim().toLowerCase();
        return TOGGLE_INPUT_TYPES.has(inputType) || ['switch', 'checkbox', 'button'].includes(role);
      }
      return true;
    });
    let allToggle = null;
    let bestAllScore = 0;
    for (const el of allCandidates) {
      const labelText = getControlLabelText(el, graphPanel);
      const visibleText = [
        el.getAttribute('aria-label') || '',
        el.getAttribute('title') || '',
        el.textContent || '',
        labelText,
      ].join(' ').trim();
      const filterAttr = String(el.dataset?.filter || '').trim().toLowerCase();
      const idAttr = String(el.id || '');
      const clsAttr = String(el.className || '');
      const nameAttr = String(el.getAttribute('name') || '');
      const fullMetaCamel = splitCamelTokens(`${visibleText} ${filterAttr} ${idAttr} ${clsAttr} ${nameAttr}`);
      if (NON_FILTER_ALL_RE.test(fullMetaCamel)) continue;
      const hasExplicitAtAllAttr = filterAttr === 'all'
        || filterAttr === '@all'
        || /(?:^|\s)(?:@\s*all|at\s+all)(?=$|\s)/i.test(splitCamelTokens(`${idAttr} ${filterAttr} ${nameAttr}`).replace(/[-_]+/g, ' '));
      if (visibleText && !hasExplicitAtAllAttr && !ALL_TOKEN_RE.test(splitCamelTokens(visibleText))) continue;
      let score = 0;
      if (AT_ALL_TOKEN_RE.test(visibleText) || hasExplicitAtAllAttr) {
        score = 4;
      } else if (ALL_TOKEN_RE.test(splitCamelTokens(visibleText))) {
        score = 3;
      } else if (ALL_TOKEN_RE.test(splitCamelTokens(`${idAttr} ${filterAttr} ${nameAttr}`))) {
        score = 2;
      } else if (ALL_TOKEN_RE.test(splitCamelTokens(clsAttr))) {
        score = 1;
      }
      if (score > bestAllScore) {
        bestAllScore = score;
        allToggle = el;
      }
    }
    assert.ok(allToggle, 'Graph comms view missing visible @all filter toggle');
    const commsCanvas = ui.getById('graph-comms-canvas');
    assert.ok(commsCanvas, 'Graph comms canvas missing');
    const canvasSignature = () => [
      commsCanvas.textContent || '',
      ...commsCanvas.querySelectorAll('svg').map((svg) => svg.textContent || ''),
      String(commsCanvas.querySelectorAll('line, path, circle, rect, g').length),
    ].join('|');
    const beforeAllFilter = canvasSignature();
    await ui.click(allToggle);
    await ui.waitForUi(() => allToggle.checked === false && canvasSignature() !== beforeAllFilter, {
      message: '@all filter did not change the rendered communications graph',
    });

    const scrubber = ui.getById('replay-scrubber');
    const replayPosition = ui.getById('replay-position');
    const replayCaption = ui.getById('replay-caption');
    assert.ok(scrubber && isElementVisible(scrubber, graphPanel), 'Graph comms view missing visible #replay-scrubber');
    assert.ok(replayPosition && replayCaption, 'Replay position/caption missing');
    const beforeReplay = {
      position: replayPosition.textContent,
      caption: replayCaption.textContent,
      canvas: canvasSignature(),
    };
    ui.setValue(scrubber, '0');
    await ui.flush();
    await ui.waitForUi(() => replayPosition.textContent !== beforeReplay.position
      && replayCaption.textContent !== beforeReplay.caption
      && canvasSignature() !== beforeReplay.canvas, {
      message: 'Replay scrubber did not change the visible frame, position, and caption',
    });
    assert.deepEqual(ui.getErrors(), []);
  } finally {
    if (ui) ui.dispose();
    if (peerUi) await peerUi.close();
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});

test('tier1_area5_frontend_graph_tab_org_view_groups_workflows_leases_and_detail_drawer', async () => {
  let nodeA = null;
  let nodeB = null;
  let peerUi = null;
  let ui = null;
  try {
    nodeA = await startNode({ name: 'OrgLead', bindWorkspace: true });
    nodeB = await startNode({ name: 'OrgWorker' });
    await pairTwoNodes(nodeA, nodeB, { projectId: 'default' });
    const tagRes = await nodeA.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'default', tags: ['team:core'] },
    });
    assert.equal(tagRes.status, 200, tagRes.text);
    await nodeA.toolCall('peerpact_workflow_run', {
      mode: 'teamwork',
      project_id: 'default',
      goal: 'Org view workflow goal',
      peers: [nodeB.deviceFp],
      owned_paths: ['src/org.rs'],
    }, { requireOk: true });
    await nodeA.toolCall('peerpact_lease_acquire', {
      project_id: 'default',
      rel_path: 'src/org.rs',
      ttl_s: 300,
    }, { requireOk: true });

    peerUi = await startPeerUiHttpServer(nodeA);
    ui = await evalPeerUiFrontend(peerUi.baseUrl);

    const graphTab = ui.querySelector('[data-tab="graph"]');
    assert.ok(graphTab, 'Graph tab missing');
    await ui.click(graphTab);

    const graphPanel = ui.getById('tab-graph');
    assert.ok(graphPanel, '#tab-graph missing');
    assert.equal(
      !graphPanel.classList.contains('hidden')
        && isElementVisible(graphPanel)
        && (!graphPanel.classList.contains('tab-body') || graphPanel.classList.contains('active')),
      true,
      'Graph tab panel #tab-graph did not become active/visible after click',
    );

    const splitCamelTokens = splitCamelTokensShared;
    const orgToggle = findOrgViewToggle(graphPanel, isElementVisible);
    assert.ok(orgToggle, 'Graph tab missing visible Org/Hive view switch button');
    await ui.click(orgToggle);

    // Only VISIBLE graph text counts: the hidden Comms SVG also lists tags (team:core) and must not satisfy this wait.
    const visibleGraphText = () => {
      const parts = [];
      const walk = (node) => {
        if (node.nodeType === 3) {
          parts.push(node.nodeValue || '');
        } else if (node.nodeType === 1) {
          if (!isElementVisible(node, graphPanel)) return;
          for (const ch of node.childNodes) walk(ch);
        }
      };
      if (isElementVisible(graphPanel)) walk(graphPanel);
      return parts.join('');
    };
    try {
      await ui.waitForUi(() => visibleGraphText().includes('team:core'), {
        message: 'Org team grouping did not render team:core',
      });
      const workflowToggle = graphPanel.querySelectorAll('[data-group]')
        .find((el) => el.getAttribute('data-group') === 'workflow' && isElementVisible(el, graphPanel));
      assert.ok(workflowToggle, 'Org view missing visible Workflow grouping toggle');
      await ui.click(workflowToggle);
      await ui.waitForUi(() => {
        const txt = visibleGraphText();
        return txt.includes('Org view workflow goal') && txt.includes('src/org.rs');
      }, { message: 'Org workflow grouping did not render both goal and lease path' });
      const teamToggle = graphPanel.querySelectorAll('[data-group]')
        .find((el) => el.getAttribute('data-group') === 'team' && isElementVisible(el, graphPanel));
      assert.ok(teamToggle, 'Org view missing visible Team grouping toggle');
      await ui.click(teamToggle);
      await ui.waitForUi(() => visibleGraphText().includes('team:core'), {
        message: 'Org team grouping did not restore peer cards for drawer inspection',
      });
    } catch (err) {
      throw new Error(`${err.message}\nVisible Org text:\n${visibleGraphText()}`);
    }

    const STRICT_DRAWER_SELECTOR = 'aside, [role="dialog"], [id*="drawer"], [id*="inspector"], [class*="drawer"], [class*="inspector"]';
    const EXPLICIT_DRAWER_SELECTOR = '[id*="detail"], [id*="drawer"], [id*="inspector"], [class*="detail"], [class*="drawer"], [class*="inspector"], aside, [role="dialog"]';
    const PANEL_HINT_RE = /(?:drawer|inspector|detail|panel|pane|overlay|modal|sheet|dialog|info|side)/i;
    const EXPLICIT_PANEL_NAME_RE = /(?:^|\s)(?:[a-z0-9]+[-_ ])*(?:detail|details|info|org|peer|node|member|agent|selection|selected|inspector|drawer|side|hive|entity|right|aux)[-_ ]?(?:panels?|panes?|overlays?|modals?|sheets?|drawers?|inspectors?|details?)(?:$|(?=\s)|[-_]\d+(?=$|\s))|^\s*details?\s*$/i;
    const STRICT_PROMOTE_WRAPPER_RE = /\b(?:side-pane|side-info|info-overlay|detail-overlay|drawer-overlay|info-pane|right-panel|left-drawer|modal|popup|sheet)\b/i;
    const SUBPART_HINT_RE = /(?:header|head|title|body|content|footer|actions|extra|meta|summary)/i;
    const DRAWER_SUBPART_CONTAINER_RE = /(?:^|\s)(?:drawer|detail|inspector|info)[-_a-z0-9]*(?=$|\s)|(?:^|\s)(?:drawer[-_]|detail[-_]|inspector[-_]|panel[-_])?(?:actions?|footer|header|head|title|body|extra|content|summary|meta)(?:[-_](?:pane|panel|section|area|bar|wrap))?(?=$|\s)/i;
    const kebabCamel = (v) => String(v ?? '')
      .replace(/([a-z0-9])([A-Z])/g, '$1-$2')
      .replace(/([A-Z]+)([A-Z][a-z])/g, '$1-$2');
    const camelAware = (re) => ({ test: (v) => re.test(String(v ?? '')) || re.test(kebabCamel(v)) });
    const VIEW_CONTAINER_HINT_RE = camelAware(/\b(?:org-view|graph-view|graph-shell|org-shell|workspace|deck|main|layout|split|columns|hive-view|nodes-box|nodes-list|tab-body|tab-panel|graph-panel)\b/i);
    const NON_DRAWER_STATUS_SUMMARY_RE = camelAware(/(?:^|\s)(?:[a-z0-9]+[-_])*(?:(?:stats|status|summary|metrics|kpi|poll|toolbar|filter|controls?|legend)[-_]?(?:info|panel|pane|bar|banner|strip|row|box)?|(?:header|nav)[-_](?:info|panel|pane|bar|banner|strip|row|box|summary|status)|(?:org|team|wf|workflow|goal|group|hive|graph|meta)[-_](?:info(?:[-_](?:panel|pane|bar|banner|strip|box))?|summary|status)|(?:selection|selected|peer|node)[-_](?:status|summary)|peer[-_]info[-_](?:bar|banner|strip))(?=$|\s)/i);
    const ENTITY_CARD_CLASS_RE = /\b(?:card|node-card|org-card|peer-card|org-node|org-item|node-item|node-row|lease-row|wf-card|team-card|goal-card|merged-card|cluster-card|cluster-box|hive-cluster|team-box|peer-box|node-box|org-box|member-box|agent-box)\b/i;
    const EXPLICIT_NODE_CARD_CLASS_RE = /\b(?:node-card|org-card|peer-card|org-node|peer-node|node-item|node-row|peer-row|node-btn|member-card|agent-card|hive-node|dag-node|graph-node|member-node|agent-node|cluster-node|team-node|worker-node)\b|(?:^|\s)node(?=$|\s)/i;
    const NODE_CARD_CLASS_RE = /\b(?:node-card|org-card|peer-card|org-node|peer-node|node-item|peer-item|node-row|peer-row|org-item|node-pill|org-pill|svg-node|member-card|node-btn|agent-card|hive-node|dag-node|graph-node|member-node|agent-node|cluster-node|team-node|worker-node)\b|(?:^|\s)node(?=$|\s)/i;
    const NON_NODE_CONTAINER_CLASS_RE = /\b(?:lease-row|lease-btn|lease-card|lease-action|lease-copy-btn|lease-span|lock-btn|lock-row|wf-card|wf-row|wf-peer|wf-owner|workflow-card|workflow-row|team-card|team-row|goal-card|goal-row|merged-card|group-card|summary-card|cluster-card|cluster-box|hive-cluster|team-box|group-row|org-group|svg-wrap|merged-svg-group|edit-tags-btn|set-tags-btn|clear-tags-btn|tag-btn|remove-tag-btn|add-tag-btn|copy-btn)\b/i;
    const LEASE_OR_WF_CLASS_RE = /\b(?:lease|lock|wf|workflow|goal|task|git)[-_]?(?:row|card|item|btn|button|peer|owner|badge|pill|link)\b/i;
    const NON_DRAWER_DETAIL_CARD_CLASS_RE = /\b[\w-]*detail[-_]?(?:card|item|btn|button|pill|chip|badge|tag|link|node|icon|label|row|box)\b/i;
    const SINGULAR_ENTITY_DETAIL_RE = /\b(?:peer|node|member|agent|org|worker|lead)[-_]?detail\b/i;
    const DRAWER_CONTAINER_NOUN_RE = /\b(?:panel|pane|drawer|inspector|overlay|modal|sheet|dialog)\b/i;
    const NON_DRAWER_CHROME_SELECTOR = '#toast, .toast, #error-banner, #kill-banner, .banner, header, nav, [role="status"], [role="alert"]';
    const INTERACTIVE_ROLES = new Set([
      'button', 'link', 'menuitem', 'menuitemcheckbox', 'menuitemradio',
      'option', 'tab', 'treeitem', 'switch', 'checkbox', 'radio', 'gridcell',
    ]);
    const CONTAINER_ITEM_ROLES = new Set([
      ...INTERACTIVE_ROLES,
      'listitem', 'row', 'article',
    ]);
    const BLOCK_ITEM_TAGS = new Set(['div', 'li', 'article', 'p', 'section']);

    const outermost = (els) => {
      const uniq = [...new Set(els)];
      return uniq.filter((el) => !uniq.some((other) => other !== el && other.contains(el)));
    };
    const isNativeOrInteractiveEl = (el) => {
      if (!el || el.nodeType !== 1) return false;
      const tag = el.tagName.toLowerCase();
      if (tag === 'button' || tag === 'a' || tag === 'input' || tag === 'select' || tag === 'textarea') return true;
      const role = String(el.getAttribute('role') || '').trim().toLowerCase();
      return INTERACTIVE_ROLES.has(role);
    };
    const isStrictDrawerRaw = (el) => typeof el?.matches === 'function' && el.matches(STRICT_DRAWER_SELECTOR);
    const isStrictDrawer = (el) => !isNativeOrInteractiveEl(el) && isStrictDrawerRaw(el);
    const isExplicitDrawer = (el) => !isNativeOrInteractiveEl(el) && typeof el?.matches === 'function' && el.matches(EXPLICIT_DRAWER_SELECTOR);
    const isToastOrChrome = (el) => !isStrictDrawer(el) && typeof el?.matches === 'function' && el.matches(NON_DRAWER_CHROME_SELECTOR);

    const hasEntity = (text, entityName, entityFp) => (
      (Boolean(entityName) && text.includes(entityName))
      || (Boolean(entityFp) && text.includes(entityFp))
    );

    const isInactiveTabBody = (el) => {
      let cur = el;
      while (cur && cur.nodeType === 1) {
        if (
          cur !== graphPanel
          && !cur.contains(graphPanel)
          && cur.classList?.contains('tab-body')
          && !cur.classList?.contains('active')
        ) {
          return true;
        }
        cur = cur.parentNode;
      }
      return false;
    };

    const isVisibleInUi = (el) => {
      if (!el || el.nodeType !== 1) return false;
      if (isInactiveTabBody(el)) return false;
      const stopAt = graphPanel.contains(el) ? graphPanel : null;
      return isElementVisible(el, stopAt);
    };

    const getVisibleText = (root) => {
      if (!isVisibleInUi(root)) return '';
      const parts = [];
      const walk = (node) => {
        if (node.nodeType === 3) {
          parts.push(node.nodeValue || node.textContent || '');
          return;
        }
        if (node.nodeType === 1) {
          if (isInactiveTabBody(node)) return;
          if (!isElementVisible(node, root)) return;
          for (const ch of node.childNodes) walk(ch);
        }
      };
      walk(root);
      return parts.join('').trim();
    };

    const hasInteractiveTabindex = (el, meta = '') => {
      if (!el || !el.hasAttribute?.('tabindex')) return false;
      const ti = String(el.getAttribute('tabindex') || '').trim();
      const isNegativeProgrammaticFocus = /^-\d+$/.test(ti);
      if (isNegativeProgrammaticFocus && (isStrictDrawerRaw(el) || DRAWER_CONTAINER_NOUN_RE.test(meta) || /\bdetails\b/i.test(meta))) {
        return false;
      }
      return true;
    };

    const hasRepeatedDetailClassInGraph = (el) => {
      if (!graphPanel.contains(el)) return false;
      const clsTokens = String(el.className || '').split(/\s+/).filter((t) => /detail/i.test(t));
      if (clsTokens.length === 0) return false;
      const allGraphEls = graphPanel.querySelectorAll('*');
      return clsTokens.some((tok) => {
        let count = 0;
        for (const other of allGraphEls) {
          if (other.classList?.contains(tok)) {
            count += 1;
            if (count >= 2) return true;
          }
        }
        return false;
      });
    };

    const isNonDrawerDetailLike = (el) => {
      if (!el || el.nodeType !== 1) return false;
      if (isNativeOrInteractiveEl(el)) return true;
      const cls = String(el.className || '');
      const id = String(el.id || '');
      const meta = `${id} ${cls}`;
      if (EXPLICIT_NODE_CARD_CLASS_RE.test(cls)) return true;
      if (NON_DRAWER_DETAIL_CARD_CLASS_RE.test(meta) && !DRAWER_CONTAINER_NOUN_RE.test(meta)) return true;
      if (SINGULAR_ENTITY_DETAIL_RE.test(meta) && !DRAWER_CONTAINER_NOUN_RE.test(meta) && !/\bdetails\b/i.test(meta)) {
        if (
          Boolean(el._listeners?.has('click'))
          || hasInteractiveTabindex(el, meta)
          || el.hasAttribute('data-node-id')
          || el.hasAttribute('data-fp')
          || el.hasAttribute('data-id')
          || (graphPanel.contains(el) && SINGULAR_ENTITY_DETAIL_RE.test(cls))
        ) {
          return true;
        }
        return false;
      }
      if (hasRepeatedDetailClassInGraph(el) && !DRAWER_CONTAINER_NOUN_RE.test(meta)) {
        return true;
      }
      return false;
    };

    const isNamedDetailPanel = (el) => {
      if (!el || el.nodeType !== 1 || isNativeOrInteractiveEl(el)) return false;
      const id = String(el.id || '');
      const cls = String(el.className || '');
      const meta = `${id} ${cls}`;
      if (VIEW_CONTAINER_HINT_RE.test(meta) || NON_DRAWER_STATUS_SUMMARY_RE.test(meta)) return false;
      if (isNonDrawerDetailLike(el)) return false;
      if (Boolean(el._listeners?.has('click')) || hasInteractiveTabindex(el, meta)) {
        if (!STRICT_PROMOTE_WRAPPER_RE.test(meta) && !DRAWER_CONTAINER_NOUN_RE.test(meta)) {
          return false;
        }
      }
      const normId = splitCamelTokens(id);
      const normCls = splitCamelTokens(cls);
      return EXPLICIT_PANEL_NAME_RE.test(normId) || EXPLICIT_PANEL_NAME_RE.test(normCls);
    };

    const isExplicitEntityCardLike = (el) => {
      if (!el || el.nodeType !== 1) return false;
      if (isNativeOrInteractiveEl(el)) return true;
      if (isStrictDrawer(el) || isNamedDetailPanel(el)) return false;
      const tag = el.tagName.toLowerCase();
      const role = String(el.getAttribute('role') || '').trim().toLowerCase();
      const cls = String(el.className || '');
      const id = String(el.id || '');
      const meta = `${id} ${cls}`;
      if (isNonDrawerDetailLike(el)) return true;
      const hasDetailOrPanelName = isExplicitDrawer(el) || /\b[\w-]*panel[\w-]*\b/i.test(meta);
      if (
        (Boolean(el._listeners?.has('click')) || hasInteractiveTabindex(el, meta))
        && !PANEL_HINT_RE.test(meta)
        && !STRICT_PROMOTE_WRAPPER_RE.test(meta)
        && !VIEW_CONTAINER_HINT_RE.test(meta)
      ) {
        return true;
      }
      return (
        el.hasAttribute('data-node-id')
        || el.hasAttribute('data-fp')
        || el.hasAttribute('data-id')
        || (tag === 'article' && !hasDetailOrPanelName)
        || tag === 'li'
        || ['listitem', 'option', 'treeitem'].includes(role)
        || (role === 'article' && !hasDetailOrPanelName)
        || EXPLICIT_NODE_CARD_CLASS_RE.test(cls)
        || (ENTITY_CARD_CLASS_RE.test(cls) && !hasDetailOrPanelName)
      );
    };

    const isInsideNonDrawerEntityCard = (el, activeTargets = []) => {
      if (!el || el.nodeType !== 1) return false;
      if (isStrictDrawer(el)) return false;
      if (isExplicitEntityCardLike(el)) return true;
      if (activeTargets.some((t) => t && (el === t || t.contains(el)))) return true;

      let cur = el.parentNode;
      while (cur && cur.nodeType === 1 && cur !== ui.document.body && cur !== ui.document.documentElement) {
        if (cur === graphPanel || cur.contains(graphPanel) || cur.contains(orgToggle)) return false;
        if (isStrictDrawer(cur) || isNamedDetailPanel(cur)) return false;
        if (activeTargets.some((t) => t && t.contains(el))) return true;
        const curCls = String(cur.className || '');
        if (
          cur.hasAttribute('data-node-id')
          || cur.hasAttribute('data-fp')
          || EXPLICIT_NODE_CARD_CLASS_RE.test(curCls)
        ) {
          return true;
        }
        const wrapsClickedTarget = activeTargets.some((t) => t && cur !== t && cur.contains(t));
        if (!wrapsClickedTarget) {
          if (isExplicitEntityCardLike(cur)) return true;
          const curMeta = `${cur.id || ''} ${curCls}`;
          if (
            Boolean(cur._listeners?.has('click'))
            && !isExplicitDrawer(cur)
            && !PANEL_HINT_RE.test(curMeta)
            && !VIEW_CONTAINER_HINT_RE.test(curMeta)
          ) {
            const subControls = cur.querySelectorAll(
              '[data-node-id], [data-fp], [data-id], button, a, article, li, [role="button"], [role="listitem"], .card, .node-card, .org-card, .peer-card, .org-node, .org-item, .node-item, .node-row, .wf-card, .peer-box, .node-box, .org-box',
            ).filter((x) => x !== el && !el.contains(x));
            const curTxt = String(cur.textContent || '');
            const hasBothEntities = hasEntity(curTxt, 'OrgWorker', nodeB.deviceFp) && hasEntity(curTxt, 'OrgLead', nodeA.deviceFp);
            if (subControls.length < 2 && !hasBothEntities) {
              return true;
            }
          }
        }
        cur = cur.parentNode;
      }
      return false;
    };

    const isDrawerSubPart = (el) => SUBPART_HINT_RE.test(`${el.id || ''} ${el.className || ''}`);

    const countDrawerSubParts = (container) => {
      let count = 0;
      for (const ch of container.children || []) {
        if (isExplicitDrawer(ch) || isDrawerSubPart(ch)) count += 1;
      }
      return count;
    };

    const isBenignDrawerControl = (item) => {
      const tag = item.tagName.toLowerCase();
      if (tag !== 'button' && tag !== 'a') return false;
      if (item.hasAttribute('data-node-id') || item.hasAttribute('data-fp') || item.hasAttribute('data-id')) return false;
      const txt = `${item.getAttribute('aria-label') || ''} ${item.textContent || ''}`.trim();
      if (hasEntity(txt, 'OrgWorker', nodeB.deviceFp) || hasEntity(txt, 'OrgLead', nodeA.deviceFp)) return false;
      return /^(?:×|x|close|dismiss|cancel|save|edit\s+tags?|[+-]\s*tag)$/i.test(txt);
    };

    const isBenignMetadataListItem = (item) => {
      if (!item || item.tagName.toLowerCase() !== 'li') return false;
      if (item.hasAttribute('data-node-id') || item.hasAttribute('data-fp') || item.hasAttribute('data-id')) return false;
      if (item._listeners?.has('click') || item.hasAttribute('tabindex')) return false;
      const role = String(item.getAttribute('role') || '').trim().toLowerCase();
      if (INTERACTIVE_ROLES.has(role)) return false;
      const cls = String(item.className || '');
      if (ENTITY_CARD_CLASS_RE.test(cls) || NODE_CARD_CLASS_RE.test(cls)) return false;
      if (item.querySelectorAll('[data-node-id], [data-fp], [data-id], button, a, [role="button"], [role="link"]').length > 0) {
        return false;
      }
      const parentMeta = `${item.parentNode?.id || ''} ${item.parentNode?.className || ''}`;
      if (/\b(?:tags?|meta|kv|props|properties|info|details?)[-_]?list\b/i.test(parentMeta)) {
        return true;
      }
      const txt = `${item.getAttribute('aria-label') || ''} ${item.textContent || ''}`;
      return !hasEntity(txt, 'OrgWorker', nodeB.deviceFp) && !hasEntity(txt, 'OrgLead', nodeA.deviceFp);
    };

    const isInsideDrawerSubPart = (item, container) => {
      let p = item;
      while (p && p !== container && p.nodeType === 1) {
        if (
          p !== item
          && (isExplicitEntityCardLike(p) || ENTITY_CARD_CLASS_RE.test(String(p.className || '')))
          && !isStrictDrawer(p)
          && !isNamedDetailPanel(p)
        ) {
          return false;
        }
        const pMeta = `${p.id || ''} ${p.className || ''}`;
        if (
          !VIEW_CONTAINER_HINT_RE.test(pMeta)
          && !NON_DRAWER_STATUS_SUMMARY_RE.test(pMeta)
          && (isExplicitDrawer(p) || DRAWER_SUBPART_CONTAINER_RE.test(pMeta))
        ) {
          return true;
        }
        p = p.parentNode;
      }
      return false;
    };

    const hasEntityCardOutside = (container, innerEl, clickedTargets = []) => {
      if (!container || container.nodeType !== 1) return false;
      const subItems = container.querySelectorAll(
        '[data-node-id], [data-fp], [data-id], button, a, article, li, [role="button"], [role="listitem"], .card, .node-card, .org-card, .peer-card, .org-node, .org-item, .node-item, .node-row, .wf-card, .team-card, .goal-card, .peer-box, .node-box, .org-box',
      );
      for (const item of subItems) {
        if (item === container || item === innerEl || innerEl.contains(item) || item.contains(innerEl)) continue;
        if (clickedTargets.some((t) => t && (item === t || t.contains(item) || item.contains(t)))) return true;
        if (isBenignDrawerControl(item)) continue;
        if (isBenignMetadataListItem(item)) continue;
        if (!isInsideDrawerSubPart(item, container)) return true;
      }
      return false;
    };

    const hasNodeCardOutside = (container, innerEl, clickedTargets = []) => {
      const subItems = container.querySelectorAll(
        '.node-card, .org-card, .peer-card, .org-node, .org-item, .node-item, .node-row',
      );
      for (const item of subItems) {
        if (item === container || item === innerEl || innerEl.contains(item) || item.contains(innerEl)) continue;
        return true;
      }
      return clickedTargets.some((t) => t && container.contains(t) && !innerEl.contains(t));
    };

    const hasExplicitEntityCardOutside = (container, innerEl, clickedTargets = []) => {
      const subItems = container.querySelectorAll(
        '[data-node-id], [data-fp], [data-id], .node-card, .org-card, .peer-card, .org-node, .org-item, .node-item, .node-row, .wf-card, .team-card, .goal-card, .peer-box, .node-box, .org-box',
      );
      for (const item of subItems) {
        if (item === container || item === innerEl || innerEl.contains(item) || item.contains(innerEl)) continue;
        if (clickedTargets.some((t) => t && (item === t || t.contains(item) || item.contains(t)))) return true;
        if (!isInsideDrawerSubPart(item, container)) return true;
      }
      return false;
    };

    const promoteDrawerCandidate = (el, snapBefore = null, clickedTargets = []) => {
      let promoted = el;
      let cur = el.parentNode;
      while (cur && cur.nodeType === 1 && cur !== ui.document.body && cur !== ui.document.documentElement) {
        const curMeta = `${cur.id || ''} ${cur.className || ''}`;
        if (
          cur === graphPanel
          || cur.contains(graphPanel)
          || cur.contains(orgToggle)
          || isToastOrChrome(cur)
          || VIEW_CONTAINER_HINT_RE.test(curMeta)
          || NON_DRAWER_STATUS_SUMMARY_RE.test(curMeta)
          || isExplicitEntityCardLike(cur)
          || clickedTargets.some((t) => t && (cur === t || cur.contains(t)))
          || isInactiveTabBody(cur)
        ) {
          break;
        }

        const appeared = snapBefore ? (!snapBefore.vis.has(cur) || snapBefore.vis.get(cur) === false) : false;
        const isStrict = isStrictDrawer(cur);
        const isExplicit = isExplicitDrawer(cur);
        const promotedMeta = `${promoted.id || ''} ${promoted.className || ''}`;
        const promotedIsSubPart = isDrawerSubPart(promoted) || (!isExplicitDrawer(promoted) && !PANEL_HINT_RE.test(promotedMeta));

        if (isStrict) {
          if (hasNodeCardOutside(cur, promoted, clickedTargets)) break;
          promoted = cur;
        } else {
          if (hasExplicitEntityCardOutside(cur, promoted, clickedTargets)) break;
          if (hasEntityCardOutside(cur, promoted, clickedTargets)) break;
          if (
            isExplicit
            || appeared
            || (promotedIsSubPart && (STRICT_PROMOTE_WRAPPER_RE.test(curMeta) || PANEL_HINT_RE.test(curMeta) || countDrawerSubParts(cur) >= 2))
          ) {
            promoted = cur;
          }
        }
        cur = cur.parentNode;
      }
      return promoted;
    };

    const captureDrawerSnapshot = () => {
      const vis = new Map();
      const text = new Map();
      const graphSigs = new Set();
      for (const node of ui.document.body.querySelectorAll('*')) {
        const visible = isVisibleInUi(node);
        vis.set(node, visible);
        const vTxt = visible ? getVisibleText(node) : '';
        text.set(node, vTxt);
        if (visible && vTxt && graphPanel.contains(node)) {
          graphSigs.add(`${node.tagName}|${node.className || ''}|${vTxt}`);
        }
      }
      return { vis, text, graphSigs };
    };

    const isNonCardDrawerRoot = (el) => {
      if (!el || el.nodeType !== 1 || isNativeOrInteractiveEl(el)) return false;
      const cls = String(el.className || '');
      const meta = `${el.id || ''} ${cls}`;
      if (!isStrictDrawer(el) && (VIEW_CONTAINER_HINT_RE.test(meta) || NON_DRAWER_STATUS_SUMMARY_RE.test(meta))) {
        return false;
      }
      if (!isStrictDrawer(el) && (Boolean(el._listeners?.has('click')) || hasInteractiveTabindex(el, meta))) {
        return false;
      }
      if (isNonDrawerDetailLike(el) && !isStrictDrawer(el)) {
        return false;
      }
      if ((el.hasAttribute('data-node-id') || el.hasAttribute('data-fp') || el.hasAttribute('data-id')) && !isStrictDrawer(el) && !isNamedDetailPanel(el)) {
        return false;
      }
      if (EXPLICIT_NODE_CARD_CLASS_RE.test(cls)) return false;
      if (
        ENTITY_CARD_CLASS_RE.test(cls)
        && !isStrictDrawer(el)
        && !isNamedDetailPanel(el)
        && !DRAWER_CONTAINER_NOUN_RE.test(meta)
      ) {
        return false;
      }
      if (!isStrictDrawer(el) && !isNamedDetailPanel(el)) {
        const innerSub = el.querySelectorAll('*').find((sub) => (
          sub !== el
          && isVisibleInUi(sub)
          && (isStrictDrawer(sub) || isNamedDetailPanel(sub) || isDrawerSubPart(sub))
        ));
        if (innerSub && hasEntityCardOutside(el, innerSub, [])) {
          return false;
        }
      }
      return !isInsideNonDrawerEntityCard(el, []);
    };

    // A named detail panel (#selection-panel, #info-panel, ...) is a pre-existing drawer UNLESS it is an entity list that
    // holds clickable controls for BOTH inspected entities (e.g. #side-pane wrapping the Worker/Lead buttons + a node-info area).
    const hasControlFor = (container, entityName, entityFp) => container.querySelectorAll('*').some((c) => (
      (isNativeOrInteractiveEl(c) || Boolean(c._listeners?.has('click')) || c.hasAttribute('tabindex'))
      && hasEntity(`${c.getAttribute('aria-label') || ''} ${c.textContent || ''}`, entityName, entityFp)
    ));
    const isNamedPanelDrawerRoot = (el) => isNamedDetailPanel(el)
      && !(hasControlFor(el, 'OrgWorker', nodeB.deviceFp) && hasControlFor(el, 'OrgLead', nodeA.deviceFp));

    const findPreClickDrawers = () => {
      const candidates = [];
      for (const el of ui.document.body.querySelectorAll('*')) {
        if (!isExplicitDrawer(el) && !isNamedPanelDrawerRoot(el)) continue;
        if (!isVisibleInUi(el)) continue;
        if (!getVisibleText(el)) continue;
        if (isToastOrChrome(el)) continue;
        if (el === graphPanel || el.contains(graphPanel) || el.contains(orgToggle)) continue;
        if (!isNonCardDrawerRoot(el)) continue;
        candidates.push(promoteDrawerCandidate(el, null, []));
      }
      return outermost(candidates);
    };

    const findUpdatedDetailDrawer = (snapBefore, requiredName, requiredFp, previousDrawerText, clickedTargets = []) => {
      const allNodes = ui.document.body.querySelectorAll('*');
      const rawChanged = [];
      for (const el of allNodes) {
        if (!isVisibleInUi(el)) continue;
        const txt = getVisibleText(el);
        if (!txt) continue;
        if (isToastOrChrome(el)) continue;
        if (el === graphPanel || el.contains(graphPanel) || el.contains(orgToggle)) continue;
        if (clickedTargets.some((t) => t && (el === t || el.contains(t) || t.contains(el)))) continue;
        if (isInsideNonDrawerEntityCard(el, clickedTargets)) continue;

        const wasVisible = snapBefore.vis.get(el) === true;
        const prevText = snapBefore.text.get(el) ?? '';
        const appeared = !wasVisible;
        const updated = wasVisible && txt !== prevText;
        if (!appeared && !updated) continue;

        if (
          appeared
          && !isExplicitDrawer(el)
          && !PANEL_HINT_RE.test(`${el.id || ''} ${el.className || ''}`)
          && snapBefore.graphSigs?.has(`${el.tagName}|${el.className || ''}|${txt}`)
        ) {
          continue;
        }

        rawChanged.push({ el, appeared, updated });
      }

      const clickedTargetSigs = new Set(
        clickedTargets.filter(Boolean).map((t) => `${t.tagName}|${t.id || ''}|${t.className || ''}`),
      );
      const isInsideClickedTargetSig = (node) => {
        let cur = node;
        while (cur && cur.nodeType === 1 && cur !== graphPanel && cur !== ui.document.body) {
          if (isStrictDrawer(cur) || isNamedDetailPanel(cur)) return false;
          const sig = `${cur.tagName}|${cur.id || ''}|${cur.className || ''}`;
          if (clickedTargetSigs.has(sig)) return true;
          cur = cur.parentNode;
        }
        return false;
      };
      const isDrawerOrPanel = (el) => {
        if (!el || el.nodeType !== 1 || isNativeOrInteractiveEl(el)) return false;
        const meta = `${el.id || ''} ${el.className || ''}`;
        if (VIEW_CONTAINER_HINT_RE.test(meta) && !isStrictDrawer(el) && !isNamedDetailPanel(el)) return false;
        if (NON_DRAWER_STATUS_SUMMARY_RE.test(meta) && !isStrictDrawer(el)) return false;
        return isStrictDrawer(el) || isExplicitDrawer(el) || PANEL_HINT_RE.test(meta);
      };
      const isCardOrPillLike = (el) => {
        const cls = String(el.className || '');
        const tag = el.tagName.toLowerCase();
        return isExplicitEntityCardLike(el)
          || ENTITY_CARD_CLASS_RE.test(cls)
          || NODE_CARD_CLASS_RE.test(cls)
          || /(?:^|\s)(?:peer-box|peer-info|peer-pill|tag-pill|pill|chip|badge|member|item|row|card|node)(?=$|\s)/i.test(cls)
          || tag === 'button' || tag === 'a' || tag === 'li' || tag === 'tr';
      };

      const promotedMap = new Map();
      for (const item of rawChanged) {
        const p = promoteDrawerCandidate(item.el, snapBefore, clickedTargets);
        if (!isVisibleInUi(p)) continue;
        const pCls = String(p.className || '');
        const pMeta = `${p.id || ''} ${pCls}`;
        if (!isDrawerOrPanel(p)) continue;
        if (isCardOrPillLike(p) && !isStrictDrawer(p) && !isNamedDetailPanel(p)) continue;
        if (isInsideClickedTargetSig(p)) continue;
        if (!isStrictDrawer(p) && !isNamedDetailPanel(p)) {
          const innerPanelWithEntity = p.querySelectorAll('*').find((sub) => {
            if (sub === p || !isVisibleInUi(sub)) return false;
            if (!isDrawerOrPanel(sub)) return false;
            const subTxt = getVisibleText(sub);
            return Boolean(subTxt) && hasEntity(subTxt, requiredName, requiredFp);
          });
          if (innerPanelWithEntity && hasEntityCardOutside(p, innerPanelWithEntity, clickedTargets)) continue;
        }

        const pTxt = getVisibleText(p);
        if (!pTxt || pTxt === previousDrawerText) continue;
        if (!hasEntity(pTxt, requiredName, requiredFp)) continue;
        if (clickedTargets.some((t) => t && (p === t || p.contains(t) || t.contains(p)))) continue;
        if (isInsideNonDrawerEntityCard(p, clickedTargets)) continue;

        const prevP = snapBefore.text.get(p) ?? '';
        const pAppeared = snapBefore.vis.get(p) !== true;
        const pChanged = pAppeared || pTxt !== prevP || item.appeared;
        if (!pChanged) continue;

        const hadTargetBefore = snapBefore.vis.get(p) === true && hasEntity(prevP, requiredName, requiredFp);
        const existing = promotedMap.get(p);
        const score = (
          (pAppeared ? 100 : 0)
          + (!hadTargetBefore ? 50 : 0)
          + (isStrictDrawer(p) ? 20 : isExplicitDrawer(p) ? 10 : PANEL_HINT_RE.test(pMeta) ? 5 : 0)
        );
        if (!existing || score > existing.score) {
          promotedMap.set(p, { el: p, score });
        }
      }

      if (promotedMap.size === 0) return null;
      const bestScore = Math.max(...[...promotedMap.values()].map((x) => x.score));
      const topCandidates = [...promotedMap.values()]
        .filter((x) => x.score === bestScore)
        .map((x) => x.el);
      return outermost(topCandidates)[0] || null;
    };

    const preClickDrawers = findPreClickDrawers();
    const snap0 = captureDrawerSnapshot();
    const drawerTextBefore = preClickDrawers.length === 1 ? getVisibleText(preClickDrawers[0]) : '';

    const findVisibleEntityTarget = (
      name,
      fp,
      excludeName,
      excludeFp,
      excludeEl = null,
      drawerEls = null,
    ) => {
      const explicitNonCardDrawers = ui.querySelectorAll('*').filter(
        (ex) => (isExplicitDrawer(ex) || isNamedPanelDrawerRoot(ex))
          && isVisibleInUi(ex) && !isToastOrChrome(ex) && isNonCardDrawerRoot(ex),
      );
      const drawerList = Array.isArray(drawerEls) ? drawerEls.filter(Boolean) : [drawerEls].filter(Boolean);

      const allEls = graphPanel.querySelectorAll('*').filter((el) => {
        if (!isVisibleInUi(el)) return false;
        if (el === orgToggle) return false;
        if (excludeEl && (el === excludeEl || el.contains(excludeEl) || excludeEl.contains(el))) return false;
        if (drawerList.some((d) => el === d || d.contains(el) || el.contains(d))) return false;
        if (explicitNonCardDrawers.some((d) => el === d || d.contains(el))) return false;
        return true;
      });

      const directText = (node) => (node?.childNodes || [])
        .filter((n) => n.nodeType === 3)
        .map((n) => n.nodeValue || n.textContent || '')
        .join(' ')
        .trim();

      const PEER_ID_ATTRS = [
        'data-node-id', 'data-fp', 'data-id', 'data-fingerprint', 'data-peer-fp', 'data-peer-id', 'data-member-fp', 'data-member-id',
      ];
      const hasPeerIdAttr = (el) => PEER_ID_ATTRS.some((a) => el.hasAttribute(a));
      // Elements carrying task/workflow/goal/lease/boost resource ids are secondary resource cards, never peer node cards.
      const SECONDARY_DATA_ATTRS = [
        'data-task-id', 'data-workflow-id', 'data-wf-id', 'data-goal-id', 'data-lease-id', 'data-lease-path', 'data-rel-path', 'data-boost-id',
      ];
      const hasSecondaryDataAttr = (el) => SECONDARY_DATA_ATTRS.some((a) => el.hasAttribute(a));
      const getOwnMeta = (el) => [
        ...PEER_ID_ATTRS.map((a) => el.getAttribute(a) || ''),
        el.getAttribute('aria-label') || '',
      ].join(' ');
      const getFullMeta = (el) => `${getOwnMeta(el)} ${el.textContent || ''}`;

      const matchesOwnFor = (el, tName, tFp, oName, oFp) => {
        const own = getOwnMeta(el);
        return hasEntity(own, tName, tFp) && !hasEntity(own, oName, oFp);
      };
      const matchesCleanFor = (el, tName, tFp, oName, oFp) => {
        const meta = getFullMeta(el);
        return hasEntity(meta, tName, tFp) && !hasEntity(meta, oName, oFp);
      };
      const matchesOwn = (el) => matchesOwnFor(el, name, fp, excludeName, excludeFp);

      const isExplicitControl = (el) => {
        const tag = el.tagName.toLowerCase();
        if (tag === 'button' || tag === 'a') return true;
        if (hasPeerIdAttr(el)) return true;
        if (el.hasAttribute('tabindex')) return true;
        if (Boolean(el._listeners?.has('click'))) return true;
        if (el.hasAttribute('role')) {
          const role = String(el.getAttribute('role') || '').trim().toLowerCase();
          return INTERACTIVE_ROLES.has(role);
        }
        return false;
      };

      const isControl = (el) => {
        const tag = el.tagName.toLowerCase();
        return tag === 'g' || isExplicitControl(el);
      };

      const isNativeOrRoleControl = (el) => {
        const tag = el.tagName.toLowerCase();
        if (tag === 'button' || tag === 'a') return true;
        if (el.hasAttribute('role')) {
          const role = String(el.getAttribute('role') || '').trim().toLowerCase();
          if (INTERACTIVE_ROLES.has(role)) return true;
        }
        return false;
      };

      const EXTRA_NON_NODE_CLASS_RE = /\b(?:channel-group|role-group|hive-group|team-group|wf-group|workflow-group|goal-group|group-box|tag-group|workflow-box|wf-box|summary-box|hive-pair|leases-section|locks-section|workflows-section|goals-section)\b/i;
      const MIXED_SUMMARY_CLASS_RE = /\b(?:channel-card|channel-box|channel-row|role-card|role-box|role-row|channel-group|role-group|hive-group|team-card|wf-card|workflow-card|goal-card|merged-card|group-card|summary-card|cluster-card|cluster-box|hive-cluster|team-box|org-group|team-group|wf-group|workflow-group|goal-group|group-box|tag-group|workflow-box|wf-box|summary-box|hive-pair|team-row|wf-row|goal-row|lease-row|group-row|lease-card|svg-wrap|merged-svg-group)\b/i;
      const MERGED_ANCESTOR_CLASS_RE = /\b(?:channel-card|channel-box|channel-row|role-card|role-box|role-row|channel-group|role-group|hive-group|card|node-card|org-card|peer-card|wf-card|team-card|goal-card|merged-card|group-card|summary-card|cluster-card|cluster-box|hive-cluster|team-box|org-item|node-item|node-row|team-row|wf-row|goal-row|lease-row|group-row|merged-svg-group|workflow-box|wf-box|summary-box|hive-pair)\b/i;
      const GROUP_WRAPPER_CLASS_RE = /\b(?:channel-group|role-group|hive-group|org-group|group-box|tag-group|team-group|wf-group|workflow-group|goal-group|cluster-group)\b/i;
      const SVG_MERGED_G_CLASS_RE = /\b(?:merged|card|item|cluster|hive-cluster|workflow-box|wf-box|summary-box|hive-pair|team-card|wf-card|workflow-card|goal-card|group-card)\b/i;
      const FILE_PATH_PREFIX_RE = /^\s*[a-z0-9_.-]+(?:\/[a-z0-9_.-]+)+\.[a-z0-9]{1,8}\b/i;
      const PASSIVE_MEMBER_BADGE_RE = /\b(?:group-member|goal-member|wf-member|workflow-member|team-member|tag-member|member-pill|peer-pill|node-badge|member-badge|member-chip|peer-chip|group-chip|tag-chip|tag-pill|tag-badge|wf-chip|goal-chip|team-chip|group-badge|goal-badge|team-badge)\b/i;

      const isCardEl = (el) => {
        const cls = String(el?.className || '');
        const id = String(el?.id || '');
        if (/\bmerged\b/i.test(`${id} ${cls}`)) return false;
        if (NON_NODE_CONTAINER_CLASS_RE.test(cls) || EXTRA_NON_NODE_CLASS_RE.test(cls) || LEASE_OR_WF_CLASS_RE.test(cls) || MIXED_SUMMARY_CLASS_RE.test(cls)) {
          return false;
        }
        return NODE_CARD_CLASS_RE.test(cls) || /\bcard\b/i.test(cls);
      };

      const ACTION_CLASS_RE = /\b(?:edit-tags|set-tags|clear-tags|add-tag|remove-tag|tag-btn|tags-btn|tag-action|tag-editor|tag-pill|tag-chip|tag-badge|tag-remove|tag-edit|tag-input|edit-btn|edit-button|edit-action|msg-btn|message-btn|chat-btn|dm-btn|ping-btn|assign-btn|role-btn|unpair-btn)\b/i;
      const EMBEDDED_ACTION_BTN_CLASS_RE = /(?:^|[-_\s])(?:msg|message|chat|dm|ping|leases?|locks?|copy|close|pause|resume|kill|cancel|save|delete|remove|unpair|assign|role)[-_](?:btn|button|action)(?=$|\s)/i;
      const SUFFIXED_ACTION_CLASS_RE = /(?:^|\s)(?:filter|lease|lock|copy|close|pause|resume|kill|cancel|save|delete|remove|msg|message|dm|ping|unpair)(?:[-_](?:btn|button|action|toggle|control|icon|row|card|pill|badge|link|chip|span))*(?=$|\s)/i;

      const isActionClass = (el) => {
        const clsId = `${el?.id || ''} ${el?.className || ''}`;
        if (ACTION_CLASS_RE.test(clsId)) return true;
        if (EMBEDDED_ACTION_BTN_CLASS_RE.test(clsId)) return true;
        if (SUFFIXED_ACTION_CLASS_RE.test(clsId) && !/\b(?:node|inspect|detail|open|view|select)\b/i.test(clsId)) {
          return true;
        }
        return false;
      };

      const TAG_EDITOR_LABEL_RE = /^\s*(?:[+-]\s*tag\b|(?:edit|add|remove|delete|manage|assign|create|update|save|set|clear)\s+(?:(?:member|peer|node|user|self|my|custom|local)\s+)*tags?\b)/i;
      const NON_INSPECT_ACTION_LABEL_RE = /^\s*(?:assign\s+role|set\s+role|change\s+role|message|send\s+message|dm|ping|pause|resume|kill|close|dismiss|cancel|save|submit|mute|filter|tags?|edit|remove|delete|unpair|(?:view|show|open|inspect|list|manage)\s+(?:(?:active|held|all|file|peer|member|node)\s+)*(?:leases?|locks?|workflows?|goals?|teams?|tags?|messages?|dms?|chat))\b/i;
      const ALWAYS_SECONDARY_PREFIX_RE = /^\s*(?:files?(?!\s+locks?\b)|creators?|owners?|holders?|leaseholders?|locked\s+by|held\s+by|coordinators?|authors?|initiators?|proposers?|requesters?|assignees?|(?:created|started|proposed|requested|initiated)\s+by)\b[:\s]/i;
      const RESOURCE_HEADING_PREFIX_RE = /^\s*(?:active\s+leases?|held\s+leases?|file\s+locks?|leases?|locks?|workflows?(?!\s+(?:member|peer)\b)|goals?|teams?|groups?)\s+(?:for|on|held\s+by|owned\s+by|assigned\s+to|by|of)\b/i;
      const SECONDARY_BADGE_PREFIX_RE = /^\s*(?:active\s+leases?|held\s+leases?|file\s+locks?|leases?(?:\s+on)?|locks?(?:\s+on)?|goals?|teams?|groups?|workflows?(?!\s+(?:member|peer)\b)(?:\s+(?:owner|goal))?)\b[:\s]/i;

      const isSecondaryLeadingText = (s) => (
        !s ? false : (
          TAG_EDITOR_LABEL_RE.test(s)
          || NON_INSPECT_ACTION_LABEL_RE.test(s)
          || FILE_PATH_PREFIX_RE.test(s)
          || ALWAYS_SECONDARY_PREFIX_RE.test(s)
          || RESOURCE_HEADING_PREFIX_RE.test(s)
          || SECONDARY_BADGE_PREFIX_RE.test(s)
          || /^\s*(?:copy|release|unlock|revoke)\b/i.test(s)
        )
      );

      const hasNonActionEntityChild = (el, tName = name, tFp = fp) => {
        if (!isCardEl(el)) return false;
        const elDir = directText(el);
        if (elDir && hasEntity(elDir, tName, tFp) && !isSecondaryLeadingText(elDir)) return true;
        return el.querySelectorAll('*').some((c) => {
          if (isActionClass(c)) return false;
          const cTxt = String(c.textContent || '').trim();
          const cAria = String(c.getAttribute('aria-label') || '').trim();
          const cMeta = `${cAria} ${cTxt}`.trim();
          return hasEntity(cMeta, tName, tFp) && !TAG_EDITOR_LABEL_RE.test(cTxt) && !NON_INSPECT_ACTION_LABEL_RE.test(cTxt);
        });
      };

      const ROLE_WORD_TITLE_RE = /^\s*(?:lead|worker|peer|node|member|agent|collaborator|coordinator|local|self|you|this\s+(?:node|peer|machine))\s*$/i;
      const STRICT_TITLE_CLASS_RE = /\b(?:title|node-title|card-title)\b/i;
      const hasSecondaryTitleOnly = (el, tName = name, tFp = fp) => {
        if (!isCardEl(el)) return false;
        const titles = el.querySelectorAll('*').filter((c) => (
          /\b(?:title|node-title|card-title|header|heading|label)\b/i.test(String(c.className || ''))
          || /^h[1-6]$/i.test(c.tagName)
        ));
        if (titles.length === 0) return false;
        const secondaryNamed = titles.some((t) => {
          const tTxt = String(t.textContent || '').trim();
          return ALWAYS_SECONDARY_PREFIX_RE.test(tTxt) && hasEntity(tTxt, tName, tFp);
        }) && !titles.some((t) => {
          const tTxt = String(t.textContent || '').trim();
          return !ALWAYS_SECONDARY_PREFIX_RE.test(tTxt) && !isSecondaryLeadingText(tTxt) && hasEntity(tTxt, tName, tFp);
        });
        if (secondaryNamed) return true;
        // A card whose explicit title(s) (e.g. a lease file path or a workflow/task goal) never name the target, and
        // that is not bound to the target through its own data-*/aria identity, merely MENTIONS the target
        // (assignee:/coordinator:/holder badge): it is a secondary resource card, not the target's node card.
        const strictTitles = titles.filter((t) => (
          STRICT_TITLE_CLASS_RE.test(String(t.className || '')) || /^h[1-6]$/i.test(t.tagName)
        )).filter((t) => {
          const tTxt = String(t.textContent || '').trim();
          return Boolean(tTxt) && !ROLE_WORD_TITLE_RE.test(tTxt);
        });
        if (strictTitles.length === 0) return false;
        if (hasEntity(getOwnMeta(el), tName, tFp)) return false;
        return !strictTitles.some((t) => hasEntity(String(t.textContent || ''), tName, tFp));
      };

      const isExplicitNodeCard = (el, tName = name, tFp = fp, oName = excludeName, oFp = excludeFp) => {
        const cls = String(el.className || '');
        const id = String(el.id || '');
        const kind = String(el.getAttribute('data-kind') || el.getAttribute('data-type') || '').trim().toLowerCase();
        const txt = String(el.textContent || '').trim();
        const aria = String(el.getAttribute('aria-label') || '').trim();
        const combined = `${aria} ${txt}`.trim();
        if (NON_NODE_CONTAINER_CLASS_RE.test(cls) || EXTRA_NON_NODE_CLASS_RE.test(cls) || LEASE_OR_WF_CLASS_RE.test(cls) || /\bmerged\b/i.test(`${id} ${cls}`)) {
          return false;
        }
        if (isActionClass(el)) return false;
        if (['lease', 'lock', 'workflow', 'goal', 'team', 'tag-action'].includes(kind)) return false;
        if (hasSecondaryDataAttr(el)) return false;
        if (!matchesOwnFor(el, tName, tFp, oName, oFp) || !hasEntity(combined, tName, tFp)) return false;
        if (
          ((TAG_EDITOR_LABEL_RE.test(txt) || TAG_EDITOR_LABEL_RE.test(aria)) && !hasNonActionEntityChild(el, tName, tFp))
          || ((NON_INSPECT_ACTION_LABEL_RE.test(txt) || NON_INSPECT_ACTION_LABEL_RE.test(aria)) && !hasNonActionEntityChild(el, tName, tFp))
          || FILE_PATH_PREFIX_RE.test(txt) || FILE_PATH_PREFIX_RE.test(aria)
          || ALWAYS_SECONDARY_PREFIX_RE.test(txt) || ALWAYS_SECONDARY_PREFIX_RE.test(aria)
          || RESOURCE_HEADING_PREFIX_RE.test(txt) || RESOURCE_HEADING_PREFIX_RE.test(aria)
          || hasSecondaryTitleOnly(el, tName, tFp)
        ) {
          return false;
        }
        if (isCardEl(el) || ['node', 'peer', 'member', 'agent'].includes(kind)) return true;
        if (isNativeOrRoleControl(el) && !PASSIVE_MEMBER_BADGE_RE.test(cls)) {
          if (aria && hasEntity(aria, tName, tFp) && !isSecondaryLeadingText(aria)) return true;
          const elDirect = directText(el);
          if (elDirect && hasEntity(elDirect, tName, tFp) && !isSecondaryLeadingText(elDirect)) return true;
          const hasCleanPrimaryChild = el.querySelectorAll('*').some((c) => {
            const cTxt = String(c.textContent || '').trim();
            const cAria = String(c.getAttribute('aria-label') || '').trim();
            const cMeta = `${cAria} ${cTxt}`.trim();
            return !isActionClass(c)
              && !NON_NODE_CONTAINER_CLASS_RE.test(String(c.className || ''))
              && !LEASE_OR_WF_CLASS_RE.test(String(c.className || ''))
              && hasEntity(cMeta, tName, tFp)
              && !isSecondaryLeadingText(cTxt)
              && !isSecondaryLeadingText(cAria);
          });
          if (hasCleanPrimaryChild) return true;
          if (!isSecondaryLeadingText(txt)) return true;
        }
        return false;
      };

      const isHardSecondary = (el, tName = name, tFp = fp, oName = excludeName, oFp = excludeFp) => {
        const cls = String(el.className || '');
        const id = String(el.id || '');
        const kind = String(el.getAttribute('data-kind') || el.getAttribute('data-type') || '').trim().toLowerCase();
        const txt = String(el.textContent || '').trim();
        const aria = String(el.getAttribute('aria-label') || '').trim();

        if (NON_NODE_CONTAINER_CLASS_RE.test(cls) || EXTRA_NON_NODE_CLASS_RE.test(cls) || /\bmerged\b/i.test(`${id} ${cls}`)) return true;
        if (['lease', 'lock', 'workflow', 'goal', 'team', 'tag-action'].includes(kind)) return true;
        if (isActionClass(el)) return true;
        if (hasSecondaryDataAttr(el)) return true;

        const explicitNodeCard = isExplicitNodeCard(el, tName, tFp, oName, oFp);
        if (!explicitNodeCard && LEASE_OR_WF_CLASS_RE.test(`${id} ${cls}`)) return true;
        if ((TAG_EDITOR_LABEL_RE.test(txt) || TAG_EDITOR_LABEL_RE.test(aria)) && !hasNonActionEntityChild(el, tName, tFp)) return true;
        if ((NON_INSPECT_ACTION_LABEL_RE.test(txt) || NON_INSPECT_ACTION_LABEL_RE.test(aria)) && !hasNonActionEntityChild(el, tName, tFp)) return true;
        if (!explicitNodeCard && (/^\s*(?:copy|release|unlock|revoke)\b/i.test(txt) || /^\s*(?:copy|release|unlock|revoke)\b/i.test(aria))) return true;

        if (FILE_PATH_PREFIX_RE.test(txt) || FILE_PATH_PREFIX_RE.test(aria)) return true;
        if (ALWAYS_SECONDARY_PREFIX_RE.test(txt) || ALWAYS_SECONDARY_PREFIX_RE.test(aria)) return true;
        if (RESOURCE_HEADING_PREFIX_RE.test(txt) || RESOURCE_HEADING_PREFIX_RE.test(aria)) return true;
        if (hasSecondaryTitleOnly(el, tName, tFp)) return true;

        if (!explicitNodeCard) {
          if (SECONDARY_BADGE_PREFIX_RE.test(txt) || SECONDARY_BADGE_PREFIX_RE.test(aria)) return true;
        }
        return false;
      };

      const isNonInspectCardAction = (c, tName = name, tFp = fp, oName = excludeName, oFp = excludeFp) => {
        if (isHardSecondary(c, tName, tFp, oName, oFp)) return true;
        if (isExplicitNodeCard(c, tName, tFp, oName, oFp)) return false;
        const txt = String(c.textContent || '').trim();
        const aria = String(c.getAttribute('aria-label') || '').trim();
        const clsId = `${c.id || ''} ${c.className || ''}`;
        const label = `${aria} ${txt}`.trim();
        if (/^[+\-×x]$/i.test(txt)) return true;
        if (isActionClass(c)) return true;
        if (
          /\b(?:pill|badge|chip)\b/i.test(clsId)
          && !hasEntity(label, tName, tFp)
          && !/\b(?:node|inspect|detail|open|view|select)\b/i.test(clsId)
        ) {
          return true;
        }
        if (TAG_EDITOR_LABEL_RE.test(label) && !hasNonActionEntityChild(c, tName, tFp)) return true;
        if (NON_INSPECT_ACTION_LABEL_RE.test(label) && !hasNonActionEntityChild(c, tName, tFp)) return true;
        return false;
      };

      const isInspectActionButton = (c) => {
        if (isNonInspectCardAction(c)) return false;
        const txt = String(c.textContent || '').trim();
        const aria = String(c.getAttribute('aria-label') || '').trim();
        const clsId = `${c.id || ''} ${c.className || ''}`;
        const meta = `${aria} ${txt} ${clsId}`;
        if (/\b(?:leases?|locks?|workflows?|goals?|teams?|tags?|messages?|dms?|chat|history|audit|logs?)\b/i.test(`${aria} ${txt}`)) {
          return false;
        }
        return /\b(?:inspect|details?|view|open|select|show|info)\b/i.test(meta);
      };

      const isSoftSecondaryLabel = (el) => {
        const txt = String(el.textContent || '').trim();
        const aria = String(el.getAttribute('aria-label') || '').trim();
        const combined = `${aria} ${txt}`.trim();
        if (!combined) return false;
        return /\b(?:lease|release|copy|unlock|revoke|workflow|lock)\b/i.test(combined) && !/\bnode\b/i.test(combined);
      };

      const isPrimary = (el, tName = name, tFp = fp, oName = excludeName, oFp = excludeFp) => !isHardSecondary(el, tName, tFp, oName, oFp);

      const matchesClean = (el) => {
        const own = getOwnMeta(el);
        const meta = getFullMeta(el);
        if (hasEntity(own, excludeName, excludeFp)) return false;
        if (!hasEntity(meta, name, fp) || hasEntity(meta, excludeName, excludeFp)) return false;
        if (!matchesOwn(el)) {
          const desc = el.querySelectorAll('*');
          if (desc.some((c) => (
            hasEntity(getOwnMeta(c), excludeName, excludeFp)
            || (isControl(c) && hasEntity(getFullMeta(c), excludeName, excludeFp))
          ))) {
            return false;
          }
          const elIsCard = isCardEl(el);
          const isPureTagEditorAction = (c) => {
            const cTxt = String(c.textContent || '').trim();
            const cAria = String(c.getAttribute('aria-label') || '').trim();
            const cClsId = `${c.id || ''} ${c.className || ''}`;
            return TAG_EDITOR_LABEL_RE.test(`${cAria} ${cTxt}`.trim())
              || /\b(?:edit-tags|set-tags|clear-tags|add-tag|remove-tag|tag-btn|tags-btn|tag-action|tag-editor|tag-edit)\b/i.test(cClsId);
          };
          const isBlockingSubDesc = (c) => (
            (isControl(c) || isHardSecondary(c))
            && !(elIsCard && isPureTagEditorAction(c))
          );
          if (desc.some((c) => isBlockingSubDesc(c) && hasEntity(getFullMeta(c), name, fp))) {
            let hasIndependentCleanText = hasEntity(directText(el), name, fp) && !isHardSecondary(el);
            if (!hasIndependentCleanText) {
              for (const d of desc) {
                if (isBlockingSubDesc(d)) continue;
                let anc = d.parentNode;
                let insideBlocked = false;
                while (anc && anc !== el && anc.nodeType === 1) {
                  if (isBlockingSubDesc(anc)) {
                    insideBlocked = true;
                    break;
                  }
                  anc = anc.parentNode;
                }
                if (insideBlocked) continue;
                if (hasEntity(`${getOwnMeta(d)} ${directText(d)}`, name, fp)) {
                  hasIndependentCleanText = true;
                  break;
                }
              }
            }
            if (!hasIndependentCleanText) return false;
          }
        }
        return true;
      };

      const STRICT_SUBTEXT_CLASS_RE = /\b(?:sub|node-sub|card-sub|card-meta|meta|desc|hint|peer-chip|wf-peers|collab\w*)\b/i;
      const SUBTEXT_CLASS_RE = /\b(?:sub|node-sub|card-sub|card-meta|meta|desc|hint|peer-chip|peers|wf-peers|members|collab\w*)\b/i;
      const SUBTEXT_PREFIX_RE = /^\s*(?:peer|peers|collaborat\w*|with|members?|related(?:\s+to)?|reports?(?:\s+to)?|depends?(?:\s+on)?|linked(?:\s+to)?|connected(?:\s+to)?|supervisor|mentor|partner|lead|worker|assigned(?:\s+to)?)\b[:\s]/i;
      const RELATION_CUE_RE = /\b(?:peer|peers|collaborat\w*|with|related|reports?|depends?|linked|connected|supervisor|mentor|partner|lead|worker|assigned|shared)\b/i;
      const SUMMARY_PREFIX_RE = /^\s*(?:workflow(?!\s+(?:member|peer)\b)s?|goals?|teams?|groups?|merged|creators?|owners?|members|holders?|leaseholders?|locked\s+by|held\s+by|coordinators?|authors?|initiators?|proposers?|requesters?|assignees?|(?:created|started|proposed|requested|initiated)\s+by|active\s+leases?|held\s+leases?|file\s+locks?|leases?\s+(?:for|on|of|by|held\s+by)|locks?\s+(?:for|on|of|by|held\s+by))\b[:\s]/i;

      const isSubtextContainerForMixed = (c) => {
        const cls = String(c.className || '');
        const txt = String(c.textContent || '').trim();
        const hasTitleClass = /\b(?:title|node-title|card-title|node-name|name|header|label)\b/i.test(cls);
        if (SUBTEXT_CLASS_RE.test(cls)) {
          return RELATION_CUE_RE.test(txt);
        }
        if (!hasTitleClass && SUBTEXT_PREFIX_RE.test(txt) && RELATION_CUE_RE.test(txt)) {
          return true;
        }
        return false;
      };

      const isStrictSubtextContainer = (c) => {
        const cls = String(c.className || '');
        const txt = String(c.textContent || '').trim();
        const hasTitleClass = /\b(?:title|node-title|card-title|node-name|name|header|label)\b/i.test(cls);
        if (STRICT_SUBTEXT_CLASS_RE.test(cls)) {
          return RELATION_CUE_RE.test(txt) || STRICT_SUBTEXT_CLASS_RE.test(cls);
        }
        if (!hasTitleClass && SUBTEXT_PREFIX_RE.test(txt) && RELATION_CUE_RE.test(txt)) {
          return true;
        }
        return false;
      };

      const isInSubtextWithin = (desc, root) => {
        let cur = desc;
        while (cur && cur !== root && cur.nodeType === 1) {
          if (isSubtextContainerForMixed(cur)) return true;
          cur = cur.parentNode;
        }
        return false;
      };

      const isSubtextOrRelation = (el) => isSubtextContainerForMixed(el) || SUBTEXT_PREFIX_RE.test(String(el.textContent || '').trim());

      const hasDelegatedOrDirectClick = (el) => {
        let cur = el;
        while (cur && cur.nodeType === 1) {
          if (cur._listeners?.has('click')) return true;
          cur = cur.parentNode;
        }
        return Boolean(el.ownerDocument?._listeners?.has('click'));
      };

      const isStructurallySeparatedCardFor = (el, tName, tFp, oName, oFp, { requireClick = true } = {}) => {
        const tag = el.tagName.toLowerCase();
        const cls = String(el.className || '');
        const id = String(el.id || '');
        if (tag === 'svg') return false;
        if (MIXED_SUMMARY_CLASS_RE.test(cls) || /\bmerged\b/i.test(`${id} ${cls}`)) return false;
        if (requireClick && !el._listeners?.has('click')) {
          const isValidDelegatedCard = hasDelegatedOrDirectClick(el)
            && (tag === 'g' || isNativeOrRoleControl(el) || el.hasAttribute('tabindex') || NODE_CARD_CLASS_RE.test(cls) || /\bcard\b/i.test(cls));
          if (!isValidDelegatedCard) return false;
        }
        const descendants = el.querySelectorAll('*');
        const elIsCard = isCardEl(el);
        const isAllowedInnerControl = (c) => {
          if (!elIsCard) return false;
          const cTag = c.tagName.toLowerCase();
          const cMeta = getFullMeta(c);
          if (hasEntity(cMeta, oName, oFp) || !hasEntity(cMeta, tName, tFp)) return false;
          if (isHardSecondary(c, tName, tFp, oName, oFp)) return false;
          if (!requireClick) return true;
          if (cTag === 'button' || cTag === 'a' || cTag === 'span') return true;
          return !isNativeOrRoleControl(c) && !c._listeners?.has('click');
        };
        if (descendants.some((c) => (
          isControl(c)
          && (
            hasEntity(getFullMeta(c), oName, oFp)
            || (
              isPrimary(c, tName, tFp, oName, oFp)
              && !isNonInspectCardAction(c, tName, tFp, oName, oFp)
              && hasEntity(getFullMeta(c), tName, tFp)
              && !isAllowedInnerControl(c)
            )
          )
        ))) return false;
        if (hasEntity(directText(el), oName, oFp)) return false;

        let hasPrimaryTarget = false;
        const elDirect = directText(el);
        if (elDirect && hasEntity(elDirect, tName, tFp) && !hasEntity(elDirect, oName, oFp) && !SUMMARY_PREFIX_RE.test(elDirect)) {
          hasPrimaryTarget = true;
        }
        const isInsideSecondaryDesc = (node) => {
          let p = node;
          while (p && p !== el && p.nodeType === 1) {
            const pTxt = String(p.textContent || '').trim();
            if (SUMMARY_PREFIX_RE.test(pTxt) || isHardSecondary(p, tName, tFp, oName, oFp)) return true;
            p = p.parentNode;
          }
          return false;
        };
        for (const c of descendants) {
          if (isInSubtextWithin(c, el)) continue;
          const cFull = getFullMeta(c);
          const cTxt = String(c.textContent || '').trim();
          const cDirect = directText(c);
          if (SUMMARY_PREFIX_RE.test(cTxt) && (hasEntity(cTxt, tName, tFp) || hasEntity(cTxt, oName, oFp))) return false;
          if (isHardSecondary(c, tName, tFp, oName, oFp) && (hasEntity(cFull, tName, tFp) || hasEntity(cFull, oName, oFp))) {
            if (/\b(?:title|node-title|card-title|header|heading|label)\b/i.test(String(c.className || '')) || /^h[1-6]$/i.test(c.tagName)) {
              return false;
            }
            continue;
          }
          if (isInsideSecondaryDesc(c)) continue;
          if (hasEntity(cDirect, oName, oFp)) return false;
          const hasSubtextDesc = c.querySelectorAll('*').some((d) => isSubtextContainerForMixed(d));
          if (!hasSubtextDesc && hasEntity(cFull, oName, oFp)) return false;
          if (!hasSubtextDesc && matchesCleanFor(c, tName, tFp, oName, oFp)) hasPrimaryTarget = true;
        }
        if (!hasPrimaryTarget) return false;

        return descendants.some(
          (c) => isInSubtextWithin(c, el) && hasEntity(getFullMeta(c), oName, oFp),
        );
      };

      const isClickableNodeCard = (x, tName = name, tFp = fp, oName = excludeName, oFp = excludeFp) => (
        (isNativeOrRoleControl(x) || Boolean(x._listeners?.has('click')) || x.hasAttribute('tabindex'))
        && isCardEl(x)
        && !isHardSecondary(x, tName, tFp, oName, oFp)
        && !isNonInspectCardAction(x, tName, tFp, oName, oFp)
      );

      const hasMergedCardOwnAncestor = (el) => {
        const elTag = el.tagName.toLowerCase();
        const elCls = String(el.className || '');
        const elIsNodeCard = isCardEl(el);
        let cur = el.parentNode;
        while (cur && cur !== graphPanel && cur.nodeType === 1) {
          const curMeta = `${cur.id || ''} ${cur.className || ''}`;
          if (VIEW_CONTAINER_HINT_RE.test(curMeta)) {
            cur = cur.parentNode;
            continue;
          }
          if (!matchesOwn(cur) && hasEntity(getFullMeta(cur), excludeName, excludeFp)) {
            const curCls = String(cur.className || '');
            const curTag = cur.tagName.toLowerCase();
            const isExplicitMerged = /\b(?:merged-card|merged-svg-group|workflow-box|wf-box|summary-box|hive-pair)\b/i.test(curCls) || /\bmerged\b/i.test(curMeta);
            if (isExplicitMerged) return true;
            if (!elIsNodeCard) {
              let subP = isNativeOrRoleControl(el) ? el.parentNode : el;
              while (subP && subP !== cur && subP.nodeType === 1) {
                if (isStrictSubtextContainer(subP) || (!isNativeOrRoleControl(el) && isSubtextOrRelation(subP))) return true;
                subP = subP.parentNode;
              }
            }
            if (GROUP_WRAPPER_CLASS_RE.test(curCls) || cur.hasAttribute('data-group')) {
              if (curTag === 'g') {
                if (!(elTag === 'g' && (elIsNodeCard || matchesOwn(el)) && !/\b(?:member|chip|badge|pill)\b/i.test(elCls))) {
                  return true;
                }
              } else if (!elIsNodeCard && (!isNativeOrRoleControl(el) || /(?:^|\s)(?:chip|pill|badge|member|[\w-]+-(?:chip|pill|badge))(?=$|\s)/i.test(elCls))) {
                return true;
              }
            }
            if (/\b(?:wf-card|team-card|goal-card|workflow-card|group-card|summary-card|cluster-card|cluster-box|hive-cluster|team-box)\b/i.test(curCls)) {
              const hasSeparateClickableCard = (
                isClickableNodeCard(el)
                && (!cur._listeners?.has('click') || Boolean(el._listeners?.has('click')) || isNativeOrRoleControl(el))
                && !hasEntity(directText(cur), excludeName, excludeFp)
                && !hasEntity(directText(cur), name, fp)
                && cur.querySelectorAll('*').some((sib) => (
                  sib !== el
                  && !sib.contains(el)
                  && !el.contains(sib)
                  && isClickableNodeCard(sib, excludeName, excludeFp, name, fp)
                  && (matchesOwnFor(sib, excludeName, excludeFp, name, fp) || matchesCleanFor(sib, excludeName, excludeFp, name, fp))
                ))
              );
              if (hasSeparateClickableCard) {
                cur = cur.parentNode;
                continue;
              }
              if (Boolean(cur._listeners?.has('click'))) return true;
              const hasSeparateExcludeControl = cur.querySelectorAll('*').some((sib) => (
                sib !== el
                && !sib.contains(el)
                && !el.contains(sib)
                && (isExplicitControl(sib) || isCardEl(sib))
                && !isHardSecondary(sib, excludeName, excludeFp, name, fp)
                && (
                  matchesOwnFor(sib, excludeName, excludeFp, name, fp)
                  || matchesCleanFor(sib, excludeName, excludeFp, name, fp)
                  || (isCardEl(sib) && isStructurallySeparatedCardFor(sib, excludeName, excludeFp, name, fp, { requireClick: false }))
                )
              ));
              if (!((elIsNodeCard || isNativeOrRoleControl(el)) && hasSeparateExcludeControl)) return true;
              cur = cur.parentNode;
              continue;
            }
            if (ENTITY_CARD_CLASS_RE.test(curCls) || /\b(?:peer-box|org-box|node-box|item-box|org-item)\b/i.test(curCls) || Boolean(cur._listeners?.has('click')) || curTag === 'button') {
              const hasSeparateExcludeControl = cur.querySelectorAll('*').some((sib) => (
                sib !== el
                && !sib.contains(el)
                && !el.contains(sib)
                && isExplicitControl(sib)
                && !isHardSecondary(sib, excludeName, excludeFp, name, fp)
                && (
                  matchesOwnFor(sib, excludeName, excludeFp, name, fp)
                  || matchesCleanFor(sib, excludeName, excludeFp, name, fp)
                  || (isCardEl(sib) && isStructurallySeparatedCardFor(sib, excludeName, excludeFp, name, fp, { requireClick: false }))
                )
              ));
              if (hasSeparateExcludeControl && (isNativeOrRoleControl(el) || elIsNodeCard)) {
                cur = cur.parentNode;
                continue;
              }
              if (hasEntity(directText(cur), excludeName, excludeFp)) return true;
              const nonSubExcludes = cur.querySelectorAll('*').some((d) => {
                if (d === el || d.contains(el) || el.contains(d)) return false;
                let p = d;
                while (p && p !== cur) {
                  if (isSubtextOrRelation(p)) return false;
                  p = p.parentNode;
                }
                return hasEntity(directText(d), excludeName, excludeFp);
              });
              if (nonSubExcludes) return true;
            }
            if (elTag === 'span' && !isNativeOrRoleControl(el) && !elIsNodeCard) {
              const hasSeparateExclude = cur
                .querySelectorAll('div, p, section, li, tr, article, button, a, g, text, tspan, [role="button"], [role="listitem"], [data-node-id], [data-fp], [data-id], [data-fingerprint], [data-peer-fp], [data-peer-id], [data-member-fp], [data-member-id], span.org-node, span.node-pill, span.org-pill, span.peer-node')
                .some((sib) => (
                  sib !== el
                  && !sib.contains(el)
                  && !el.contains(sib)
                  && (matchesOwnFor(sib, excludeName, excludeFp, name, fp) || matchesCleanFor(sib, excludeName, excludeFp, name, fp))
                ));
              if (!hasSeparateExclude) return true;
            }
          }
          cur = cur.parentNode;
        }
        return false;
      };

      const matchesDistinct = (el) => {
        if (matchesOwn(el)) return !hasMergedCardOwnAncestor(el);
        const own = getOwnMeta(el);
        const full = getFullMeta(el);
        if (hasEntity(own, excludeName, excludeFp)) return false;
        if (!hasEntity(full, name, fp)) return false;
        const descendants = el.querySelectorAll('*');
        if (!hasEntity(full, excludeName, excludeFp)) {
          if (descendants.some((c) => hasEntity(getOwnMeta(c), excludeName, excludeFp))) return false;
          const childMatchesTarget = descendants.some((c) => hasEntity(getFullMeta(c), name, fp));
          return !childMatchesTarget;
        }
        return isStructurallySeparatedCardFor(el, name, fp, excludeName, excludeFp, { requireClick: true });
      };

      const hasMixedNonOwnAncestor = (el) => {
        const elTag = el.tagName.toLowerCase();
        const elCls = String(el.className || '');
        const elTxt = String(el.textContent || '').trim();
        const elHasNodeClass = isCardEl(el);
        const elHasSubtextClass = SUBTEXT_CLASS_RE.test(elCls);
        const elIsNonCardSubtextPrefix = !elHasNodeClass
          && /^\s*(?:collaborat\w*|with|members?|related(?:\s+to)?|reports?(?:\s+to)?|depends?(?:\s+on)?|linked(?:\s+to)?|connected(?:\s+to)?|supervisor|mentor|partner|holder|assigned(?:\s+to)?|owner|creator)\b[:\s]/i.test(elTxt);
        const elIsBarePeerPrefix = !elHasNodeClass
          && !isControl(el)
          && /^\s*(?:peer|peers|lead|worker)\b[:\s]/i.test(elTxt);

        let cur = el.parentNode;
        while (cur && cur !== graphPanel && cur.nodeType === 1) {
          if (!matchesOwn(cur) && hasEntity(getFullMeta(cur), excludeName, excludeFp)) {
            if (elHasSubtextClass || elIsNonCardSubtextPrefix) return true;
            const curTag = cur.tagName.toLowerCase();
            const curRole = String(cur.getAttribute('role') || '').trim().toLowerCase();
            const curCls = String(cur.className || '');
            const curIdCls = `${cur.id || ''} ${curCls}`;
            if (!elHasNodeClass) {
              let subP = isNativeOrRoleControl(el)
                ? el.parentNode
                : (VIEW_CONTAINER_HINT_RE.test(curIdCls) ? el.parentNode : el);
              while (subP && subP !== cur && subP.nodeType === 1) {
                if (isStrictSubtextContainer(subP) || (!isNativeOrRoleControl(el) && isSubtextOrRelation(subP))) return true;
                subP = subP.parentNode;
              }
            }
            if (elTag === 'span' && !isControl(el) && !elHasNodeClass) return true;
            const curIsValidCard = isCardEl(cur);
            if (
              (matchesOwn(el) || (matchesClean(el) && !isInSubtextWithin(el, cur)))
              && !elHasSubtextClass
              && !elIsNonCardSubtextPrefix
              && curIsValidCard
              && isStructurallySeparatedCardFor(cur, name, fp, excludeName, excludeFp, { requireClick: false })
            ) {
              cur = cur.parentNode;
              continue;
            }
            const isExplicitMerged = /\b(?:merged-card|merged-svg-group|workflow-box|wf-box|summary-box|hive-pair)\b/i.test(curCls) || /\bmerged\b/i.test(curIdCls);
            if (isExplicitMerged) return true;
            const hasSeparateClickableCard = (
              isClickableNodeCard(el)
              && (!cur._listeners?.has('click') || Boolean(el._listeners?.has('click')) || isNativeOrRoleControl(el))
              && !hasEntity(directText(cur), excludeName, excludeFp)
              && !hasEntity(directText(cur), name, fp)
              && cur.querySelectorAll('*').some((sib) => (
                sib !== el
                && !sib.contains(el)
                && !el.contains(sib)
                && isClickableNodeCard(sib, excludeName, excludeFp, name, fp)
                && (matchesOwnFor(sib, excludeName, excludeFp, name, fp) || matchesCleanFor(sib, excludeName, excludeFp, name, fp))
              ))
            );
            if (hasSeparateClickableCard) {
              cur = cur.parentNode;
              continue;
            }
            if (
              curTag === 'button'
              || curTag === 'a'
              || curTag === 'li'
              || curTag === 'tr'
              || curTag === 'article'
              || CONTAINER_ITEM_ROLES.has(curRole)
              || MERGED_ANCESTOR_CLASS_RE.test(curCls)
              || /\b(?:peer-box|org-box|node-box|item-box)\b/i.test(curCls)
            ) {
              return true;
            }
            const hasSeparateSvgExclude = curTag === 'g' && cur
              .querySelectorAll('g, text, tspan, [data-node-id], [data-fp], [data-id], [data-fingerprint], [data-peer-fp], [data-peer-id], [data-member-fp], [data-member-id]')
              .some((sib) => (
                sib !== el
                && !sib.contains(el)
                && !el.contains(sib)
                && (matchesOwnFor(sib, excludeName, excludeFp, name, fp) || matchesCleanFor(sib, excludeName, excludeFp, name, fp))
              ));
            if (curTag === 'g') {
              if (
                Boolean(cur._listeners?.has('click'))
                || SVG_MERGED_G_CLASS_RE.test(curCls)
                || !hasSeparateSvgExclude
                || (GROUP_WRAPPER_CLASS_RE.test(curCls) && !(elTag === 'g' && (elHasNodeClass || matchesOwn(el)) && !/\b(?:member|chip|badge|pill)\b/i.test(elCls)))
                || (!isControl(el) && !elHasNodeClass && /\b(?:group|team|wf|workflow|goal|org|summary|pair|box)\b/i.test(curCls))
              ) {
                return true;
              }
            }
            if (
              (GROUP_WRAPPER_CLASS_RE.test(curCls) || cur.hasAttribute('data-group'))
              && curTag !== 'g'
              && !elHasNodeClass
              && (!isNativeOrRoleControl(el) || /(?:^|\s)(?:chip|pill|badge|member|[\w-]+-(?:chip|pill|badge))(?=$|\s)/i.test(elCls))
            ) {
              return true;
            }
            if (elIsBarePeerPrefix && !/\b(?:org-view|nodes-box|graph|view|list)\b/i.test(curIdCls)) {
              return true;
            }
            if (hasEntity(directText(cur), excludeName, excludeFp)) {
              return true;
            }
            const hasSeparateExclude = cur
              .querySelectorAll('div, p, section, li, tr, article, button, a, g, text, tspan, [role="button"], [role="listitem"], [data-node-id], [data-fp], [data-id], [data-fingerprint], [data-peer-fp], [data-peer-id], [data-member-fp], [data-member-id], span.org-node, span.node-pill, span.org-pill, span.peer-node')
              .some((sib) => {
                if (sib === el || sib.contains(el) || el.contains(sib)) return false;
                if (matchesOwnFor(sib, excludeName, excludeFp, name, fp)) return true;
                if (matchesCleanFor(sib, excludeName, excludeFp, name, fp)) return true;
                const sibFull = getFullMeta(sib);
                if (hasEntity(sibFull, excludeName, excludeFp) && isStructurallySeparatedCardFor(sib, excludeName, excludeFp, name, fp, { requireClick: false })) {
                  return true;
                }
                return false;
              });
            if (!hasSeparateExclude) {
              return true;
            }
          }
          cur = cur.parentNode;
        }
        return false;
      };

      const innermost = (els) => els.filter((el) => !els.some((other) => other !== el && el.contains(other)));

      const preferPrimary = (list) => {
        const primary = list.filter((el) => !isSoftSecondaryLabel(el));
        return primary.length > 0 ? primary : list;
      };

      const preferBlockCardsOverPassiveInline = (pool) => {
        const nonInline = pool.filter((el) => {
          const tag = el.tagName.toLowerCase();
          const cls = String(el.className || '');
          if (isNativeOrRoleControl(el)) return true;
          if (tag === 'span' && !isCardEl(el)) return false;
          if (PASSIVE_MEMBER_BADGE_RE.test(cls) && !isCardEl(el) && !Boolean(el._listeners?.has('click'))) return false;
          return true;
        });
        if (nonInline.length === 0) return pool;
        const withNodeClass = nonInline.filter((el) => isCardEl(el) || isNativeOrRoleControl(el));
        return withNodeClass.length > 0 ? withNodeClass : nonInline;
      };

      const isBlockOrCard = (el) => {
        const tag = el.tagName.toLowerCase();
        const cls = String(el.className || '');
        if (PASSIVE_MEMBER_BADGE_RE.test(cls) && !isCardEl(el)) return false;
        return BLOCK_ITEM_TAGS.has(tag)
          || tag === 'g'
          || EXPLICIT_NODE_CARD_CLASS_RE.test(cls)
          || isCardEl(el)
          || ENTITY_CARD_CLASS_RE.test(cls);
      };

      const pickControl = (list) => {
        const base = preferPrimary(list);
        if (base.length === 0) return null;
        const hasAnyId = (el) => hasPeerIdAttr(el);
        const withClick = base.filter((el) => Boolean(el._listeners?.has('click')));
        if (withClick.length > 0) {
          const clickNative = withClick.filter(isNativeOrRoleControl);
          const clickStage = clickNative.length > 0 ? clickNative : withClick;
          const clickWithId = clickStage.filter(hasAnyId);
          const pool = innermost(preferBlockCardsOverPassiveInline(clickWithId.length > 0 ? clickWithId : clickStage));
          return pool[0];
        }
        const native = base.filter(isNativeOrRoleControl);
        if (native.length > 0) {
          const nativeWithId = native.filter(hasAnyId);
          const pool = innermost(preferBlockCardsOverPassiveInline(nativeWithId.length > 0 ? nativeWithId : native));
          return pool[0];
        }
        const withId = base.filter(hasAnyId);
        if (withId.length > 0) {
          const pool = innermost(preferBlockCardsOverPassiveInline(withId));
          return pool[0];
        }
        const pool = innermost(preferBlockCardsOverPassiveInline(base));
        return pool[0];
      };

      const pickBlockFirst = (list) => {
        const base = preferPrimary(list);
        const pool = innermost(base);
        const blocks = pool.filter((el) => BLOCK_ITEM_TAGS.has(el.tagName.toLowerCase()));
        return (blocks.length > 0 ? blocks : pool)[0] || null;
      };

      // 1. Direct-click controls explicitly tagged for target via own data-*/aria-label metadata,
      //    or clickable/delegated inspection action children across ALL own-tagged elements.
      const ownInteractive = allEls.filter(
        (el) => isControl(el) && matchesOwn(el) && isPrimary(el) && !hasMergedCardOwnAncestor(el),
      );
      if (ownInteractive.length > 0) {
        const ownWithClick = ownInteractive.filter((el) => Boolean(el._listeners?.has('click')) && !isNonInspectCardAction(el));
        if (ownWithClick.length > 0) return pickControl(ownWithClick);

        const orderedOwn = [
          ...preferPrimary(ownInteractive.filter(isBlockOrCard)),
          ...preferPrimary(ownInteractive.filter((el) => !isBlockOrCard(el))),
        ];
        const orderedPool = [...orderedOwn, ...ownInteractive.filter((x) => !orderedOwn.includes(x))];
        const ownChildButtons = [];
        const seenBtns = new Set();
        for (const own of orderedPool) {
          const children = allEls.filter((c) => (
            c !== own
            && own.contains(c)
            && !seenBtns.has(c)
            && isNativeOrRoleControl(c)
            && !hasEntity(getFullMeta(c), excludeName, excludeFp)
            && isPrimary(c)
            && !isNonInspectCardAction(c)
          ));
          for (const c of children) {
            seenBtns.add(c);
            ownChildButtons.push(c);
          }
        }

        if (ownChildButtons.length > 0) {
          const namedButtons = ownChildButtons.filter((c) => matchesClean(c) || matchesDistinct(c));
          if (namedButtons.length > 0) {
            return pickControl(namedButtons);
          }
        }

        const nativeOwn = ownInteractive.filter((el) => isNativeOrRoleControl(el) && !isNonInspectCardAction(el));
        if (nativeOwn.length > 0) {
          const nativeButtons = nativeOwn.filter((el) => {
            const tag = el.tagName.toLowerCase();
            return tag === 'button' || tag === 'a';
          });
          if (nativeButtons.length > 0) return pickControl(nativeButtons);
        }

        const hasDelegatedNodeCard = orderedPool.some(
          (x) => isCardEl(x) && hasDelegatedOrDirectClick(x),
        );
        if (ownChildButtons.length > 0) {
          const inspectButtons = ownChildButtons.filter(isInspectActionButton);
          if (inspectButtons.length > 0) {
            return pickControl(inspectButtons);
          }
          if (nativeOwn.length === 0 && !hasDelegatedNodeCard) {
            return pickControl(ownChildButtons);
          }
        }

        if (nativeOwn.length > 0) return pickControl(nativeOwn);
      }

      // 2. Direct click-listener controls matching target cleanly without a mixed non-own wrapper ancestor.
      const clickableClean = allEls.filter(
        (el) => Boolean(el._listeners?.has('click')) && matchesClean(el) && !hasMixedNonOwnAncestor(el) && isPrimary(el) && !isNonInspectCardAction(el),
      );
      if (clickableClean.length > 0) return pickControl(clickableClean);

      // 3. Direct click-listener controls matching target distinctly.
      const clickableDistinct = allEls.filter(
        (el) => Boolean(el._listeners?.has('click')) && matchesDistinct(el) && !hasMixedNonOwnAncestor(el) && isPrimary(el) && !isNonInspectCardAction(el),
      );
      if (clickableDistinct.length > 0) return pickControl(clickableDistinct);

      // 4. Native/role interactive controls matching target cleanly without a mixed non-own wrapper ancestor.
      const cleanInteractive = allEls.filter(
        (el) => isControl(el) && matchesClean(el) && !hasMixedNonOwnAncestor(el) && isPrimary(el) && !isNonInspectCardAction(el),
      );
      const nativeClean = cleanInteractive.filter(isNativeOrRoleControl);
      if (nativeClean.length > 0) return pickControl(nativeClean);

      // 5. Passive own-tagged interactive controls ([data-node-id], [data-fp], [data-id], [data-fingerprint], [data-peer-fp], [data-peer-id], [data-member-fp], [data-member-id], <g>), preferring block cards over inline spans.
      const ownSafe = ownInteractive.filter((el) => {
        if (isNonInspectCardAction(el)) return false;
        const tag = el.tagName.toLowerCase();
        return tag !== 'span' || isNativeOrRoleControl(el) || !hasMixedNonOwnAncestor(el);
      });
      if (ownSafe.length > 0) return pickControl(ownSafe);

      // 6. Other clean interactive controls (e.g. [tabindex], <g>).
      if (cleanInteractive.length > 0) {
        const explicitClean = cleanInteractive.filter(isExplicitControl);
        return pickControl(explicitClean.length > 0 ? explicitClean : cleanInteractive);
      }

      // 7. Other interactive controls matching target distinctly without mixed non-own ancestors.
      const distinctInteractive = allEls.filter(
        (el) => isControl(el) && matchesDistinct(el) && !hasMixedNonOwnAncestor(el) && isPrimary(el) && !isNonInspectCardAction(el),
      );
      if (distinctInteractive.length > 0) return pickControl(distinctInteractive);

      // 8. Generic visible elements matching target cleanly without a mixed non-own wrapper ancestor.
      const cleanGeneric = allEls.filter((el) => matchesClean(el) && !hasMixedNonOwnAncestor(el) && isPrimary(el) && !isNonInspectCardAction(el));
      if (cleanGeneric.length > 0) return pickBlockFirst(cleanGeneric);

      // 9. Fallback to distinct non-container entity elements without a mixed non-own wrapper ancestor.
      const distinctGeneric = allEls.filter(
        (el) => matchesDistinct(el) && !hasMixedNonOwnAncestor(el) && isPrimary(el) && !isNonInspectCardAction(el),
      );
      if (distinctGeneric.length > 0) return pickBlockFirst(distinctGeneric);

      return null;
    };

    const workerTarget = findVisibleEntityTarget('OrgWorker', nodeB.deviceFp, 'OrgLead', nodeA.deviceFp, null, preClickDrawers);
    assert.ok(workerTarget, 'Org view missing visible clickable entity node/card for OrgWorker');
    await ui.click(workerTarget);

    const drawer1 = await ui.waitForUi(
      () => findUpdatedDetailDrawer(snap0, 'OrgWorker', nodeB.deviceFp, drawerTextBefore, [workerTarget]),
      { message: 'Detail drawer did not display inspected OrgWorker node details after click' },
    );
    const after1 = getVisibleText(drawer1);
    const snap1 = captureDrawerSnapshot();

    const leadTarget = findVisibleEntityTarget('OrgLead', nodeA.deviceFp, 'OrgWorker', nodeB.deviceFp, workerTarget, [...preClickDrawers, drawer1]);
    assert.ok(leadTarget, 'Org view missing visible clickable entity node/card for OrgLead');
    await ui.click(leadTarget);
    const drawer2 = await ui.waitForUi(
      () => findUpdatedDetailDrawer(snap1, 'OrgLead', nodeA.deviceFp, after1, [workerTarget, leadTarget]),
      { message: 'Detail drawer did not update dynamically when clicking second entity OrgLead' },
    );
    assert.notEqual(getVisibleText(drawer2), after1);

    assert.deepEqual(ui.getErrors(), []);
  } finally {
    if (ui) ui.dispose();
    if (peerUi) await peerUi.close();
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});

// ============================================================================
// Area 6: Live Antigravity Installer & Trial Hygiene (F17) — >= 5 Core Tests
// ============================================================================

test('tier1_area6_installer_exists_and_defaults_to_dry_run_with_zero_writes', async () => {
  const installerPath = path.join(PLUGIN_ROOT, 'scripts', 'install-antigravity.mjs');
  assert.ok(existsSync(installerPath), 'Missing plugin/scripts/install-antigravity.mjs');

  const tmpRoot = createTempDir('peerpact-e2e-inst-dry-');
  const targetDir = path.join(tmpRoot, 'gemini-plugins', 'peerpact');
  try {
    const res = await runHookScript(installerPath, ['--target', targetDir], {
      env: buildIsolatedEnv(tmpRoot),
    });
    assert.equal(res.code, 0, `Dry-run installer failed (${res.code}): ${res.stderr}`);
    assert.equal(existsSync(targetDir), false, 'Default --dry-run must write ZERO files to target');
    assert.match(`${res.stdout}\n${res.stderr}`, /dry[- ]?run|plan|symlink|copy/i);
  } finally {
    removeTempDir(tmpRoot);
  }
});

test('tier1_area6_installer_apply_symlink_creates_valid_plugin_symlink', async () => {
  const installerPath = path.join(PLUGIN_ROOT, 'scripts', 'install-antigravity.mjs');
  const tmpRoot = createTempDir('peerpact-e2e-inst-sym-');
  const targetDir = path.join(tmpRoot, 'gemini-plugins', 'peerpact');
  try {
    const res = await runHookScript(installerPath, ['--apply', '--mode', 'symlink', '--target', targetDir], {
      env: buildIsolatedEnv(tmpRoot),
    });
    assert.equal(res.code, 0, `Symlink install failed (${res.code}): ${res.stderr}`);
    assert.ok(lstatSync(targetDir).isSymbolicLink(), `Expected ${targetDir} to be a symlink`);
    assert.equal(realpathSync(targetDir), realpathSync(PLUGIN_ROOT));
    assert.ok(existsSync(path.join(targetDir, 'plugin.json')));
    assert.ok(existsSync(path.join(targetDir, 'hooks.json')));
    assert.ok(existsSync(path.join(targetDir, 'mcp_config.json')));
    assert.ok(existsSync(path.join(targetDir, 'skills', 'peerpact', 'SKILL.md')));
  } finally {
    removeTempDir(tmpRoot);
  }
});

test('tier1_area6_installer_apply_copy_copies_complete_plugin_assets', async () => {
  const installerPath = path.join(PLUGIN_ROOT, 'scripts', 'install-antigravity.mjs');
  const tmpRoot = createTempDir('peerpact-e2e-inst-copy-');
  const targetDir = path.join(tmpRoot, 'gemini-plugins', 'peerpact');
  try {
    const res = await runHookScript(installerPath, ['--apply', '--mode', 'copy', '--target', targetDir], {
      env: buildIsolatedEnv(tmpRoot),
      procTimeoutMs: 60_000,
    });
    assert.equal(res.code, 0, `Copy install failed (${res.code}): ${res.stderr}`);
    assert.equal(lstatSync(targetDir).isSymbolicLink(), false, 'Copy mode must create real directory, not symlink');
    assert.ok(statSync(targetDir).isDirectory());
    for (const rel of [
      'plugin.json',
      'hooks.json',
      'mcp_config.json',
      'scripts/wait-event.mjs',
      'skills/peerpact/SKILL.md',
      'rules/AGENTS.md',
      'sidecars/peer_ui/index.html',
      'adapters/registry.json',
    ]) {
      assert.ok(existsSync(path.join(targetDir, rel)), `Copy install missing '${rel}'`);
    }
  } finally {
    removeTempDir(tmpRoot);
  }
});

test('tier1_area6_installer_check_passes_after_symlink_and_copy_installs', async () => {
  const installerPath = path.join(PLUGIN_ROOT, 'scripts', 'install-antigravity.mjs');
  const tmpRoot = createTempDir('peerpact-e2e-inst-chk-');
  const symTarget = path.join(tmpRoot, 'sym', 'peerpact');
  const copyTarget = path.join(tmpRoot, 'copy', 'peerpact');
  const env = buildIsolatedEnv(tmpRoot);
  try {
    const sApply = await runHookScript(installerPath, ['--apply', '--mode', 'symlink', '--target', symTarget], { env });
    assert.equal(sApply.code, 0, sApply.stderr);
    const sCheck = await runHookScript(installerPath, ['--check', '--target', symTarget], { env });
    assert.equal(sCheck.code, 0, `Symlink --check failed: ${sCheck.stderr}\n${sCheck.stdout}`);

    const cApply = await runHookScript(installerPath, ['--apply', '--mode', 'copy', '--target', copyTarget], { env });
    assert.equal(cApply.code, 0, cApply.stderr);
    const cCheck = await runHookScript(installerPath, ['--check', '--target', copyTarget], { env });
    assert.equal(cCheck.code, 0, `Copy --check failed: ${cCheck.stderr}\n${cCheck.stdout}`);
  } finally {
    removeTempDir(tmpRoot);
  }
});

test('tier1_area6_workspace_binaries_match_manifest_and_optional_installed_parity', async (t) => {
  const wsNode = resolveNodeBinary();
  const wsRelay = resolveRelayBinary();
  assert.ok(existsSync(wsNode), `Resolved node binary is missing: ${wsNode}`);
  assert.ok(existsSync(wsRelay), `Resolved relay binary is missing: ${wsRelay}`);
  const manifest = readFileSync(path.join(REPO_ROOT, 'Cargo.toml'), 'utf8');
  const packageSection = /\[workspace\.package\]([\s\S]*?)(?=\n\[|$)/.exec(manifest)?.[1];
  const workspaceVersion = /^version\s*=\s*"([^"]+)"/m.exec(packageSection || '')?.[1];
  assert.ok(workspaceVersion, 'Workspace package version missing from Cargo.toml');
  const expectedNodeVersion = `peerpact-node ${workspaceVersion}`;
  const expectedRelayVersion = `peerpact-relay ${workspaceVersion}`;
  const [wsNodeVer, wsRelayVer] = await Promise.all([
    execFileAsync(wsNode, ['--version'], { shell: false }),
    execFileAsync(wsRelay, ['--version'], { shell: false }),
  ]);
  assert.equal(wsNodeVer.stdout.trim(), expectedNodeVersion);
  assert.equal(wsRelayVer.stdout.trim(), expectedRelayVersion);
  const suffix = process.platform === 'win32' ? '.exe' : '';
  const installedDirs = [...new Set([path.join(os.homedir(), '.local', 'bin'), '/home/antigravity/.local/bin'])];
  const presentInstallDirs = installedDirs.filter((dir) => {
    const localNode = path.join(dir, `peerpact-node${suffix}`);
    const localRelay = path.join(dir, `peerpact-relay${suffix}`);
    return existsSync(localNode) || existsSync(localRelay);
  });
  await t.test('optional installed-devbox realpath and version parity', {
    skip: presentInstallDirs.length === 0 ? 'No installed devbox node/relay pair is present on this host' : false,
  }, async () => {
    for (const dir of presentInstallDirs) {
      const localNode = path.join(dir, `peerpact-node${suffix}`);
      const localRelay = path.join(dir, `peerpact-relay${suffix}`);
      assert.ok(existsSync(localNode), `Installed node binary is missing: ${localNode}`);
      assert.ok(existsSync(localRelay), `Installed relay binary is missing: ${localRelay}`);
      const [localNodeVer, localRelayVer] = await Promise.all([
        execFileAsync(localNode, ['--version'], { shell: false }),
        execFileAsync(localRelay, ['--version'], { shell: false }),
      ]);
      assert.equal(localNodeVer.stdout.trim(), expectedNodeVersion);
      assert.equal(localRelayVer.stdout.trim(), expectedRelayVersion);
      assert.equal(realpathSync(localNode), realpathSync(wsNode), 'Installed node must point to the resolved workspace binary');
      assert.equal(realpathSync(localRelay), realpathSync(wsRelay), 'Installed relay must point to the resolved workspace binary');
    }
  });
});
