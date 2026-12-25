// Tier 2 (Boundary / Negative): Areas 3 (MCP Auth & Hooks), 4 (Skills/Rules/Manifest), 5 (PeerUI), 6 (Antigravity Installer).
// Opaque-box negative, security, fail-open, XSS, bounds, and hygiene tests.

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  readlinkSync,
  realpathSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

import {
  CANONICAL_52_TOOLS,
  FORBIDDEN_TOS_MATCHERS,
  PEER_UI_DIR,
  PLUGIN_ROOT,
  REPO_ROOT,
  TESTS_E2E_DIR,
  allocatePort,
  buildIsolatedEnv,
  createTempDir,
  evalPeerUiFrontend,
  findOrgViewToggle,
  pairTwoNodes,
  removeTempDir,
  runHookScript,
  runStdioBridge,
  startNode,
  startPeerUiHttpServer,
  waitFor,
} from './lib/harness.mjs';

const execFileAsync = promisify(execFile);

const TOS_SCANNED_EXTS = new Set([
  'rs', 'mjs', 'js', 'ts', 'tsx', 'jsx', 'json', 'toml', 'yml', 'yaml',
  'sh', 'bash', 'ps1', 'cmd', 'bat', 'py', 'md', 'html', 'css', 'svg', 'env',
]);
const TOS_SPECIAL_NAMES = new Set([
  'Dockerfile', 'Containerfile', '.dockerignore', '.gitignore', '.gitattributes',
]);
const TOS_SKIP_DIRS = new Set(['.git', 'node_modules', '.peerpact']);

function collectFilesRecursive(rootDir) {
  const out = [];
  if (!existsSync(rootDir)) return out;
  for (const entry of readdirSync(rootDir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!TOS_SKIP_DIRS.has(entry.name)) {
        out.push(...collectFilesRecursive(path.join(rootDir, entry.name)));
      }
    } else if (entry.isFile()) {
      out.push(path.join(rootDir, entry.name));
    }
  }
  return out;
}

function snapshotTree(root) {
  const hashFile = (file) => createHash('sha256').update(readFileSync(file)).digest('hex');
  const visit = (target) => {
    let info;
    try {
      info = lstatSync(target);
    } catch (err) {
      if (err?.code === 'ENOENT') return { exists: false };
      throw err;
    }
    if (info.isSymbolicLink()) {
      return { exists: true, type: 'symlink', mode: info.mode & 0o7777, target: readlinkSync(target) };
    }
    if (info.isFile()) {
      return { exists: true, type: 'file', mode: info.mode & 0o7777, size: info.size, sha256: hashFile(target) };
    }
    if (!info.isDirectory()) return { exists: true, type: 'other', mode: info.mode & 0o7777 };
    const entries = {};
    const children = readdirSync(target, { withFileTypes: true })
      .sort((a, b) => a.name.localeCompare(b.name));
    for (const child of children) {
      entries[child.name] = visit(path.join(target, child.name));
    }
    return { exists: true, type: 'directory', mode: info.mode & 0o7777, entries };
  };
  return visit(root);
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

function assertInstallerLoaded(installerPath, res) {
  assert.ok(existsSync(installerPath), `Missing installer script: ${installerPath}`);
  assert.equal(
    /ERR_MODULE_NOT_FOUND|Cannot find module|SyntaxError/i.test(res.stderr),
    false,
    `Installer failed to load cleanly: ${res.stderr}`,
  );
}

// ============================================================================
// Area 3: MCP Auth & Hooks — >= 5 Boundary/Negative Tests
// ============================================================================

test('tier2_area3_stdio_bridge_missing_or_wrong_token_returns_32000_without_leaking_token', async () => {
  let node = null;
  let tmpEmpty = null;
  let tmpWrong = null;
  try {
    node = await startNode({ name: 'BridgeAuthNeg' });
    tmpEmpty = createTempDir('peerpact-e2e-bridge-empty-');
    tmpWrong = createTempDir('peerpact-e2e-bridge-wrong-');
    const missingRes = await runStdioBridge([
      { jsonrpc: '2.0', id: 10, method: 'tools/list' },
    ], {
      url: `${node.baseUrl}/mcp`,
      token: '',
      tempDir: tmpEmpty,
    });
    assert.equal(missingRes.responses.length, 1);
    assert.equal(missingRes.responses[0].id, 10);
    assert.equal(missingRes.responses[0].error?.code, -32000);
    assert.equal(missingRes.stdout.includes(node.token), false);
    assert.equal(missingRes.stderr.includes(node.token), false);

    const wrongRes = await runStdioBridge([
      { jsonrpc: '2.0', id: 11, method: 'tools/call', params: { name: 'peerpact_status', arguments: {} } },
    ], {
      url: `${node.baseUrl}/mcp`,
      token: 'wrong-control-token-xyz',
      tempDir: tmpWrong,
    });
    assert.equal(wrongRes.responses.length, 1);
    assert.equal(wrongRes.responses[0].id, 11);
    assert.equal(wrongRes.responses[0].error?.code, -32000);
    assert.equal(wrongRes.stdout.includes(node.token), false);
    assert.equal(wrongRes.stderr.includes(node.token), false);
  } finally {
    if (tmpEmpty) removeTempDir(tmpEmpty);
    if (tmpWrong) removeTempDir(tmpWrong);
    if (node) await node.stop();
  }
});

test('tier2_area3_wait_event_all_modes_fail_open_when_node_is_offline', async () => {
  const closedPort = await allocatePort();
  const tmp = createTempDir('peerpact-e2e-offline-hook-');
  const env = buildIsolatedEnv(tmp, {
    PEERPACT_HOST: '127.0.0.1',
    PEERPACT_PORT_MCP: String(closedPort),
    PEERPACT_CONTROL_TOKEN: '',
  });
  const preArgs = getPreToolUseArgsFromHooks();
  try {
    for (const [label, args, stdin] of [
      ['arm', ['--arm'], { hookEventName: 'SessionStart', conversationId: 'off-1' }],
      ['drain', ['--drain'], { hookEventName: 'PreInvocation', conversationId: 'off-1' }],
      ['stop', ['--stop'], { hookEventName: 'Stop', conversationId: 'off-1', continuationActive: false }],
      ['preToolUse', preArgs, { hookEventName: 'PreToolUse', toolCall: { id: 'toolu_off_1', name: 'write_to_file', args: { TargetFile: 'a.rs' } } }],
    ]) {
      const res = await runHookScript('wait-event.mjs', args, { env, stdin });
      assert.equal(res.code, 0, `${label} must exit 0 when node offline, got ${res.code}: ${res.stderr}`);
      assert.deepEqual(res.json, {}, `${label} must emit {} when node offline, got: ${res.stdout}`);
    }
  } finally {
    removeTempDir(tmp);
  }
});

test('tier2_area3_wait_event_stop_returns_empty_when_continuation_active_or_no_priority_events', async () => {
  const hooks = JSON.parse(readFileSync(path.join(PLUGIN_ROOT, 'hooks.json'), 'utf8'));
  const stopCmd = hooks['peerpact-events']?.Stop?.[0]?.command || '';
  assert.match(stopCmd, /wait-event\.mjs\s+--stop/, `hooks.json Stop must invoke wait-event.mjs --stop, got: ${stopCmd}`);

  let nodeA = null;
  let nodeB = null;
  try {
    nodeA = await startNode({ name: 'StopNegA' });
    nodeB = await startNode({ name: 'StopNegB' });
    await pairTwoNodes(nodeA, nodeB, { projectId: 'proj-stop-neg' });
    const hookEnv = buildIsolatedEnv(nodeB.tempDir, {
      PEERPACT_HOST: '127.0.0.1',
      PEERPACT_PORT_MCP: String(nodeB.mcpPort),
      PEERPACT_DATA_DIR: nodeB.dataDir,
    });

    // 1. No events yet -> --stop returns {} and exits 0.
    const emptyStop = await runHookScript('wait-event.mjs', ['--stop'], {
      env: hookEnv,
      stdin: { hookEventName: 'Stop', conversationId: 'conv-stop-empty', continuationActive: false },
    });
    assert.equal(emptyStop.code, 0);
    assert.deepEqual(emptyStop.json, {});

    // 2. Unaddressed low-priority chatter with continuationActive: false MUST return {}.
    await nodeA.toolCall('peerpact_board_post', {
      project_id: 'proj-stop-neg',
      channel: 'general',
      text: 'LOW_PRIORITY_AMBIENT_CHATTER',
    }, { requireOk: true });
    await waitFor(async () => {
      const p = await nodeB.httpJson('GET', '/v1/events/pending?since=0&project_id=proj-stop-neg');
      return (p.json?.events || []).some((e) => String(e.body).includes('LOW_PRIORITY_AMBIENT_CHATTER'));
    }, { message: 'LOW_PRIORITY_AMBIENT_CHATTER did not arrive on B' });

    const chatterStop = await runHookScript('wait-event.mjs', ['--stop'], {
      env: hookEnv,
      stdin: {
        hookEventName: 'Stop',
        conversationId: 'conv-stop-chatter',
        invocationNum: 1,
        continuationActive: false,
      },
    });
    assert.equal(chatterStop.code, 0, chatterStop.stderr);
    assert.deepEqual(chatterStop.json, {}, `Unaddressed low-priority chatter must return {}, got: ${chatterStop.stdout}`);

    // 3. Priority/addressed event arrives, continuationActive === true MUST return {} WITHOUT consuming it,
    //    and subsequent continuationActive === false MUST wake with decision='continue' and <peer-content>.
    await nodeA.toolCall('peerpact_board_post', {
      project_id: 'proj-stop-neg',
      channel: 'general',
      text: '@all CONTINUATION_ACTIVE_GUARD',
    }, { requireOk: true });
    await waitFor(async () => {
      const p = await nodeB.httpJson('GET', '/v1/events/pending?since=0&project_id=proj-stop-neg');
      return (p.json?.events || []).some((e) => String(e.body).includes('CONTINUATION_ACTIVE_GUARD'));
    }, { message: 'CONTINUATION_ACTIVE_GUARD did not arrive on B' });

    const contStop = await runHookScript('wait-event.mjs', ['--stop'], {
      env: hookEnv,
      stdin: {
        hookEventName: 'Stop',
        conversationId: 'conv-stop-loop',
        invocationNum: 2,
        continuationActive: true,
      },
    });
    assert.equal(contStop.code, 0, contStop.stderr);
    assert.deepEqual(contStop.json, {}, `continuationActive: true must return {}, got: ${contStop.stdout}`);

    const wakeStop = await runHookScript('wait-event.mjs', ['--stop'], {
      env: hookEnv,
      stdin: {
        hookEventName: 'Stop',
        conversationId: 'conv-stop-loop',
        invocationNum: 3,
        continuationActive: false,
      },
    });
    assert.equal(wakeStop.code, 0, wakeStop.stderr);
    assert.equal(wakeStop.json?.decision, 'continue', `Expected decision=continue when continuationActive=false, got: ${wakeStop.stdout}`);
    assert.equal(typeof wakeStop.json?.reason, 'string', `Expected reason string in ${wakeStop.stdout}`);
    assert.ok(wakeStop.json.reason.includes('<peer-content '), wakeStop.stdout);
    assert.ok(wakeStop.json.reason.includes('</peer-content>'), wakeStop.stdout);
    assert.ok(wakeStop.json.reason.includes('CONTINUATION_ACTIVE_GUARD'), wakeStop.stdout);
  } finally {
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});

test('tier2_area3_wait_event_malformed_oversized_stdin_and_conversation_cursor_isolation', async () => {
  let nodeA = null;
  let nodeB = null;
  try {
    nodeA = await startNode({ name: 'ConvIsoA' });
    nodeB = await startNode({ name: 'ConvIsoB' });
    await pairTwoNodes(nodeA, nodeB, { projectId: 'proj-conviso' });
    const hookEnv = buildIsolatedEnv(nodeB.tempDir, {
      PEERPACT_HOST: '127.0.0.1',
      PEERPACT_PORT_MCP: String(nodeB.mcpPort),
      PEERPACT_DATA_DIR: nodeB.dataDir,
    });

    // 1. Malformed / empty / oversized stdin fail open cleanly.
    const oversized = JSON.stringify({ hookEventName: 'PreInvocation', conversationId: 'big', blob: 'x'.repeat(1_200_000) });
    for (const [label, args, stdin] of [
      ['malformed-drain', ['--drain'], '{not valid json'],
      ['malformed-stop', ['--stop'], '{not valid json'],
      ['empty-drain', ['--drain'], ''],
      ['oversized-drain', ['--drain'], oversized],
    ]) {
      const r = await runHookScript('wait-event.mjs', args, { env: hookEnv, stdin });
      assert.equal(r.code, 0, `${label} exited ${r.code}: ${r.stderr}`);
      assert.ok(r.json && typeof r.json === 'object', `${label} must emit valid single JSON object: ${r.stdout}`);
    }

    // 2. Per-conversation cursor isolation on PreInvocation --drain.
    await nodeA.toolCall('peerpact_board_post', {
      project_id: 'proj-conviso',
      channel: 'general',
      text: 'CONV_CURSOR_ISOLATION_MSG',
    }, { requireOk: true });
    await waitFor(async () => {
      const p = await nodeB.httpJson('GET', '/v1/events/pending?since=0&project_id=proj-conviso');
      return (p.json?.events || []).some((e) => String(e.body).includes('CONV_CURSOR_ISOLATION_MSG'));
    }, { message: 'CONV_CURSOR_ISOLATION_MSG did not arrive on B' });

    const drainConvA1 = await runHookScript('wait-event.mjs', ['--drain'], {
      env: hookEnv,
      stdin: { hookEventName: 'PreInvocation', conversationId: 'conv-iso-A', invocationNum: 1 },
    });
    assert.equal(drainConvA1.code, 0);
    assert.ok(
      (drainConvA1.json?.injectSteps?.[0]?.systemMessage?.systemMessage || '').includes('CONV_CURSOR_ISOLATION_MSG'),
      `conv-iso-A should receive message: ${drainConvA1.stdout}`,
    );

    // Draining conv-iso-B must NOT have been consumed by conv-iso-A.
    const drainConvB1 = await runHookScript('wait-event.mjs', ['--drain'], {
      env: hookEnv,
      stdin: { hookEventName: 'PreInvocation', conversationId: 'conv-iso-B', invocationNum: 1 },
    });
    assert.equal(drainConvB1.code, 0);
    assert.ok(
      (drainConvB1.json?.injectSteps?.[0]?.systemMessage?.systemMessage || '').includes('CONV_CURSOR_ISOLATION_MSG'),
      `conv-iso-B cursor must be isolated from conv-iso-A: ${drainConvB1.stdout}`,
    );

    // Repeating conv-iso-A with no new events returns {}.
    const drainConvA2 = await runHookScript('wait-event.mjs', ['--drain'], {
      env: hookEnv,
      stdin: { hookEventName: 'PreInvocation', conversationId: 'conv-iso-A', invocationNum: 2 },
    });
    assert.equal(drainConvA2.code, 0);
    assert.deepEqual(drainConvA2.json, {});
  } finally {
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});

test('tier2_area3_coldstart_suppresses_self_authored_tag_events_and_enforces_rate_limits', async () => {
  const { ColdstartLimiter, PER_DAY_LIMIT, PER_PEER_WINDOW_MS, runLoop, shouldWake } = await import(
    pathToFileURL(path.join(PLUGIN_ROOT, 'scripts', 'coldstart-daemon.mjs')).href
  );

  // 1. Self-authored @tag: event must NEVER wake.
  const selfDecision = shouldWake(
    {
      seq: 5,
      project_id: 'proj-cs-neg',
      channel_id: 'proj-cs-neg:ops',
      kind: 'board.post',
      author_fp: 'aaaa1111',
      body: '@tag:rust-backend self loop attempt',
      mentions: ['@aaaa1111', '@tag:rust-backend'],
    },
    {
      env: {
        PEERPACT_LOCAL_FP: 'aaaa1111',
        PEERPACT_LOCAL_NAME: 'SelfHost',
        PEERPACT_LOCAL_TAGS: 'rust-backend',
      },
    },
  );
  assert.equal(selfDecision.wake, false);
  assert.equal(selfDecision.reason, 'self-authored');

  // 1b. Non-self board.post carrying ONLY @tag:rust-backend (no @fp) wakes iff PEERPACT_LOCAL_TAGS matches.
  const tagWake = shouldWake(
    {
      seq: 6,
      project_id: 'proj-cs-neg',
      channel_id: 'proj-cs-neg:ops',
      kind: 'board.post',
      author_fp: 'bbbb2222',
      body: 'Please audit @tag:rust-backend',
      mentions: ['@tag:rust-backend'],
    },
    {
      env: {
        PEERPACT_LOCAL_FP: 'aaaa1111',
        PEERPACT_LOCAL_NAME: 'WorkerHost',
        PEERPACT_LOCAL_TAGS: 'web-ui, rust-backend',
      },
    },
  );
  assert.equal(tagWake.wake, true, `Expected @tag:rust-backend to wake matching tag host, got: ${JSON.stringify(tagWake)}`);

  const wrongTag = shouldWake(
    {
      seq: 7,
      project_id: 'proj-cs-neg',
      channel_id: 'proj-cs-neg:ops',
      kind: 'board.post',
      author_fp: 'bbbb2222',
      body: 'Please audit @tag:web-ui',
      mentions: ['@tag:web-ui'],
    },
    {
      env: {
        PEERPACT_LOCAL_FP: 'aaaa1111',
        PEERPACT_LOCAL_NAME: 'WorkerHost',
        PEERPACT_LOCAL_TAGS: 'rust-backend',
      },
    },
  );
  assert.equal(wrongTag.wake, false, `Wrong tag @tag:web-ui must not wake: ${JSON.stringify(wrongTag)}`);

  const proseTag = shouldWake(
    {
      seq: 8,
      project_id: 'proj-cs-neg',
      channel_id: 'proj-cs-neg:ops',
      kind: 'board.post',
      author_fp: 'bbbb2222',
      body: 'Discussed tag:rust-backend in prose without at-prefix',
      mentions: [],
    },
    {
      env: {
        PEERPACT_LOCAL_FP: 'aaaa1111',
        PEERPACT_LOCAL_NAME: 'WorkerHost',
        PEERPACT_LOCAL_TAGS: 'rust-backend',
      },
    },
  );
  assert.equal(proseTag.wake, false, `Non-@ prose tag:rust-backend must not wake: ${JSON.stringify(proseTag)}`);

  const unsetTags = shouldWake(
    {
      seq: 9,
      project_id: 'proj-cs-neg',
      channel_id: 'proj-cs-neg:ops',
      kind: 'board.post',
      author_fp: 'bbbb2222',
      body: 'Please audit @tag:rust-backend',
      mentions: ['@tag:rust-backend'],
    },
    {
      env: {
        PEERPACT_LOCAL_FP: 'aaaa1111',
        PEERPACT_LOCAL_NAME: 'WorkerHost',
      },
    },
  );
  assert.equal(unsetTags.wake, false, `Unset PEERPACT_LOCAL_TAGS must not wake: ${JSON.stringify(unsetTags)}`);

  // 2. Per-peer (1/10m) and rolling per-day (20/24h) limits enforced strictly.
  let fakeNow = 10_000_000;
  const limiter = new ColdstartLimiter({ now: () => fakeNow });
  assert.equal(limiter.tryAcquire('peer-1').allowed, true);
  const blockedPeer = limiter.tryAcquire('peer-1');
  assert.equal(blockedPeer.allowed, false);
  assert.equal(blockedPeer.reason, 'rate-limited:peer');
  fakeNow += PER_PEER_WINDOW_MS - 1;
  assert.equal(limiter.tryAcquire('peer-1').allowed, false);
  fakeNow += 1;
  assert.equal(limiter.tryAcquire('peer-1').allowed, true);

  const dayLimiter = new ColdstartLimiter({ now: () => fakeNow });
  for (let i = 0; i < PER_DAY_LIMIT; i += 1) {
    assert.equal(dayLimiter.tryAcquire(`p-${i}`).allowed, true);
  }
  const dayBlocked = dayLimiter.tryAcquire('p-overflow');
  assert.equal(dayBlocked.allowed, false);
  assert.equal(dayBlocked.reason, 'rate-limited:day');

  // 3. Live node: self-authored post does not push peer wakeup; unaddressed peer post returns noop without invoking adapter.
  let nodeA = null;
  let nodeB = null;
  let binDir = null;
  try {
    nodeA = await startNode({ name: 'SelfColdSender' });
    nodeB = await startNode({ name: 'SelfColdReceiver' });
    binDir = createTempDir('peerpact-e2e-selfcold-');
    await pairTwoNodes(nodeA, nodeB, { projectId: 'default' });

    await nodeB.toolCall('peerpact_board_post', {
      project_id: 'default',
      text: '@all self authored',
    }, { requireOk: true });

    const csEnv = buildIsolatedEnv(nodeB.tempDir, {
      PATH: `${binDir}${path.delimiter}${process.env.PATH || ''}`,
      PEERPACT_DATA_DIR: nodeB.dataDir,
      PEERPACT_LOCAL_FP: nodeB.deviceFp,
      PEERPACT_LOCAL_NAME: 'SelfColdReceiver',
      PEERPACT_AGENT_ADAPTER: 'codex',
      PEERPACT_COLDSTART_ACTIVE_CHECK: 'off',
    });

    const loopLogs = [];
    const loopRes = await runLoop({
      once: true,
      longPollS: 1,
      port: nodeB.mcpPort,
      host: '127.0.0.1',
      dataDir: nodeB.dataDir,
      env: csEnv,
      log: (rec) => loopLogs.push(rec),
    });
    assert.deepEqual(loopRes, { status: 'noop', reason: 'no-event' });
    assert.equal(readdirSync(binDir).length, 0);

    // Send unaddressed normal board message from A -> /v1/events/next returns immediately, daemon skips as noop.
    await nodeA.toolCall('peerpact_board_post', {
      project_id: 'default',
      text: 'routine unaddressed status',
    }, { requireOk: true });
    await waitFor(async () => {
      const p = await nodeB.httpJson('GET', '/v1/events/pending?since=0');
      return (p.json?.events || []).some((e) => String(e.body).includes('routine unaddressed status'));
    }, { message: 'Node B did not receive routine message' });

    const cliRes = await runHookScript(
      'coldstart-daemon.mjs',
      ['--once', '--port', String(nodeB.mcpPort), '--since', '0'],
      { env: csEnv, timeoutMs: 8_000 },
    );
    assert.equal(cliRes.code, 0, cliRes.stderr);
    assert.match(cliRes.stderr, /"result":"noop"/);
    assert.equal(readdirSync(binDir).length, 0);
  } finally {
    if (binDir) removeTempDir(binDir);
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});

// ============================================================================
// Area 4: Skills, Rules & Manifest — >= 5 Boundary/Negative Tests
// ============================================================================

test('tier2_area4_zero_forbidden_tos_literals_in_plugin_and_tests_e2e', () => {
  const files = [
    ...collectFilesRecursive(PLUGIN_ROOT),
    ...collectFilesRecursive(TESTS_E2E_DIR),
  ].filter((f) => {
    const base = path.basename(f);
    const ext = path.extname(f).replace(/^\./, '');
    return TOS_SCANNED_EXTS.has(ext) || TOS_SPECIAL_NAMES.has(base) || base === '.env' || base.startsWith('.env.');
  });

  assert.ok(files.length >= 20, `Expected >= 20 scanned files, got ${files.length}`);
  for (const file of files) {
    const lines = readFileSync(file, 'utf8').split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      for (const matcher of FORBIDDEN_TOS_MATCHERS) {
        assert.equal(
          matcher.regex.test(lines[i]),
          false,
          `ToS violation (${matcher.name}) in ${path.relative(REPO_ROOT, file)}:${i + 1}`,
        );
      }
    }
  }
});

test('tier2_area4_agents_md_under_24kb_and_skills_stay_modular', () => {
  const agentsBytes = statSync(path.join(PLUGIN_ROOT, 'rules', 'AGENTS.md')).size;
  assert.ok(agentsBytes > 0 && agentsBytes < 24_576, `AGENTS.md size ${agentsBytes} must be < 24576 bytes`);

  const skillsDir = path.join(PLUGIN_ROOT, 'skills');
  for (const skillName of ['peerpact', 'peerpact-teamwork', 'peerpact-swarm', 'peerpact-boost']) {
    const mdPath = path.join(skillsDir, skillName, 'SKILL.md');
    assert.ok(existsSync(mdPath), `Missing ${skillName}/SKILL.md`);
    const size = statSync(mdPath).size;
    assert.ok(size > 100 && size < 24_576, `${skillName}/SKILL.md size ${size} should stay modular (< 24576 bytes)`);
  }
});

test('tier2_area4_zero_legacy_branding_or_nonexistent_peerpact_tool_names', () => {
  const canonicalSet = new Set(CANONICAL_52_TOOLS);
  const mdFiles = [
    path.join(PLUGIN_ROOT, 'rules', 'AGENTS.md'),
    ...collectFilesRecursive(path.join(PLUGIN_ROOT, 'skills')).filter((f) => f.endsWith('.md')),
  ];

  assert.ok(mdFiles.length >= 5, 'Expected AGENTS.md + skill/reference markdown files');
  for (const mdPath of mdFiles) {
    const content = readFileSync(mdPath, 'utf8');
    const rel = path.relative(REPO_ROOT, mdPath);
    assert.equal(/aicomm/i.test(content), false, `Legacy branding 'aicomm' found in ${rel}`);

    const toolMentions = content.matchAll(/`(peerpact_[a-z0-9_]+)`/g);
    for (const match of toolMentions) {
      const name = match[1];
      assert.ok(
        canonicalSet.has(name),
        `Non-canonical or nonexistent tool name '${name}' referenced in ${rel}`,
      );
    }
  }
});

test('tier2_area4_markdown_relative_reference_links_in_skills_resolve_on_disk', () => {
  const skillMdFiles = [
    path.join(PLUGIN_ROOT, 'skills', 'peerpact', 'SKILL.md'),
    path.join(PLUGIN_ROOT, 'skills', 'peerpact-teamwork', 'SKILL.md'),
    path.join(PLUGIN_ROOT, 'skills', 'peerpact-swarm', 'SKILL.md'),
    path.join(PLUGIN_ROOT, 'skills', 'peerpact-boost', 'SKILL.md'),
  ];

  const coreSkillText = readFileSync(skillMdFiles[0], 'utf8');
  const coreLinks = [...coreSkillText.matchAll(/\[[^\]]+\]\(([^)]+)\)/g)].map((m) => m[1].trim());
  assert.ok(
    coreLinks.some((l) => l.includes('references/')),
    'peerpact/SKILL.md must contain markdown links to references/',
  );

  for (const mdPath of skillMdFiles) {
    assert.ok(existsSync(mdPath), `Missing ${path.relative(REPO_ROOT, mdPath)}`);
    const text = readFileSync(mdPath, 'utf8');
    const baseDir = path.dirname(mdPath);
    for (const m of text.matchAll(/\[[^\]]+\]\(([^)]+)\)/g)) {
      const target = m[1].trim();
      if (!target || target.startsWith('#') || /^https?:\/\//i.test(target) || target.startsWith('mailto:')) {
        continue;
      }
      const cleanRel = target.split('#')[0].split('?')[0];
      const resolved = path.resolve(baseDir, cleanRel);
      assert.ok(
        existsSync(resolved),
        `Broken markdown link '${target}' in ${path.relative(REPO_ROOT, mdPath)} -> ${resolved}`,
      );
    }
  }
});

test('tier2_area4_hooks_json_and_mcp_config_json_valid_and_script_paths_exist', () => {
  const hooks = JSON.parse(readFileSync(path.join(PLUGIN_ROOT, 'hooks.json'), 'utf8'));
  const mcpCfg = JSON.parse(readFileSync(path.join(PLUGIN_ROOT, 'mcp_config.json'), 'utf8'));

  const events = hooks['peerpact-events'];
  assert.ok(events && typeof events === 'object');

  const assertHandlerValid = (hookName, item) => {
    assert.ok(item && typeof item === 'object', `${hookName} handler must be an object`);
    if (item.type !== undefined) {
      assert.equal(item.type, 'command', `${hookName} handler type must be 'command'`);
    }
    if (item.timeout !== undefined) {
      assert.equal(typeof item.timeout, 'number', `${hookName} handler timeout must be numeric`);
      assert.ok(item.timeout > 0, `${hookName} handler timeout must be > 0`);
    }
    const scriptMatch = String(item.command || '').match(/(\.?\/?scripts\/[^\s"']+\.mjs)/);
    assert.ok(scriptMatch, `${hookName} command missing script path: ${item.command}`);
    const scriptPath = path.resolve(PLUGIN_ROOT, scriptMatch[1]);
    assert.ok(existsSync(scriptPath), `hooks.json ${hookName} script missing on disk: ${scriptPath}`);
  };

  for (const hookName of ['SessionStart', 'PreInvocation', 'Stop']) {
    const arr = events[hookName];
    assert.ok(Array.isArray(arr) && arr.length > 0, `hooks.json missing flat ${hookName} array`);
    for (const item of arr) {
      assertHandlerValid(hookName, item);
    }
  }

  // PreToolUse must follow Antigravity grouped schema: [{ matcher, hooks: [{ type?, command, timeout? }] }].
  const preGroups = events.PreToolUse;
  assert.ok(Array.isArray(preGroups) && preGroups.length > 0, 'hooks.json missing grouped PreToolUse array');
  let coversEditTools = false;
  for (const group of preGroups) {
    assert.ok(group && typeof group === 'object', 'PreToolUse entry must be grouped object { matcher, hooks }');
    assert.equal(typeof group.matcher, 'string', 'PreToolUse group missing string matcher');
    assert.ok(Array.isArray(group.hooks) && group.hooks.length > 0, 'PreToolUse group missing non-empty hooks array');
    for (const handler of group.hooks) {
      assertHandlerValid('PreToolUse', handler);
    }
    const matcher = group.matcher.trim();
    const matchesEdit = matcher === '' || matcher === '*'
      ? true
      : (() => {
          const re = new RegExp(`^(?:${matcher})$`);
          return [
            'write_file', 'edit_file', 'apply_edits', 'mcp_agy-fast_fast_apply_edits',
            'write_to_file', 'replace_file_content', 'multi_replace_file_content',
          ].every((t) => re.test(t));
        })();
    if (matchesEdit) coversEditTools = true;
  }
  assert.equal(coversEditTools, true, 'PreToolUse grouped matchers must cover current Antigravity and legacy file-edit tools');

  const server = mcpCfg.mcpServers?.peerpact;
  assert.ok(server && Array.isArray(server.args));
  const bridgeArg = server.args.find((a) => String(a).endsWith('.mjs'));
  assert.ok(bridgeArg, `mcp_config.json missing .mjs script in args: ${JSON.stringify(server.args)}`);
  assert.ok(existsSync(path.resolve(PLUGIN_ROOT, bridgeArg)), `mcp_config.json script missing: ${bridgeArg}`);
});

// ============================================================================
// Area 5: PeerUI Sidecar — >= 5 Boundary/Negative Tests
// ============================================================================

test('tier2_area5_static_invariants_zero_innerhtml_zero_vscode_vars_preload_order', () => {
  const jsFiles = collectFilesRecursive(PEER_UI_DIR).filter((f) => f.endsWith('.js') || f.endsWith('.mjs'));
  assert.ok(jsFiles.length >= 3);
  for (const f of jsFiles) {
    const src = readFileSync(f, 'utf8');
    assert.equal(src.includes('innerHTML'), false, `Forbidden innerHTML in ${path.relative(REPO_ROOT, f)}`);
  }

  const css = readFileSync(path.join(PEER_UI_DIR, 'styles.css'), 'utf8');
  assert.equal(css.includes('--vscode-'), false, 'styles.css must not contain --vscode- variables');

  const html = readFileSync(path.join(PEER_UI_DIR, 'index.html'), 'utf8');
  const preloadIdx = html.indexOf('<script src="/preload.js"></script>');
  const appIdx = html.indexOf('<script src="/app.js"></script>');
  assert.ok(preloadIdx !== -1, 'index.html missing /preload.js');
  assert.ok(appIdx !== -1 && preloadIdx < appIdx, '/preload.js must load strictly before /app.js');
  const hiveIdx = html.indexOf('<script src="/hive.js"></script>');
  if (hiveIdx !== -1) {
    assert.ok(preloadIdx < hiveIdx && hiveIdx < appIdx, '/preload.js < /hive.js < /app.js order required');
  }
});

test('tier2_area5_zero_token_leakage_auth_failures_and_non_loopback_rejection', async () => {
  const { createNodeClient } = await import(pathToFileURL(path.join(PEER_UI_DIR, 'lib', 'node_client.mjs')).href);

  assert.throws(() => createNodeClient({ baseUrl: 'http://evil.example:8787', token: 'abc' }), /non-loopback/i);
  assert.throws(() => createNodeClient({ baseUrl: 'https://127.0.0.1:8787', token: 'abc' }), /protocol/i);

  let node = null;
  let goodUi = null;
  let emptyTokUi = null;
  let wrongTokUi = null;
  try {
    node = await startNode({ name: 'UiSecNode' });
    goodUi = await startPeerUiHttpServer(node);
    for (const [label, url, init] of [
      ['html', `${goodUi.baseUrl}/`, {}],
      ['app.js', `${goodUi.baseUrl}/app.js`, {}],
      ['api/state', `${goodUi.baseUrl}/api/state`, {}],
      ['api/graph', `${goodUi.baseUrl}/api/graph`, {}],
      [
        'api/actions/member-tags',
        `${goodUi.baseUrl}/api/actions/member-tags`,
        { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ tags: ['x'] }) },
      ],
    ]) {
      const r = await fetch(url, init);
      const body = await r.text();
      assert.equal(r.status, 200, `Authorized ${label} request failed`);
      assert.equal(body.includes(node.token), false, `Token leaked in ${label}`);
    }

    emptyTokUi = await startPeerUiHttpServer({ baseUrl: node.baseUrl, token: '' });
    const missingState = await fetch(`${emptyTokUi.baseUrl}/api/state`);
    assert.equal(missingState.status, 401);
    const missingText = await missingState.text();
    assert.equal(missingText.includes(node.token), false);

    wrongTokUi = await startPeerUiHttpServer({ baseUrl: node.baseUrl, token: 'wrong-ui-tok' });
    const wrongGraph = await fetch(`${wrongTokUi.baseUrl}/api/graph`);
    assert.ok(wrongGraph.status === 401 || wrongGraph.status === 403, `Expected 401/403, got ${wrongGraph.status}`);
    const wrongMut = await fetch(`${wrongTokUi.baseUrl}/api/actions/member-tags`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ tags: ['hacked'] }),
    });
    assert.ok(wrongMut.status === 401 || wrongMut.status === 403);

    const st = await node.toolCall('peerpact_status', {}, { requireOk: true });
    assert.deepEqual(st.data.local_tags, ['x'], 'Rejected requests must preserve the authorized tag update');
    assert.equal(st.data.local_tags.includes('hacked'), false, 'Rejected requests must not mutate member tags');
  } finally {
    if (wrongTokUi) await wrongTokUi.close();
    if (emptyTokUi) await emptyTokUi.close();
    if (goodUi) await goodUi.close();
    if (node) await node.stop();
  }
});

test('tier2_area5_can_pause_task_refuses_proposed_state_with_409_against_live_node', async () => {
  let node = null;
  let peerUi = null;
  try {
    node = await startNode({ name: 'PauseGuardNode' });
    const proposed = await node.toolCall('peerpact_task_propose', {
      project_id: 'default',
      title: 'Proposed Task Guard',
    }, { requireOk: true });
    const tid = proposed.data.task_id;

    peerUi = await startPeerUiHttpServer(node);
    const pauseRes = await fetch(`${peerUi.baseUrl}/api/actions/task-pause`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        project_id: 'default',
        task_id: tid,
        current_state: 'proposed',
      }),
    });
    assert.equal(pauseRes.status, 409);
    const pauseJson = await pauseRes.json();
    assert.equal(pauseJson.ok, false);
    assert.equal(pauseJson.error, 'invalid_task_transition');

    // Confirm live node task remained 'proposed'.
    const deck = await node.httpJson('GET', '/v1/deck?project_id=default');
    const taskRow = deck.json.data.tasks.find((t) => t.task_id === tid);
    assert.equal(taskRow.state, 'proposed');
  } finally {
    if (peerUi) await peerUi.close();
    if (node) await node.stop();
  }
});

test('tier2_area5_xss_payloads_in_names_board_channels_are_escaped_via_textcontent', async () => {
  const xssName = 'Mallory<img src=x onerror=alert(1)>';
  const xssBody = '<script>window.__XSS_FIRED=1</script><img src=x onerror=alert(2)>';
  const xssChannel = 'chan<svg onload=alert(3)>';

  let nodeA = null;
  let nodeB = null;
  let peerUi = null;
  let ui = null;
  try {
    nodeA = await startNode({ name: 'SafeUiHost' });
    nodeB = await startNode({ name: xssName });
    await pairTwoNodes(nodeA, nodeB, { projectId: 'default' });
    await nodeB.toolCall('peerpact_board_post', {
      project_id: 'default',
      channel: xssChannel,
      text: xssBody,
    }, { requireOk: true });

    await waitFor(async () => {
      const d = await nodeA.httpJson('GET', '/v1/deck?project_id=default');
      return (d.json?.data?.board_messages || []).some((m) => String(m.body).includes('__XSS_FIRED'));
    }, { message: 'Node A did not receive XSS payload board post' });

    peerUi = await startPeerUiHttpServer(nodeA);
    ui = await evalPeerUiFrontend(peerUi.baseUrl);
    await ui.waitForUi(() => ui.document.body.textContent.includes('__XSS_FIRED'), {
      message: 'PeerUI did not render board message text',
    });

    assert.equal(ui.window.__XSS_FIRED, undefined);
    assert.equal(ui.querySelectorAll('#board-list img, #board-list script, #peers-list img, #peers-list script').length, 0);

    const graphTab = ui.querySelector('[data-tab="graph"]');
    assert.ok(graphTab, 'Graph tab [data-tab="graph"] missing');
    const graphPanel = ui.getById('tab-graph');
    assert.ok(graphPanel, '#tab-graph panel missing');

    await ui.click(graphTab);
    await ui.waitForUi(
      () => graphPanel.textContent.includes('Mallory') || graphPanel.querySelector('svg') !== null,
      { message: '#tab-graph comms view never rendered content' },
    );
    assert.equal(ui.window.__XSS_FIRED, undefined);
    assert.equal(
      graphPanel.querySelectorAll('img, script, foreignObject').length,
      0,
      '#tab-graph comms view must never inject raw img/script/foreignObject elements',
    );

    const orgToggle = findOrgViewToggle(graphPanel);
    assert.ok(orgToggle, '#tab-graph missing Org/Hive view switch button');
    await ui.click(orgToggle);
    await ui.flush();
    assert.equal(ui.window.__XSS_FIRED, undefined);
    assert.equal(
      graphPanel.querySelectorAll('img, script, foreignObject').length,
      0,
      '#tab-graph org view must never inject raw img/script/foreignObject elements',
    );
    assert.deepEqual(ui.getErrors(), []);
  } finally {
    if (ui) ui.dispose();
    if (peerUi) await peerUi.close();
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});

test('tier2_area5_empty_and_offline_graph_render_gracefully_without_throwing', async () => {
  let node = null;
  let peerUi = null;
  let ui = null;
  try {
    node = await startNode({ name: 'EmptyOfflineUi' });
    peerUi = await startPeerUiHttpServer(node);
    ui = await evalPeerUiFrontend(peerUi.baseUrl);

    const graphTab = ui.querySelector('[data-tab="graph"]');
    assert.ok(graphTab, 'Graph tab missing');
    await ui.click(graphTab);
    await ui.flush();

    // Stop live node while PeerUI proxy remains up -> click refresh and verify graceful error banner.
    await node.stop();
    const refreshBtn = ui.getById('refresh-btn');
    assert.ok(refreshBtn);
    await ui.click(refreshBtn);

    await ui.waitForUi(() => !ui.getById('error-banner').classList.contains('hidden'), {
      message: 'Error banner did not appear when node went offline',
    });
    assert.deepEqual(ui.getErrors(), []);
  } finally {
    if (ui) ui.dispose();
    if (peerUi) await peerUi.close();
    if (node) await node.stop();
  }
});

// ============================================================================
// Area 6: Antigravity Installer & Hygiene — >= 5 Boundary/Negative Tests
// ============================================================================

test('tier2_area6_installer_check_fails_on_missing_or_drifted_target', async () => {
  const installerPath = path.join(PLUGIN_ROOT, 'scripts', 'install-antigravity.mjs');
  const tmpRoot = createTempDir('peerpact-e2e-inst-drift-');
  const env = buildIsolatedEnv(tmpRoot);
  const missingTarget = path.join(tmpRoot, 'does-not-exist');
  const copyTarget = path.join(tmpRoot, 'copy-drift');
  try {
    const missingCheck = await runHookScript(installerPath, ['--check', '--target', missingTarget], { env });
    assertInstallerLoaded(installerPath, missingCheck);
    assert.notEqual(missingCheck.code, 0, '--check on missing target must fail non-zero');
    assert.match(`${missingCheck.stdout}\n${missingCheck.stderr}`, /missing|not found|absent|does not exist|drift|fail|invalid/i);

    const applied = await runHookScript(installerPath, ['--apply', '--mode', 'copy', '--target', copyTarget], { env });
    assertInstallerLoaded(installerPath, applied);
    assert.equal(applied.code, 0, applied.stderr);

    // Induce drift by corrupting plugin.json and removing hooks.json.
    writeFileSync(path.join(copyTarget, 'plugin.json'), '{"drifted":true}\n', 'utf8');
    if (existsSync(path.join(copyTarget, 'hooks.json'))) {
      unlinkSync(path.join(copyTarget, 'hooks.json'));
    }

    const driftedCheck = await runHookScript(installerPath, ['--check', '--target', copyTarget], { env });
    assertInstallerLoaded(installerPath, driftedCheck);
    assert.notEqual(driftedCheck.code, 0, '--check on drifted copy target must fail non-zero');
    assert.match(`${driftedCheck.stdout}\n${driftedCheck.stderr}`, /drift|mismatch|missing|differ|hooks\.json|plugin\.json/i);
  } finally {
    removeTempDir(tmpRoot);
  }
});

test('tier2_area6_installer_rejects_invalid_mode_without_writing', async () => {
  const installerPath = path.join(PLUGIN_ROOT, 'scripts', 'install-antigravity.mjs');
  const tmpRoot = createTempDir('peerpact-e2e-inst-badmode-');
  const targetDir = path.join(tmpRoot, 'plugin-badmode');
  try {
    const res = await runHookScript(installerPath, ['--apply', '--mode', 'bogus-mode', '--target', targetDir], {
      env: buildIsolatedEnv(tmpRoot),
    });
    assertInstallerLoaded(installerPath, res);
    assert.notEqual(res.code, 0, 'Invalid --mode must exit non-zero');
    assert.match(
      `${res.stdout}\n${res.stderr}`,
      /mode|symlink|copy|unsupported|invalid|unknown/i,
      `Invalid --mode must emit diagnostic mentioning mode: ${res.stdout}\n${res.stderr}`,
    );
    assert.equal(existsSync(targetDir), false, 'Invalid --mode must not create target directory');
  } finally {
    removeTempDir(tmpRoot);
  }
});

test('tier2_area6_installer_refuses_unsafe_or_conflicting_dir_without_deleting_user_files', async () => {
  const installerPath = path.join(PLUGIN_ROOT, 'scripts', 'install-antigravity.mjs');
  const tmpRoot = createTempDir('peerpact-e2e-inst-conflict-');
  const env = buildIsolatedEnv(tmpRoot);
  const conflictDir = path.join(tmpRoot, 'non-plugin-dir');
  mkdirSync(conflictDir, { recursive: true });
  const sentinelPath = path.join(conflictDir, 'important-user-file.txt');
  writeFileSync(sentinelPath, 'keep-me-intact', 'utf8');

  try {
    const conflictRes = await runHookScript(installerPath, ['--apply', '--mode', 'symlink', '--target', conflictDir], { env });
    assertInstallerLoaded(installerPath, conflictRes);
    assert.notEqual(conflictRes.code, 0, 'Installer must refuse overwriting non-empty non-plugin directory');
    assert.match(
      `${conflictRes.stdout}\n${conflictRes.stderr}`,
      /exist|conflict|non-empty|refus|unsafe|plugin|overwrite/i,
      `Conflicting directory refusal must emit diagnostic: ${conflictRes.stdout}\n${conflictRes.stderr}`,
    );
    assert.equal(readFileSync(sentinelPath, 'utf8'), 'keep-me-intact');

    const rootRes = await runHookScript(installerPath, ['--apply', '--mode', 'copy', '--target', '/'], { env });
    assertInstallerLoaded(installerPath, rootRes);
    assert.notEqual(rootRes.code, 0, 'Installer must refuse unsafe root target /');
    assert.match(
      `${rootRes.stdout}\n${rootRes.stderr}`,
      /unsafe|refus|root|invalid|target/i,
      `Unsafe root target refusal must emit diagnostic: ${rootRes.stdout}\n${rootRes.stderr}`,
    );
  } finally {
    removeTempDir(tmpRoot);
  }
});

test('tier2_area6_installer_idempotent_reapply_symlink_and_copy_no_nested_plugin', async () => {
  const installerPath = path.join(PLUGIN_ROOT, 'scripts', 'install-antigravity.mjs');
  const tmpRoot = createTempDir('peerpact-e2e-inst-idem-');
  const env = buildIsolatedEnv(tmpRoot);
  const symTarget = path.join(tmpRoot, 'sym', 'peerpact');
  const copyTarget = path.join(tmpRoot, 'copy', 'peerpact');
  try {
    // Symlink twice.
    for (let i = 0; i < 2; i += 1) {
      const r = await runHookScript(installerPath, ['--apply', '--mode', 'symlink', '--target', symTarget], { env });
      assertInstallerLoaded(installerPath, r);
      assert.equal(r.code, 0, `symlink apply #${i + 1} failed: ${r.stderr}`);
    }
    assert.ok(lstatSync(symTarget).isSymbolicLink());
    assert.equal(realpathSync(symTarget), realpathSync(PLUGIN_ROOT));
    assert.equal(existsSync(path.join(symTarget, 'plugin')), false, 'Must not create nested plugin/plugin symlink');

    // Copy twice.
    for (let i = 0; i < 2; i += 1) {
      const r = await runHookScript(installerPath, ['--apply', '--mode', 'copy', '--target', copyTarget], { env });
      assertInstallerLoaded(installerPath, r);
      assert.equal(r.code, 0, `copy apply #${i + 1} failed: ${r.stderr}`);
    }
    assert.ok(existsSync(path.join(copyTarget, 'plugin.json')));
    assert.equal(existsSync(path.join(copyTarget, 'plugin')), false, 'Must not create nested plugin/plugin directory');
  } finally {
    removeTempDir(tmpRoot);
  }
});

test('tier2_area6_sandbox_installer_leaves_repo_and_real_gemini_untouched', async () => {
  const installerPath = path.join(PLUGIN_ROOT, 'scripts', 'install-antigravity.mjs');
  assert.ok(existsSync(installerPath), `Missing installer script: ${installerPath}`);
  const watchedPaths = {
    repoPlugin: PLUGIN_ROOT,
    repoData: path.join(REPO_ROOT, 'data'),
    realGeminiPlugin: path.join(os.homedir(), '.gemini', 'config', 'plugins', 'peerpact'),
  };
  const snapshotWatchedPaths = () => Object.fromEntries(
    Object.entries(watchedPaths).map(([name, root]) => [name, snapshotTree(root)]),
  );
  const before = snapshotWatchedPaths();

  const tmpRoot = createTempDir('peerpact-e2e-inst-hygiene-');
  const env = buildIsolatedEnv(tmpRoot);
  const sandboxTarget = path.join(tmpRoot, 'sandbox', 'peerpact');
  try {
    const dryRes = await runHookScript(installerPath, ['--target', sandboxTarget], { env });
    assertInstallerLoaded(installerPath, dryRes);
    assert.equal(dryRes.code, 0, `Dry-run installer failed: ${dryRes.stderr}`);
    assert.equal(existsSync(sandboxTarget), false, 'Default dry-run must not write sandboxTarget');

    const applyRes = await runHookScript(installerPath, ['--apply', '--mode', 'copy', '--target', sandboxTarget], { env });
    assertInstallerLoaded(installerPath, applyRes);
    assert.equal(applyRes.code, 0, `Apply copy failed: ${applyRes.stderr}`);
    assert.ok(existsSync(path.join(sandboxTarget, 'plugin.json')), 'Apply copy must write plugin.json');

    const checkRes = await runHookScript(installerPath, ['--check', '--target', sandboxTarget], { env });
    assertInstallerLoaded(installerPath, checkRes);
    assert.equal(checkRes.code, 0, `Installer --check failed: ${checkRes.stderr}`);

    assert.deepEqual(
      snapshotWatchedPaths(),
      before,
      'Sandbox installer must not modify repo plugin/, repo data/, or the real home plugin tree',
    );
  } finally {
    removeTempDir(tmpRoot);
  }
});
