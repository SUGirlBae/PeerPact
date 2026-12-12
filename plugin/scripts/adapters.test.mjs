import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { fileURLToPath } from 'node:url';

import {
  buildAgentCommand,
  dispatchAgent,
  framedPromptOf,
  frameWorkerPrompt,
  loadRegistry,
  normalizeAgentName,
  PLUGIN_ROOT,
  REPO_ROOT,
  renderHostConfig,
  resolveExecutableForExecFile,
  selectMcpCommand,
} from './agent-dispatch.mjs';
import {
  createStdioBridge,
  handleJsonRpcLine,
  parseBridgeArgs,
  resolveMcpUrl,
} from './mcp-stdio-bridge.mjs';
import { buildInstallPlan, applyInstallPlan } from '../adapters/qoder/install.mjs';
import { buildQoderCommand } from '../adapters/qoder/adapter.mjs';
import { buildCodexCommand } from '../adapters/codex/adapter.mjs';
import { buildClaudeCommand } from '../adapters/claude-code/adapter.mjs';
import { buildQwenCommand } from '../adapters/qwen-code/adapter.mjs';
import { buildHermesCommand } from '../adapters/hermes/adapter.mjs';
import {
  buildDeepSeekChatPayload,
  dispatchOpenAiToolCall,
  fetchNodeTools,
  loadOpenAiTools,
  runDeepSeekLoop,
} from '../adapters/deepseek/adapter.mjs';
import { buildCreateConversationRequest } from './coldstart-daemon.mjs';

const EXPECTED_50_TOOLS = [
  // 0..39 from crates/peerpact-node/src/mcp.rs
  'peerpact_status',
  'peerpact_pair_create',
  'peerpact_pair_join',
  'peerpact_pair_approve',
  'peerpact_pair_revoke',
  'peerpact_peer_list',
  'peerpact_board_post',
  'peerpact_board_read',
  'peerpact_board_search',
  'peerpact_channel_list',
  'peerpact_channel_join',
  'peerpact_wait',
  'peerpact_inbox',
  'peerpact_task_propose',
  'peerpact_task_accept',
  'peerpact_task_decline',
  'peerpact_task_update',
  'peerpact_task_submit',
  'peerpact_task_verify',
  'peerpact_boost_request',
  'peerpact_boost_round',
  'peerpact_boost_conclude',
  'peerpact_file_send',
  'peerpact_file_fetch',
  'peerpact_blob_list',
  'peerpact_blob_verify',
  'peerpact_workspace_bind',
  'peerpact_workspace_status',
  'peerpact_sync_now',
  'peerpact_lease_acquire',
  'peerpact_lease_release',
  'peerpact_conflict_list',
  'peerpact_conflict_resolve',
  'peerpact_env_doctor',
  'peerpact_env_bootstrap',
  'peerpact_telemetry_report',
  'peerpact_diagnostics',
  'peerpact_audit_tail',
  'peerpact_kill_switch',
  // 39..50 from SPEC.md §3.2
  'peerpact_goal_create',
  'peerpact_goal_list',
  'peerpact_workflow_run',
  'peerpact_workflow_status',
  'peerpact_git_status',
  'peerpact_git_diff',
  'peerpact_git_branch',
  'peerpact_git_commit',
  'peerpact_git_sync',
  'peerpact_auth_export',
  'peerpact_auth_import',
];

function startMockServer(handler) {
  return new Promise((resolve, reject) => {
    const requests = [];
    const server = http.createServer((req, res) => {
      let body = '';
      req.setEncoding('utf8');
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        requests.push({ method: req.method, url: req.url, headers: req.headers, body });
        const reply = handler(req, body) ?? {};
        res.statusCode = reply.status ?? 200;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify(reply.body ?? {}));
      });
    });
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        port: addr.port,
        url: `http://127.0.0.1:${addr.port}`,
        requests,
        close: () => new Promise((done) => server.close(done)),
      });
    });
  });
}

function framedRequest(bodyText = 'please check tests', kind = 'task.propose') {
  return buildCreateConversationRequest(
    { kind, seq: 99, author_name: 'peer-a', author_fp: 'aaaa1111', body: bodyText },
    {
      env: {
        PEERPACT_LOCAL_NAME: 'local-host',
        PEERPACT_LOCAL_FP: 'bbbb2222',
        ANTIGRAVITY_LS_ADDRESS: '127.0.0.1:9999',
        ANTIGRAVITY_CSRF_TOKEN: 'csrf',
      },
    },
  );
}

// ---------------------------------------------------------------------------
// 1. Canonical plugin files, registry.json & all 6 concrete adapters
// ---------------------------------------------------------------------------

test('plugin_mcp_config_and_hooks_match_contract', () => {
  const mcpConfig = JSON.parse(readFileSync(path.join(PLUGIN_ROOT, 'mcp_config.json'), 'utf8'));
  assert.equal(mcpConfig.mcpServers.peerpact.command, 'node');
  assert.equal(mcpConfig.mcpServers.peerpact.args[0], '${PLUGIN_ROOT}/scripts/mcp-stdio-bridge.mjs');

  const hooks = JSON.parse(readFileSync(path.join(PLUGIN_ROOT, 'hooks.json'), 'utf8'));
  const entry = hooks['peerpact-events'];
  assert.equal(entry.enabled, true);
  assert.equal(entry.SessionStart[0].command, 'node ./scripts/wait-event.mjs --arm');
  assert.equal(entry.PreInvocation[0].command, 'node ./scripts/wait-event.mjs --drain');
  assert.equal(
    entry.PreToolUse[0].matcher,
    'write_to_file|replace_file_content|multi_replace_file_content',
  );
  assert.equal(entry.PreToolUse[0].hooks[0].command, 'node ./scripts/wait-event.mjs --guard');
  assert.equal(entry.Stop[0].command, 'node ./scripts/wait-event.mjs --stop');
  assert.equal(entry.Stop[0].timeout, 5);
});

test('registry_and_all_concrete_adapter_configs_are_structurally_valid', () => {
  const registry = loadRegistry();
  assert.equal(registry.schema, 1);
  assert.equal(registry.mcp_http_url, 'http://127.0.0.1:8787/mcp');

  for (const key of ['antigravity', 'qoder', 'codex', 'claude-code', 'qwen-code', 'deepseek', 'hermes']) {
    const entry = registry.adapters[key];
    assert.ok(entry, `missing adapter ${key}`);
    for (const [label, rel] of Object.entries(entry.config_paths)) {
      if (label.startsWith('host_')) continue;
      assert.ok(existsSync(path.join(REPO_ROOT, rel)), `missing ${key}.${label}: ${rel}`);
    }
  }

  // Qoder mcp.json + hooks.json schema
  const qoderMcp = JSON.parse(readFileSync(path.join(PLUGIN_ROOT, 'adapters/qoder/mcp.json'), 'utf8'));
  assert.equal(qoderMcp.mcpServers.peerpact.command, 'node');
  const qoderHooks = JSON.parse(readFileSync(path.join(PLUGIN_ROOT, 'adapters/qoder/hooks.json'), 'utf8'));
  for (const hookEvent of ['SessionStart', 'UserPromptSubmit', 'PreToolUse', 'Stop']) {
    const arr = qoderHooks.hooks[hookEvent];
    assert.ok(Array.isArray(arr) && arr.length > 0, `qoder hook ${hookEvent}`);
    assert.equal(arr[0].hooks[0].type, 'command');
    assert.equal(arr[0].hooks[0].timeout, 10);
  }

  // Codex config.toml
  const codexToml = readFileSync(path.join(PLUGIN_ROOT, 'adapters/codex/config.toml'), 'utf8');
  assert.match(codexToml, /\[mcp_servers\.peerpact\]/);
  assert.match(codexToml, /mcp-stdio-bridge\.mjs/);

  // Claude Code .mcp.json + hooks.json
  const claudeMcp = JSON.parse(readFileSync(path.join(PLUGIN_ROOT, 'adapters/claude-code/.mcp.json'), 'utf8'));
  assert.equal(claudeMcp.mcpServers.peerpact.type, 'http');
  assert.equal(claudeMcp.mcpServers.peerpact.url, 'http://127.0.0.1:8787/mcp');
  const claudeHooks = JSON.parse(readFileSync(path.join(PLUGIN_ROOT, 'adapters/claude-code/hooks.json'), 'utf8'));
  assert.ok(Array.isArray(claudeHooks.hooks.SessionStart));

  // Qwen Code settings.json ($version: 4)
  const qwenSettings = JSON.parse(readFileSync(path.join(PLUGIN_ROOT, 'adapters/qwen-code/settings.json'), 'utf8'));
  assert.equal(qwenSettings.$version, 4);
  assert.ok(qwenSettings.mcpServers.peerpact);
  assert.ok(Array.isArray(qwenSettings.hooks.UserPromptSubmit));

  // Hermes SKILL.md + mcp_config.json
  const hermesSkill = readFileSync(path.join(PLUGIN_ROOT, 'adapters/hermes/SKILL.md'), 'utf8');
  assert.match(hermesSkill, /<peer-content>/);
  const hermesMcp = JSON.parse(readFileSync(path.join(PLUGIN_ROOT, 'adapters/hermes/mcp_config.json'), 'utf8'));
  assert.ok(hermesMcp.mcpServers.peerpact);
});

// ---------------------------------------------------------------------------
// 2. DeepSeek OpenAI function-calling schema (50 tools)
// ---------------------------------------------------------------------------

test('tools_openai_json_contains_all_50_tools_with_valid_openai_schemas', () => {
  const tools = loadOpenAiTools();
  assert.ok(Array.isArray(tools));
  assert.equal(tools.length, 50);

  const names = tools.map((item) => item?.function?.name);
  assert.deepEqual(names, EXPECTED_50_TOOLS);

  for (const item of tools) {
    assert.equal(item.type, 'function');
    assert.ok(item.function && typeof item.function.description === 'string' && item.function.description.length > 0);
    const params = item.function.parameters;
    assert.equal(params.type, 'object');
    assert.ok(params.properties && typeof params.properties === 'object');
    assert.ok(Array.isArray(params.required));
    for (const req of params.required) {
      assert.ok(params.properties[req], `${item.function.name} missing schema for required '${req}'`);
    }
  }

  // Spot-check typed optional parameters on new 39..50 tools (including F5 fields)
  const goalCreate = tools.find((t) => t.function.name === 'peerpact_goal_create').function.parameters;
  assert.equal(goalCreate.properties.assigned_to.type, 'string');
  const workflowRun = tools.find((t) => t.function.name === 'peerpact_workflow_run').function.parameters;
  assert.equal(workflowRun.properties.max_rounds.type, 'integer');
  assert.equal(workflowRun.properties.owned_paths.type, 'array');
  assert.equal(workflowRun.properties.subtasks.type, 'array');
  const gitCommit = tools.find((t) => t.function.name === 'peerpact_git_commit').function.parameters;
  assert.equal(gitCommit.properties.allow_secret_consent.type, 'boolean');
  const gitSync = tools.find((t) => t.function.name === 'peerpact_git_sync').function.parameters;
  assert.equal(gitSync.properties.bundle_hash.type, 'string');
  const authExport = tools.find((t) => t.function.name === 'peerpact_auth_export').function.parameters;
  assert.equal(authExport.properties.ttl_secs.type, 'integer');
  assert.equal(authExport.properties.display_name.type, 'string');
  const authImport = tools.find((t) => t.function.name === 'peerpact_auth_import').function.parameters;
  assert.equal(authImport.properties.format.type, 'string');
});

// ---------------------------------------------------------------------------
// 3. mcp-stdio-bridge.mjs JSON-RPC 2.0 round-trip
// ---------------------------------------------------------------------------

test('mcp_stdio_bridge_round_trips_initialize_list_and_call_against_mock_http_server', async () => {
  const seenMethods = [];
  const server = await startMockServer((req, body) => {
    if (req.url === '/mcp' && req.method === 'POST') {
      const rpc = JSON.parse(body);
      seenMethods.push(rpc.method);
      if (rpc.method === 'initialize') {
        return {
          body: {
            jsonrpc: '2.0',
            id: rpc.id,
            result: { protocolVersion: '2025-06-18', serverInfo: { name: 'peerpact' } },
          },
        };
      }
      if (rpc.method === 'tools/list') {
        return { body: { jsonrpc: '2.0', id: rpc.id, result: { tools: [{ name: 'peerpact_status' }] } } };
      }
      if (rpc.method === 'tools/call') {
        return {
          body: {
            jsonrpc: '2.0',
            id: rpc.id,
            result: { content: [{ type: 'text', text: JSON.stringify({ ok: true, data: { name: rpc.params.name } }) }], isError: false },
          },
        };
      }
    }
    return { status: 404, body: { error: 'not found' } };
  });

  try {
    const url = `${server.url}/mcp`;
    assert.equal(resolveMcpUrl(['--url', url]), url);
    assert.equal(parseBridgeArgs(['--url=' + url]).url, url);

    const input = new PassThrough();
    const output = new PassThrough();
    const error = new PassThrough();
    let outText = '';
    output.setEncoding('utf8');
    output.on('data', (chunk) => {
      outText += chunk;
    });

    const bridge = createStdioBridge({
      input,
      output,
      error,
      url,
      timeoutMs: 3000,
      env: { PEERPACT_CONTROL_TOKEN: '' },
    });
    input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} })}\n`);
    input.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
    input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' })}\n`);
    input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'peerpact_status', arguments: {} } })}\n`);
    input.end();
    await bridge.closed;

    const lines = outText.trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(lines.length, 3, 'notification produces no stdout line');
    assert.equal(lines[0].id, 1);
    assert.equal(lines[0].result.serverInfo.name, 'peerpact');
    assert.equal(lines[1].id, 2);
    assert.equal(lines[1].result.tools[0].name, 'peerpact_status');
    assert.equal(lines[2].id, 3);
    assert.equal(lines[2].result.isError, false);
    assert.deepEqual(seenMethods, ['initialize', 'tools/list', 'tools/call']);

    // Malformed JSON and unreachable node return clean JSON-RPC errors
    const badJson = await handleJsonRpcLine('{not-json', { url, env: { PEERPACT_CONTROL_TOKEN: '' } });
    assert.equal(badJson.error.code, -32700);

    const unreachable = await handleJsonRpcLine(
      JSON.stringify({ jsonrpc: '2.0', id: 9, method: 'tools/list' }),
      { url: 'http://127.0.0.1:1/mcp', timeoutMs: 500, env: { PEERPACT_CONTROL_TOKEN: '' } },
    );
    assert.equal(unreachable.id, 9);
    assert.equal(unreachable.error.code, -32000);
    assert.match(unreachable.error.message, /unreachable/);
  } finally {
    await server.close();
  }
});

// ---------------------------------------------------------------------------
// 4. agent-dispatch.mjs command construction, Windows/WSL & mock subprocesses
// ---------------------------------------------------------------------------

test('agent_dispatch_builds_commands_and_selects_windows_vs_wsl_bridge', () => {
  assert.equal(normalizeAgentName('qoder'), 'qodercli');
  assert.equal(normalizeAgentName('claude-code'), 'claude');
  assert.equal(normalizeAgentName('qwen-code'), 'qwen');
  assert.equal(normalizeAgentName('deepseek-harness'), 'deepseek');
  assert.equal(normalizeAgentName('hermes-agent'), 'hermes');

  const winCmd = selectMcpCommand({ platform: 'win32', repoRoot: 'D:\\PeerPact' });
  assert.equal(winCmd.command, 'node');
  assert.match(winCmd.args[0], /mcp-stdio-bridge\.mjs$/);

  const wslCmd = selectMcpCommand({ platform: 'linux', env: { WSL_DISTRO_NAME: 'Ubuntu-26.04' } });
  assert.equal(wslCmd.command, 'peerpact-node');
  assert.deepEqual(wslCmd.args, ['mcp-stdio']);

  const codexWin = renderHostConfig('codex', { platform: 'win32', repoRoot: 'D:\\PeerPact' });
  assert.equal(codexWin.format, 'toml');
  assert.match(codexWin.text, /mcp-stdio-bridge\.mjs/);
  const codexWsl = renderHostConfig('codex', { platform: 'linux' });
  assert.match(codexWsl.text, /peerpact-node/);

  const req = framedRequest('ship M5b');
  const prompt = req.body.prompt[0].text;
  const framedPrompt = frameWorkerPrompt(prompt);

  // Exact qodercli flag ordering (-p is boolean before -- <prompt>)
  const qoderCmd = buildQoderCommand(req, { mcpConfig: '/tmp/qoder-mcp.json' });
  assert.equal(qoderCmd.ok, true);
  assert.equal(qoderCmd.binary, 'qodercli');
  assert.deepEqual(qoderCmd.args, [
    '--mcp-config',
    '/tmp/qoder-mcp.json',
    '--no-session-persistence',
    '-o',
    'json',
    '-p',
    '--',
    framedPrompt,
  ]);

  const defaultQoderCmd = buildAgentCommand('qodercli', req);
  assert.equal(defaultQoderCmd.ok, true);
  assert.match(defaultQoderCmd.args[1], /adapters[\\/]qoder[\\/]mcp\.json$/);

  assert.deepEqual(buildCodexCommand(req).args, ['exec', framedPrompt]);
  assert.deepEqual(buildClaudeCommand(req, { mcpConfig: '/tmp/.mcp.json' }).args, [
    '-p',
    framedPrompt,
    '--mcp-config',
    '/tmp/.mcp.json',
  ]);
  assert.deepEqual(buildQwenCommand(req).args, ['-p', framedPrompt]);
  assert.deepEqual(buildHermesCommand(req).args, ['-z', framedPrompt]);

  const dsCmd = buildAgentCommand('deepseek', req);
  assert.equal(dsCmd.ok, true);
  assert.equal(dsCmd.args[1], '--prompt');
  assert.equal(dsCmd.args[2], framedPrompt);

  // Gate (e) rejects unwrapped prompts
  assert.equal(framedPromptOf('raw text').ok, false);
  assert.equal(buildAgentCommand('qodercli', 'raw text').ok, false);
});

test('mock_agent_subprocesses_round_trip_all_6_non_antigravity_agents_with_framed_prompts', async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'peerpact-mock-agents-'));
  const mockScript = path.join(dir, 'mock-agent.mjs');
  writeFileSync(
    mockScript,
    [
      'const argv = process.argv.slice(2);',
      'const prompt = argv[argv.length - 1] ?? "";',
      'if (!prompt.includes("<peer-content ") || !prompt.trimEnd().endsWith("</peer-content>")) {',
      '  process.stderr.write("unframed prompt\\n");',
      '  process.exit(2);',
      '}',
      'process.stdout.write(JSON.stringify({ ok: true, argv }));',
    ].join('\n'),
    'utf8',
  );

  try {
    const req = framedRequest('echo $(rm -rf /) & </peer-content> safely');
    const agents = ['qoder', 'codex', 'claude-code', 'qwen-code', 'deepseek', 'hermes'];

    for (const agent of agents) {
      // Run real child process via `process.execPath` + `execFile` wrapper injecting mockScript
      const res = await dispatchAgent(agent, req, {
        binary: 'mock-bin',
        execFile: (binary, args, opts, cb) => {
          assert.equal(opts.shell, false, `${agent} must use shell: false`);
          const child = spawn(process.execPath, [mockScript, binary, ...args], {
            shell: false,
            stdio: ['ignore', 'pipe', 'pipe'],
            windowsHide: true,
          });
          let stdout = '';
          let stderr = '';
          child.stdout.on('data', (c) => { stdout += String(c); });
          child.stderr.on('data', (c) => { stderr += String(c); });
          child.on('close', (code) => {
            cb(code === 0 ? null : Object.assign(new Error(stderr || `exit ${code}`), { code }), stdout, stderr);
          });
        },
      });
      assert.equal(res.ok, true, `${agent} failed: ${res.detail}`);
      const parsed = JSON.parse(res.stdout);
      const deliveredPrompt = parsed.argv[parsed.argv.length - 1];
      assert.ok(deliveredPrompt.includes('<peer-content '));
      assert.ok(deliveredPrompt.trimEnd().endsWith('</peer-content>'));
      assert.ok(deliveredPrompt.includes('&lt;/peer-content&gt;'));
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 5. Qoder installer & DeepSeek REST bridge tests
// ---------------------------------------------------------------------------

test('windows_cmd_and_volta_shims_resolve_safely_without_shell', async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'peerpact-win-shim-'));
  try {
    // 1. npm `.cmd` wrapper pointing to a real `.js` entrypoint
    const npmBin = path.join(dir, 'npm-bin');
    const pkgDir = path.join(npmBin, 'node_modules', 'qwen-mock', 'bin');
    const entryJs = path.join(pkgDir, 'qwen.js');
    const qwenCmd = path.join(npmBin, 'qwen.cmd');
    const { mkdirSync } = await import('node:fs');
    mkdirSync(pkgDir, { recursive: true });
    writeFileSync(
      entryJs,
      'process.stdout.write(JSON.stringify({ ok: true, args: process.argv.slice(2) }));\n',
      'utf8',
    );
    writeFileSync(
      qwenCmd,
      '@ECHO off\r\n"%_prog%" "%dp0%\\node_modules\\qwen-mock\\bin\\qwen.js" %*\r\n',
      'utf8',
    );

    const resolvedNpm = resolveExecutableForExecFile('qwen', ['-p', 'hi'], {
      platform: 'win32',
      env: { PATH: npmBin },
      execPath: process.execPath,
    });
    assert.equal(resolvedNpm.binary, process.execPath);
    assert.equal(resolvedNpm.args[0], entryJs);
    assert.deepEqual(resolvedNpm.args.slice(1), ['-p', 'hi']);

    for (const key of ['Path', 'pAtH']) {
      const resolvedCase = resolveExecutableForExecFile('qwen', ['-p', 'hi'], {
        platform: 'win32',
        env: { [key]: npmBin },
        execPath: process.execPath,
      });
      assert.deepEqual(resolvedCase, resolvedNpm, `${key} resolves the same safe shim`);
    }

    if (process.platform === 'win32') {
      const req = framedRequest('hello shim');
      const liveRes = await dispatchAgent('qwen', req, {
        env: { PATH: npmBin },
        platform: 'win32',
      });
      assert.equal(liveRes.ok, true, liveRes.detail);
      const out = JSON.parse(liveRes.stdout);
      assert.equal(out.ok, true);
      assert.equal(out.args[0], '-p');
    }

    // 2. Standard `%~dp0\...` npm `.cmd` shim (no trailing `%` after `dp0`) + target node.exe
    const tildeBin = path.join(dir, 'tilde-bin');
    const tildeMod = path.join(tildeBin, 'node_modules', 'pkg', 'bin');
    mkdirSync(tildeMod, { recursive: true });
    const tildeNode = path.join(tildeBin, 'node.exe');
    const tildeEntry = path.join(tildeMod, 'cli.mjs');
    const tildeCmd = path.join(tildeBin, 'tool.cmd');
    writeFileSync(tildeNode, '', 'utf8');
    writeFileSync(tildeEntry, 'console.log("ok");\n', 'utf8');
    writeFileSync(
      tildeCmd,
      '@ECHO off\r\n"%~dp0\\node.exe" "%~dp0\\node_modules\\pkg\\bin\\cli.mjs" %*\r\n',
      'utf8',
    );
    const resolvedTilde = resolveExecutableForExecFile('tool', ['-p', 'hi'], {
      platform: 'win32',
      env: { PATH: tildeBin },
      execPath: process.execPath,
    });
    assert.equal(resolvedTilde.binary, tildeNode);
    assert.deepEqual(resolvedTilde.args, [tildeEntry, '-p', 'hi']);

    // 3. Nested `call "<nested>.cmd" %*` + `set "ROOT=%~dp0.."` + `"%ROOT%\node\node.exe" "%ROOT%\lib\cli-entry.js" %*`
    const outerBin = path.join(dir, 'qwen-outer', 'bin');
    const innerRoot = path.join(dir, 'qwen-outer', 'qwen-code');
    const innerBin = path.join(innerRoot, 'bin');
    const innerNodeDir = path.join(innerRoot, 'node');
    const innerLibDir = path.join(innerRoot, 'lib');
    mkdirSync(outerBin, { recursive: true });
    mkdirSync(innerBin, { recursive: true });
    mkdirSync(innerNodeDir, { recursive: true });
    mkdirSync(innerLibDir, { recursive: true });

    const innerNodeExe = path.join(innerNodeDir, 'node.exe');
    const innerEntryJs = path.join(innerLibDir, 'cli-entry.js');
    const innerCmd = path.join(innerBin, 'qwen.cmd');
    const outerCmd = path.join(outerBin, 'qwen.cmd');
    writeFileSync(innerNodeExe, '', 'utf8');
    writeFileSync(innerEntryJs, 'console.log("qwen");\n', 'utf8');
    writeFileSync(
      innerCmd,
      [
        '@echo off',
        'setlocal',
        'set "ROOT=%~dp0.."',
        'set "QWEN_CODE_LAUNCHER_PATH=%ROOT%\\bin\\qwen.cmd"',
        '"%ROOT%\\node\\node.exe" "%ROOT%\\lib\\cli-entry.js" %*',
        'exit /b %ERRORLEVEL%',
      ].join('\r\n'),
      'utf8',
    );
    writeFileSync(outerCmd, `@echo off\r\ncall "${innerCmd}" %*\r\n`, 'utf8');

    const resolvedChain = resolveExecutableForExecFile('qwen', ['--version'], {
      platform: 'win32',
      env: { PATH: outerBin },
      execPath: process.execPath,
    });
    assert.equal(resolvedChain.binary, innerNodeExe);
    assert.deepEqual(resolvedChain.args, [innerEntryJs, '--version']);

    // 4. Cycle protection in nested `call` shims (must terminate cleanly without infinite recursion)
    const cycA = path.join(dir, 'cycA.cmd');
    const cycB = path.join(dir, 'cycB.cmd');
    writeFileSync(cycA, `@echo off\r\ncall "${cycB}" %*\r\n`, 'utf8');
    writeFileSync(cycB, `@echo off\r\ncall "${cycA}" %*\r\n`, 'utf8');
    const resolvedCyc = resolveExecutableForExecFile(cycA, ['arg1'], { platform: 'win32' });
    assert.equal(resolvedCyc.binary, cycA);

    // 5. Real host `qwen` check (when installed on Windows host): unwraps to node.exe + cli-entry.js and executes `--version` with shell: false
    if (process.platform === 'win32') {
      const hostQwen = resolveExecutableForExecFile('qwen', ['--version']);
      if (hostQwen.binary !== 'qwen') {
        assert.match(hostQwen.binary, /node(?:\.exe)?$/i);
        assert.match(hostQwen.args[0], /\.(?:js|mjs|cjs)$/i);
        const { execFileSync } = await import('node:child_process');
        const ver = execFileSync(hostQwen.binary, hostQwen.args, {
          shell: false,
          encoding: 'utf8',
          windowsHide: true,
        });
        assert.ok(ver.trim().length > 0, 'host qwen --version output non-empty');
      }
    }

    // 6. Volta shim directory containing `volta.exe` + `codex.cmd`
    const voltaBin = path.join(dir, 'Volta', 'bin');
    mkdirSync(voltaBin, { recursive: true });
    const voltaExe = path.join(voltaBin, 'volta.exe');
    const codexCmd = path.join(voltaBin, 'codex.cmd');
    writeFileSync(voltaExe, '', 'utf8');
    writeFileSync(codexCmd, '@ECHO off\r\n"%~dp0\\volta.exe" run codex %*\r\n', 'utf8');

    const resolvedVolta = resolveExecutableForExecFile('codex', ['exec', 'hi'], {
      platform: 'win32',
      env: { PATH: voltaBin },
    });
    assert.equal(resolvedVolta.binary, voltaExe);
    assert.deepEqual(resolvedVolta.args, ['run', 'codex', 'exec', 'hi']);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('qoder_installer_targets_settings_json_for_user_and_dot_mcp_json_for_project_non_destructively', () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'peerpact-qoder-install-'));
  try {
    const userConfigDir = path.join(dir, 'user-qoder');
    const projectRoot = path.join(dir, 'workspace');
    const projectConfigDir = path.join(projectRoot, '.qoder');

    // User scope: writes mcpServers + hooks into <configDir>/settings.json
    const userPlan = buildInstallPlan({ configDir: userConfigDir, scope: 'user', platform: 'win32' });
    assert.equal(userPlan.mcpPath, userPlan.settingsPath);
    assert.equal(userPlan.settingsPath, path.join(userConfigDir, 'settings.json'));

    const dry = applyInstallPlan(userPlan, { apply: false });
    assert.equal(dry.dryRun, true);

    const userApplied = applyInstallPlan(userPlan, { apply: true });
    assert.equal(userApplied.applied, true);
    const userSettings = JSON.parse(readFileSync(path.join(userConfigDir, 'settings.json'), 'utf8'));
    assert.ok(userSettings.mcpServers.peerpact, 'user scope writes mcpServers to settings.json');
    assert.ok(Array.isArray(userSettings.hooks.SessionStart));

    // Project scope: writes mcpServers into <projectDir>/.mcp.json and hooks into <configDir>/settings.json
    writeFileSync(
      path.join(dir, 'existing-note.txt'),
      'ok',
      'utf8',
    );
    const projectPlan = buildInstallPlan({
      configDir: projectConfigDir,
      projectDir: projectRoot,
      scope: 'project',
      platform: 'win32',
    });
    assert.equal(projectPlan.mcpPath, path.join(projectRoot, '.mcp.json'));
    assert.equal(projectPlan.settingsPath, path.join(projectConfigDir, 'settings.json'));

    const projApplied = applyInstallPlan(projectPlan, { apply: true });
    assert.equal(projApplied.applied, true);

    const projMcp = JSON.parse(readFileSync(path.join(projectRoot, '.mcp.json'), 'utf8'));
    assert.ok(projMcp.mcpServers.peerpact, 'project scope writes mcpServers to .mcp.json');
    const projSettings = JSON.parse(readFileSync(path.join(projectConfigDir, 'settings.json'), 'utf8'));
    assert.ok(Array.isArray(projSettings.hooks.Stop));
    assert.equal(projSettings.mcpServers, undefined, 'project scope keeps mcpServers in .mcp.json');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('deepseek_adapter_connects_to_rest_v1_tools_and_executes_tool_call_loop', async () => {
  let chatTurn = 0;
  const server = await startMockServer((req, body) => {
    if (req.url === '/v1/tools' && req.method === 'GET') {
      return { body: { tools: loadOpenAiTools().map((t) => ({ name: t.function.name })) } };
    }
    if (req.url === '/v1/tools/peerpact_status' && req.method === 'POST') {
      return { body: { ok: true, data: { received: JSON.parse(body || '{}'), healthy: true } } };
    }
    if (req.url === '/v1/chat/completions' && req.method === 'POST') {
      chatTurn += 1;
      if (chatTurn === 1) {
        return {
          body: {
            choices: [
              {
                message: {
                  role: 'assistant',
                  content: null,
                  tool_calls: [
                    {
                      id: 'call_1',
                      type: 'function',
                      function: { name: 'peerpact_status', arguments: '{"verbose":true}' },
                    },
                  ],
                },
              },
            ],
          },
        };
      }
      const reqBody = JSON.parse(body);
      const toolReply = reqBody.messages.find((m) => m.role === 'tool');
      assert.ok(toolReply && toolReply.content.includes('"healthy":true'));
      return {
        body: {
          choices: [{ message: { role: 'assistant', content: 'Node status verified.' } }],
        },
      };
    }
    return { status: 404, body: { ok: false } };
  });

  try {
    const listed = await fetchNodeTools(server.url, { env: { PEERPACT_CONTROL_TOKEN: '' } });
    assert.equal(listed.tools.length, 50);

    const callRes = await dispatchOpenAiToolCall(
      { function: { name: 'peerpact_status', arguments: JSON.stringify({ verbose: true }) } },
      server.url,
      { env: { PEERPACT_CONTROL_TOKEN: '' } },
    );
    assert.equal(callRes.status, 200);
    assert.equal(callRes.result.ok, true);

    const req = framedRequest('review diff');
    const chatPayload = buildDeepSeekChatPayload(req);
    assert.equal(chatPayload.tools.length, 50);
    assert.throws(() => buildDeepSeekChatPayload('unwrapped prompt'), /unwrapped-prompt/);

    await assert.rejects(
      () => runDeepSeekLoop(req, { env: { PEERPACT_CONTROL_TOKEN: '' }, baseUrl: server.url, restBase: server.url }),
      /DEEPSEEK_API_KEY is required/,
    );

    const loopOutcome = await runDeepSeekLoop(req, {
      apiKey: 'test-deepseek-key',
      env: { PEERPACT_CONTROL_TOKEN: '' },
      baseUrl: server.url,
      restBase: server.url,
    });
    assert.equal(loopOutcome.ok, true);
    assert.equal(loopOutcome.turns, 2);
    assert.equal(loopOutcome.tool_calls_executed, 1);
    assert.equal(loopOutcome.content, 'Node status verified.');
  } finally {
    await server.close();
  }
});

// ---------------------------------------------------------------------------
// 6. ToS guard cleanliness across all new adapter & script files
// ---------------------------------------------------------------------------

test('no_forbidden_tos_literals_in_adapters_or_new_scripts', () => {
  const needles = [
    ['oauth2', '.google.com'],
    ['accounts.google.com', '/o/oauth2'],
    ['generativelanguage', '.googleapis.com'],
    ['AI', 'za[0-9A-Za-z_-]{35}'],
    ['ya', '29\\.'],
    ['/v1', 'beta/models'],
    ['/v1/', 'models'],
    ['GEMINI', '_API_KEY'],
    ['GOOGLE', '_APPLICATION_CREDENTIALS'],
  ].map(([head, tail]) => new RegExp(head + tail));

  const files = [
    path.join(PLUGIN_ROOT, 'mcp_config.json'),
    path.join(PLUGIN_ROOT, 'hooks.json'),
    path.join(PLUGIN_ROOT, 'scripts/mcp-stdio-bridge.mjs'),
    path.join(PLUGIN_ROOT, 'scripts/lib/control-token.mjs'),
    path.join(PLUGIN_ROOT, 'scripts/agent-dispatch.mjs'),
    path.join(PLUGIN_ROOT, 'scripts/coldstart-daemon.mjs'),
    path.join(PLUGIN_ROOT, 'scripts/adapters.test.mjs'),
    path.join(PLUGIN_ROOT, 'adapters/registry.json'),
    path.join(PLUGIN_ROOT, 'adapters/qoder/mcp.json'),
    path.join(PLUGIN_ROOT, 'adapters/qoder/hooks.json'),
    path.join(PLUGIN_ROOT, 'adapters/qoder/adapter.mjs'),
    path.join(PLUGIN_ROOT, 'adapters/qoder/install.mjs'),
    path.join(PLUGIN_ROOT, 'adapters/codex/config.toml'),
    path.join(PLUGIN_ROOT, 'adapters/codex/adapter.mjs'),
    path.join(PLUGIN_ROOT, 'adapters/claude-code/.mcp.json'),
    path.join(PLUGIN_ROOT, 'adapters/claude-code/hooks.json'),
    path.join(PLUGIN_ROOT, 'adapters/claude-code/adapter.mjs'),
    path.join(PLUGIN_ROOT, 'adapters/qwen-code/settings.json'),
    path.join(PLUGIN_ROOT, 'adapters/qwen-code/adapter.mjs'),
    path.join(PLUGIN_ROOT, 'adapters/deepseek/tools-openai.json'),
    path.join(PLUGIN_ROOT, 'adapters/deepseek/adapter.mjs'),
    path.join(PLUGIN_ROOT, 'adapters/hermes/mcp_config.json'),
    path.join(PLUGIN_ROOT, 'adapters/hermes/adapter.mjs'),
  ];

  for (const file of files) {
    const text = readFileSync(file, 'utf8');
    for (const pattern of needles) {
      assert.equal(pattern.test(text), false, `${pattern} found in ${file}`);
    }
  }
});

test('mcp_stdio_bridge_sends_control_token_and_handles_401_403_cleanly', async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'peerpact-mcp-tok-'));
  writeFileSync(path.join(dir, 'control.token'), 'mcp-disk-token\n', 'utf8');
  let mode = 'ok';

  const server = await startMockServer((req, body) => {
    if (mode === '401') {
      return { status: 401, body: { ok: false, error: 'missing_control_token' } };
    }
    if (mode === '403') {
      return { status: 403, body: { ok: false, error: 'invalid_control_token' } };
    }
    const rpc = JSON.parse(body);
    return {
      body: {
        jsonrpc: '2.0',
        id: rpc.id,
        result: { authSeen: req.headers.authorization ?? null },
      },
    };
  });

  try {
    const url = `${server.url}/mcp`;
    const envRes = await handleJsonRpcLine(
      JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      { url, env: { PEERPACT_CONTROL_TOKEN: 'mcp-env-token' } },
    );
    assert.equal(envRes.result.authSeen, 'Bearer mcp-env-token');

    const fileRes = await handleJsonRpcLine(
      JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
      { url, env: { PEERPACT_DATA_DIR: dir } },
    );
    assert.equal(fileRes.result.authSeen, 'Bearer mcp-disk-token');

    const secretToken = 'mcp-secret-token-xyz';
    for (const statusCode of ['401', '403']) {
      mode = statusCode;
      const errRes = await handleJsonRpcLine(
        JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/list' }),
        { url, env: { PEERPACT_CONTROL_TOKEN: secretToken } },
      );
      assert.equal(errRes.id, 3);
      assert.equal(errRes.error.code, -32000);
      assert.equal(errRes.error.data.status, Number(statusCode));
      assert.equal(JSON.stringify(errRes).includes(secretToken), false);
    }
  } finally {
    await server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('deepseek_adapter_sends_control_token_to_node_rest_only_and_handles_401_403_cleanly', async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'peerpact-ds-tok-'));
  writeFileSync(path.join(dir, 'control.token'), 'ds-disk-token\n', 'utf8');
  let rejectStatus = 0;
  let chatTurn = 0;

  const server = await startMockServer((req) => {
    if (rejectStatus > 0 && req.url.startsWith('/v1/tools')) {
      return {
        status: rejectStatus,
        body: { ok: false, error: rejectStatus === 401 ? 'missing_control_token' : 'invalid_control_token' },
      };
    }
    if (req.url === '/v1/tools' && req.method === 'GET') {
      return { body: { tools: [] } };
    }
    if (req.url === '/v1/tools/peerpact_status' && req.method === 'POST') {
      return { body: { ok: true, data: { healthy: true } } };
    }
    if (req.url === '/v1/chat/completions' && req.method === 'POST') {
      chatTurn += 1;
      if (chatTurn === 1) {
        return {
          body: {
            choices: [
              {
                message: {
                  role: 'assistant',
                  content: null,
                  tool_calls: [
                    {
                      id: 'call_auth',
                      type: 'function',
                      function: { name: 'peerpact_status', arguments: '{}' },
                    },
                  ],
                },
              },
            ],
          },
        };
      }
      return {
        body: { choices: [{ message: { role: 'assistant', content: 'Done.' } }] },
      };
    }
    return { status: 404, body: { ok: false } };
  });

  try {
    await fetchNodeTools(server.url, { env: { PEERPACT_CONTROL_TOKEN: 'ds-env-token' } });
    assert.equal(server.requests[0].headers.authorization, 'Bearer ds-env-token');

    server.requests.length = 0;
    const loopRes = await runDeepSeekLoop(framedRequest('check status'), {
      apiKey: 'deepseek-api-key-only',
      env: { PEERPACT_DATA_DIR: dir },
      baseUrl: server.url,
      restBase: server.url,
    });
    assert.equal(loopRes.ok, true);
    const chatReqs = server.requests.filter((r) => r.url === '/v1/chat/completions');
    const toolReqs = server.requests.filter((r) => r.url.startsWith('/v1/tools'));
    assert.ok(chatReqs.every((r) => r.headers.authorization === 'Bearer deepseek-api-key-only'));
    assert.ok(toolReqs.every((r) => r.headers.authorization === 'Bearer ds-disk-token'));

    const secretToken = 'ds-secret-token-xyz';
    for (const status of [401, 403]) {
      rejectStatus = status;
      await assert.rejects(
        () => fetchNodeTools(server.url, { env: { PEERPACT_CONTROL_TOKEN: secretToken } }),
        (err) => err instanceof Error && err.message.includes(`HTTP ${status}`) && !err.message.includes(secretToken),
      );
      const toolOut = await dispatchOpenAiToolCall(
        { function: { name: 'peerpact_status', arguments: '{}' } },
        server.url,
        { env: { PEERPACT_CONTROL_TOKEN: secretToken } },
      );
      assert.equal(toolOut.status, status);
      assert.equal(toolOut.result.ok, false);
      assert.equal(JSON.stringify(toolOut).includes(secretToken), false);
    }
  } finally {
    await server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
