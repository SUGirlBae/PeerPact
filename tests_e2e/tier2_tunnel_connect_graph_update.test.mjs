// Tier 2 (Opaque-Box Acceptance & Boundary): R1–R5
// - R1: Rebrand completeness audit (zero active ai-comm/ai_comm/aicomm traces)
// - R2: Local cloudflared/Tailscale process + API integration; fake providers do not prove Internet reachability
// - R3: Swarm-like Graph tab, Node AI model profile sync & Graph/Deck snapshot extensions
// - R4: Quick Connect (peerpact-auth) auto-tunnel injection, UI flow & two-node E2EE relay delivery
// - R5: Version check, changelog viewer, update notification badge & incremental/clean plugin updates

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  writeFileSync,
} from 'node:fs';
import http from 'node:http';
import path from 'node:path';

import {
  FORBIDDEN_TOS_MATCHERS,
  PEER_UI_DIR,
  PLUGIN_ROOT,
  REPO_ROOT,
  TESTS_E2E_DIR,
  allocatePorts,
  buildIsolatedEnv,
  createTempDir,
  evalPeerUiFrontend,
  isHarnessElementVisible,
  pairTwoNodes,
  rawHttp,
  removeTempDir,
  runHookScript,
  startNode,
  startPeerUiHttpServer,
  waitFor,
} from './lib/harness.mjs';

const REBRAND_SCAN_DIRS = ['crates', 'plugin', 'container', '.github'];
const REBRAND_SCAN_FILES = [
  'README.md',
  'docs/PROTOCOL.md',
  'docs/SECURITY.md',
  'docs/TUNNEL_PUBLISHING.md',
  'CHANGELOG.md',
];
const REBRAND_SKIP_DIRS = new Set(['.git', 'node_modules', 'target', '.peerpact']);
const LEGACY_BRAND_RE = /ai[-_]?comm|aicomm/i;

function collectFilesRecursive(dirPath, skipDirs = REBRAND_SKIP_DIRS) {
  const out = [];
  if (!existsSync(dirPath)) return out;
  for (const entry of readdirSync(dirPath, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!skipDirs.has(entry.name)) {
        out.push(...collectFilesRecursive(path.join(dirPath, entry.name), skipDirs));
      }
    } else if (entry.isFile()) {
      out.push(path.join(dirPath, entry.name));
    }
  }
  return out;
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err && typeof err === 'object' && err.code === 'EPERM';
  }
}

/**
 * Create an isolated fake `cloudflared` executable shim in `binDir`.
 * Supports `quick` (`--url`) and `named` (`run` reading `TUNNEL_TOKEN` from env).
 */
function createFakeCloudflaredBin(binDir, opts = {}) {
  mkdirSync(binDir, { recursive: true });
  const jsPath = path.join(binDir, 'fake-cloudflared.mjs');
  const logPath = path.join(binDir, 'cloudflared.calls.jsonl');
  const quickUrl = opts.quickUrl || 'https://peerpact-e2e-quick.trycloudflare.com';
  const failExitCode = opts.failExitCode ?? 0;

  const jsCode = [
    `#!${process.execPath}`,
    "import { appendFileSync } from 'node:fs';",
    `const logPath = ${JSON.stringify(logPath)};`,
    `const quickUrl = ${JSON.stringify(quickUrl)};`,
    `const failExitCode = ${JSON.stringify(failExitCode)};`,
    'const args = process.argv.slice(2);',
    'appendFileSync(logPath, JSON.stringify({',
    '  argv: args,',
    '  hasTunnelTokenEnv: Boolean(process.env.TUNNEL_TOKEN),',
    '  tunnelTokenLength: (process.env.TUNNEL_TOKEN || "").length,',
    '  pid: process.pid,',
    '  ts: Date.now(),',
    "}) + '\\n', 'utf8');",
    'if (failExitCode !== 0) {',
    '  process.stderr.write("fake cloudflared simulated startup failure\\n");',
    '  process.exit(failExitCode);',
    '}',
    'const hasUrlFlag = args.includes("--url");',
    'const isNamedRun = args.includes("run");',
    'if (hasUrlFlag) {',
    '  process.stderr.write(`INF +------------------------------------------------------------+\\n`);',
    '  process.stderr.write(`INF |  Your quick Tunnel has been created! Visit it at:          |\\n`);',
    '  process.stderr.write(`INF |  ${quickUrl}                                          |\\n`);',
    '  process.stderr.write(`INF +------------------------------------------------------------+\\n`);',
    '} else if (isNamedRun) {',
    '  if (!process.env.TUNNEL_TOKEN) {',
    '    process.stderr.write("ERR TUNNEL_TOKEN is required for named tunnel run\\n");',
    '    process.exit(2);',
    '  }',
    '  process.stderr.write("INF Registered tunnel connection connIndex=0 location=e2e\\n");',
    '}',
    'const keepAlive = setInterval(() => {}, 60_000);',
    'const shutdown = () => {',
    '  clearInterval(keepAlive);',
    '  process.exit(0);',
    '};',
    'process.on("SIGTERM", shutdown);',
    'process.on("SIGINT", shutdown);',
  ].join('\n');

  writeFileSync(jsPath, `${jsCode}\n`, 'utf8');
  chmodSync(jsPath, 0o755);

  let binPath = jsPath;
  if (process.platform === 'win32') {
    binPath = path.join(binDir, 'cloudflared.cmd');
    writeFileSync(binPath, `@echo off\r\n"${process.execPath}" "${jsPath}" %*\r\n`, 'utf8');
  }
  return { binPath, jsPath, logPath, quickUrl };
}

/**
 * Create an isolated fake `tailscale` executable shim in `binDir`.
 * Reads mutable state JSON from `statePath` so tests can toggle logged-in vs NeedsLogin.
 */
function createFakeTailscaleBin(binDir, initialState = {}) {
  mkdirSync(binDir, { recursive: true });
  const jsPath = path.join(binDir, 'fake-tailscale.mjs');
  const logPath = path.join(binDir, 'tailscale.calls.jsonl');
  const statePath = path.join(binDir, 'tailscale.state.json');

  const defaultState = {
    backendState: 'Running',
    dnsName: 'e2e-box.tailnet.ts.net.',
    authUrl: '',
    funnelReady: true,
    ...initialState,
  };
  writeFileSync(statePath, JSON.stringify(defaultState, null, 2), 'utf8');

  const jsCode = [
    `#!${process.execPath}`,
    "import { appendFileSync, readFileSync } from 'node:fs';",
    `const logPath = ${JSON.stringify(logPath)};`,
    `const statePath = ${JSON.stringify(statePath)};`,
    'const args = process.argv.slice(2);',
    'const state = JSON.parse(readFileSync(statePath, "utf8"));',
    'appendFileSync(logPath, JSON.stringify({ argv: args, ts: Date.now() }) + "\\n", "utf8");',
    'if (args[0] === "status" && args.includes("--json")) {',
    '  process.stdout.write(JSON.stringify({',
    '    BackendState: state.backendState,',
    '    AuthURL: state.authUrl || undefined,',
    '    Self: {',
    '      DNSName: state.dnsName || "",',
    '      Online: state.backendState === "Running",',
    '    },',
    '  }));',
    '  process.exit(0);',
    '}',
    'if (args[0] === "funnel" && args[1] === "status" && args.includes("--json")) {',
    '  if (!state.funnelReady) {',
    '    process.stderr.write("Funnel is not enabled on this tailnet\\n");',
    '    process.exit(1);',
    '  }',
    '  const host = String(state.dnsName || "").replace(/\\.$/, "");',
    '  process.stdout.write(JSON.stringify({ AllowFunnel: host ? { [`${host}:443`]: true } : {} }));',
    '  process.exit(0);',
    '}',
    'if (args[0] === "funnel" || args[0] === "serve") {',
    '  if (state.backendState !== "Running") {',
    '    process.stderr.write(`tailscale ${args[0]} failed: ${state.backendState} ${state.authUrl || ""}\\n`);',
    '    process.exit(1);',
    '  }',
    '  process.stdout.write(`ok ${args.join(" ")}\\n`);',
    '  process.exit(0);',
    '}',
    'process.stdout.write("ok\\n");',
  ].join('\n');

  writeFileSync(jsPath, `${jsCode}\n`, 'utf8');
  chmodSync(jsPath, 0o755);

  let binPath = jsPath;
  if (process.platform === 'win32') {
    binPath = path.join(binDir, 'tailscale.cmd');
    writeFileSync(binPath, `@echo off\r\n"${process.execPath}" "${jsPath}" %*\r\n`, 'utf8');
  }

  return {
    binPath,
    logPath,
    statePath,
    setState(next) {
      writeFileSync(statePath, JSON.stringify({ ...defaultState, ...next }, null, 2), 'utf8');
    },
    readCalls() {
      if (!existsSync(logPath)) return [];
      return readFileSync(logPath, 'utf8')
        .split(/\r?\n/)
        .filter(Boolean)
        .map((line) => JSON.parse(line));
    },
  };
}

/**
 * Start a local loopback HTTP server simulating the release/update manifest endpoint.
 */
async function startMockUpdateManifestServer(initialManifest = {}) {
  const state = {
    status: 200,
    manifest: {
      latest_version: '0.9.0',
      release_url: 'https://github.com/SUGirlBae/PeerPact/releases/tag/v0.9.0',
      changelog_md: [
        '## [0.9.0] - 2026-12-13',
        '### Added',
        '- External tunnel publishing via cloudflared and Tailscale',
        '- Swarm-like Graph tab with node AI model telemetry',
        '- Quick Connect peerpact-auth card generator and importer',
        '- Version check and incremental/clean plugin updater',
      ].join('\n'),
      published_at: '2026-12-13T00:00:00Z',
      ...initialManifest,
    },
    requests: 0,
  };

  const server = http.createServer((req, res) => {
    state.requests += 1;
    if (state.status !== 200) {
      res.writeHead(state.status, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'simulated manifest failure' }));
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify(state.manifest));
  });

  await new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });

  const addr = server.address();
  const port = typeof addr === 'object' && addr !== null ? addr.port : 0;
  return {
    port,
    url: `http://127.0.0.1:${port}/manifest.json`,
    state,
    close: () => new Promise((resolve) => {
      server.closeAllConnections?.();
      server.close(() => resolve());
    }),
  };
}

function findButtonByTextOrDataset(root, patterns, { visibleOnly = false } = {}) {
  const regexes = patterns.map((p) => (p instanceof RegExp ? p : new RegExp(p, 'i')));
  for (const btn of root.querySelectorAll('button')) {
    if (visibleOnly && !isHarnessElementVisible(btn, root)) continue;
    const meta = [
      btn.id || '',
      btn.dataset?.tab || '',
      btn.dataset?.view || '',
      btn.dataset?.subview || '',
      btn.dataset?.panel || '',
      btn.getAttribute('aria-label') || '',
      btn.getAttribute('title') || '',
      btn.textContent || '',
    ].join(' ');
    if (regexes.some((re) => re.test(meta))) return btn;
  }
  return null;
}

function setFieldAndDispatch(ui, selectorOrEl, value) {
  const el = typeof selectorOrEl === 'string' ? ui.querySelector(selectorOrEl) : selectorOrEl;
  assert.ok(el, `Expected UI input element: ${selectorOrEl}`);
  ui.setValue(el, value);
  return el;
}

// ============================================================================
// R1: Rebrand Completeness Check
// ============================================================================

test('tier2_r1_rebrand_audit_zero_legacy_traces_and_zero_tos_violations', () => {
  const filesToScan = [];
  for (const dirRel of REBRAND_SCAN_DIRS) {
    filesToScan.push(...collectFilesRecursive(path.join(REPO_ROOT, dirRel)));
  }
  for (const fileRel of REBRAND_SCAN_FILES) {
    const abs = path.join(REPO_ROOT, fileRel);
    assert.ok(existsSync(abs), `Expected R1/R5 deliverable file to exist: ${fileRel}`);
    filesToScan.push(abs);
  }

  assert.ok(filesToScan.length >= 30, `Expected >= 30 scanned files, got ${filesToScan.length}`);

  const matches = [];
  for (const filePath of filesToScan) {
    const rel = path.relative(REPO_ROOT, filePath).replaceAll('\\', '/');
    const lines = readFileSync(filePath, 'utf8').split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      if (LEGACY_BRAND_RE.test(lines[i])) {
        matches.push(`${rel}:${i + 1}: ${lines[i].trim()}`);
      }
    }
  }

  assert.deepEqual(
    matches,
    [],
    `Found active legacy branding traces:\n${matches.join('\n')}`,
  );

  // Verify this test file itself obeys tos_guard.rs.
  const selfPath = path.join(TESTS_E2E_DIR, 'tier2_tunnel_connect_graph_update.test.mjs');
  const selfLines = readFileSync(selfPath, 'utf8').split(/\r?\n/);
  for (let i = 0; i < selfLines.length; i += 1) {
    for (const matcher of FORBIDDEN_TOS_MATCHERS) {
      assert.equal(
        matcher.regex.test(selfLines[i]),
        false,
        `ToS violation (${matcher.name}) in ${path.relative(REPO_ROOT, selfPath)}:${i + 1}`,
      );
    }
  }
});

// ============================================================================
// R2: Tunnel (cloudflared & Tailscale) Publishing & Security Boundaries
// ============================================================================

test('tier2_r2_cloudflared_quick_and_named_lifecycle_and_token_redaction', async () => {
  let node = null;
  let binDir = null;
  try {
    binDir = createTempDir('peerpact-e2e-cf-bin-');
    const cf = createFakeCloudflaredBin(binDir, {
      quickUrl: 'https://peerpact-quick-alpha.trycloudflare.com',
    });

    node = await startNode({
      name: 'TunnelCfNode',
      env: {
        PEERPACT_CLOUDFLARED_BIN: cf.binPath,
        PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE: '1',
      },
    });

    // Initial stopped status.
    const initRes = await node.httpJson('GET', '/v1/tunnel/status');
    assert.equal(initRes.status, 200, initRes.text);
    assert.equal(initRes.json?.ok, true, initRes.text);
    assert.equal(initRes.json.data.enabled, false);
    assert.equal(initRes.json.data.status, 'stopped');

    // 1. Start cloudflared in quick mode.
    const quickStart = await node.httpJson('POST', '/v1/tunnel/enable', {
      body: { mode: 'quick' },
    });
    assert.equal(quickStart.status, 200, quickStart.text);
    assert.equal(quickStart.json?.ok, true, quickStart.text);
    const q = quickStart.json.data;
    assert.equal(q.enabled, true);
    assert.equal(q.provider, 'cloudflare');
    assert.equal(q.mode, 'quick');
    assert.equal(q.status, 'active');
    assert.equal(q.effective_url, cf.quickUrl);
    assert.equal(q.public_url, cf.quickUrl);
    assert.equal(q.has_token, false);
    assert.ok(Number.isInteger(q.ingress_port) && q.ingress_port > 0, `Invalid ingress_port: ${quickStart.text}`);
    assert.notEqual(q.ingress_port, 8787);
    assert.notEqual(q.ingress_port, node.mcpPort);
    assert.notEqual(q.ingress_port, node.metricsPort);
    assert.notEqual(q.ingress_port, node.peerPort);
    assert.ok(Number.isInteger(q.pid) && q.pid > 0, `Expected cloudflared PID, got: ${quickStart.text}`);

    // Verify GET /v1/tunnel/status agrees and embedded ingress /health responds 200.
    const statusRes = await node.httpJson('GET', '/v1/tunnel/status');
    assert.equal(statusRes.status, 200, statusRes.text);
    assert.equal(statusRes.json.data.effective_url, cf.quickUrl);
    assert.equal(statusRes.json.data.ingress_port, q.ingress_port);

    const ingressHealth = await rawHttp(`http://127.0.0.1:${q.ingress_port}`, 'GET', '/health');
    assert.equal(ingressHealth.status, 200, `Embedded ingress /health failed: ${ingressHealth.text}`);

    // Disable stops child process cleanly.
    const disableQuick = await node.httpJson('POST', '/v1/tunnel/disable', { body: {} });
    assert.equal(disableQuick.status, 200, disableQuick.text);
    assert.equal(disableQuick.json.data.enabled, false);
    assert.equal(disableQuick.json.data.status, 'stopped');

    await waitFor(() => !isPidAlive(q.pid), {
      timeoutMs: 5_000,
      message: `Fake cloudflared PID ${q.pid} remained alive after /v1/tunnel/disable`,
    });

    // 2. Named mode validation: missing token and invalid static_url must be rejected.
    const missingTok = await node.httpJson('POST', '/v1/tunnel/enable', {
      body: { mode: 'named', static_url: 'https://relay.peerpact.test' },
    });
    assert.equal(missingTok.status, 400, missingTok.text);
    assert.equal(missingTok.json?.ok, false, missingTok.text);

    const badStaticUrl = await node.httpJson('POST', '/v1/tunnel/enable', {
      body: { mode: 'named', static_url: 'http://insecure.peerpact.test', token: 'cf-tok-123' },
    });
    assert.equal(badStaticUrl.status, 400, badStaticUrl.text);
    assert.equal(badStaticUrl.json?.ok, false, badStaticUrl.text);

    // 3. Valid named mode: token passed via TUNNEL_TOKEN env, never argv, never leaked in API responses.
    const secretToken = 'cf-super-secret-tunnel-token-987654';
    const namedUrl = 'https://tunnel-named.peerpact.test';
    const namedRes = await node.httpJson('POST', '/v1/tunnel/enable', {
      body: { mode: 'named', static_url: namedUrl, token: secretToken, auto_restart: false },
    });
    assert.equal(namedRes.status, 200, namedRes.text);
    assert.equal(namedRes.json?.ok, true, namedRes.text);
    const n = namedRes.json.data;
    assert.equal(n.enabled, true);
    assert.equal(n.provider, 'cloudflare');
    assert.equal(n.mode, 'named');
    assert.equal(n.status, 'active');
    assert.ok(Number.isInteger(n.pid) && n.pid > 0, `Expected named cloudflared PID, got: ${namedRes.text}`);
    assert.equal(n.static_url, namedUrl);
    assert.equal(n.effective_url, namedUrl);
    assert.equal(n.has_token, true);
    assert.equal(namedRes.text.includes(secretToken), false, 'cf_token must NEVER appear in /v1/tunnel/enable response');

    const namedStatus = await node.httpJson('GET', '/v1/tunnel/status');
    assert.equal(namedStatus.status, 200);
    assert.equal(namedStatus.text.includes(secretToken), false, 'cf_token must NEVER appear in /v1/tunnel/status');

    const graphWithTunnel = await node.httpJson('GET', '/v1/graph');
    assert.equal(graphWithTunnel.status, 200);
    assert.equal(graphWithTunnel.text.includes(secretToken), false, 'cf_token must NEVER appear in /v1/graph');

    // Verify fake cloudflared received TUNNEL_TOKEN via env and NOT in CLI argv.
    const calls = readFileSync(cf.logPath, 'utf8')
      .split(/\r?\n/)
      .filter(Boolean)
      .map((line) => JSON.parse(line));
    const namedCall = calls.find((c) => c.argv.includes('run'));
    assert.ok(namedCall, `Expected cloudflared 'run' invocation, got: ${JSON.stringify(calls)}`);
    assert.equal(namedCall.hasTunnelTokenEnv, true, 'cloudflared named mode must receive TUNNEL_TOKEN env var');
    assert.equal(namedCall.tunnelTokenLength, secretToken.length, 'cloudflared received a wrong-length TUNNEL_TOKEN');
    assert.equal(
      namedCall.argv.some((a) => a.includes(secretToken) || a === '--token'),
      false,
      `cloudflared CLI argv must NOT expose --token or secret: ${JSON.stringify(namedCall.argv)}`,
    );

    const disableNamed = await node.httpJson('POST', '/v1/tunnel/disable', { body: {} });
    assert.equal(disableNamed.status, 200, disableNamed.text);
    assert.equal(disableNamed.json.data.status, 'stopped');
    await waitFor(() => !isPidAlive(n.pid), {
      timeoutMs: 5_000,
      message: `Named fake cloudflared PID ${n.pid} remained alive after /v1/tunnel/disable`,
    });
  } finally {
    if (node) {
      try {
        await node.httpJson('POST', '/v1/tunnel/disable', { body: {}, timeoutMs: 2_000 });
      } catch {
        // Ignore if node already stopped or unreachable.
      }
      await node.stop();
    }
    if (binDir) removeTempDir(binDir);
  }
});

test('tier2_r2_tailscale_check_funnel_serve_logged_out_and_disable_teardown', async () => {
  let node = null;
  let binDir = null;
  try {
    binDir = createTempDir('peerpact-e2e-ts-bin-');
    const ts = createFakeTailscaleBin(binDir, {
      backendState: 'Running',
      dnsName: 'peer-alpha.tail99.ts.net.',
      funnelReady: true,
    });

    node = await startNode({
      name: 'TunnelTsNode',
      env: {
        PEERPACT_TAILSCALE_BIN: ts.binPath,
        PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE: '1',
      },
    });

    // 1. Tailscale check when logged in and running.
    const checkOk = await node.httpJson('GET', '/v1/tunnel/tailscale-check');
    assert.equal(checkOk.status, 200, checkOk.text);
    assert.equal(checkOk.json?.ok, true, checkOk.text);
    assert.equal(checkOk.json.data.installed, true);
    assert.equal(checkOk.json.data.running, true);
    assert.equal(checkOk.json.data.logged_in, true);
    assert.equal(checkOk.json.data.funnel_ready, true);
    assert.equal(checkOk.json.data.public_url, 'https://peer-alpha.tail99.ts.net');

    // 2. Enable Funnel mode -> verify public URL & CLI invocation with resolved ingress port.
    const funnelOn = await node.httpJson('POST', '/v1/tunnel/tailscale-enable', {
      body: { tailscale_mode: 'funnel' },
    });
    assert.equal(funnelOn.status, 200, funnelOn.text);
    assert.equal(funnelOn.json?.ok, true, funnelOn.text);
    const f = funnelOn.json.data;
    assert.equal(f.enabled, true);
    assert.equal(f.provider, 'tailscale');
    assert.equal(f.tailscale_mode, 'funnel');
    assert.equal(f.status, 'active');
    assert.equal(f.effective_url, 'https://peer-alpha.tail99.ts.net');
    assert.ok(f.ingress_port > 0 && f.ingress_port !== node.mcpPort && f.ingress_port !== node.metricsPort);

    const funnelCall = ts.readCalls().find((c) => c.argv[0] === 'funnel' && c.argv.includes('--bg'));
    assert.ok(funnelCall, `Expected tailscale funnel --bg call, got: ${JSON.stringify(ts.readCalls())}`);
    assert.ok(
      funnelCall.argv.includes(String(f.ingress_port)),
      `Expected ingress port ${f.ingress_port} in tailscale args: ${JSON.stringify(funnelCall.argv)}`,
    );

    const disable1 = await node.httpJson('POST', '/v1/tunnel/disable', { body: {} });
    assert.equal(disable1.status, 200, disable1.text);
    assert.equal(disable1.json.data.enabled, false);
    assert.equal(disable1.json.data.status, 'stopped');
    assert.ok(
      ts.readCalls().some((c) => c.argv[0] === 'funnel' && (c.argv.includes('off') || c.argv.includes('reset'))),
      'Disable must issue tailscale funnel teardown',
    );

    // 3. Enable Serve mode.
    const serveOn = await node.httpJson('POST', '/v1/tunnel/tailscale-enable', {
      body: { tailscale_mode: 'serve' },
    });
    assert.equal(serveOn.status, 200, serveOn.text);
    assert.equal(serveOn.json.data.provider, 'tailscale');
    assert.equal(serveOn.json.data.tailscale_mode, 'serve');
    assert.equal(serveOn.json.data.effective_url, 'https://peer-alpha.tail99.ts.net');

    const disable2 = await node.httpJson('POST', '/v1/tunnel/disable', { body: {} });
    assert.equal(disable2.status, 200, disable2.text);
    assert.ok(
      ts.readCalls().some((c) => c.argv[0] === 'serve' && (c.argv.includes('off') || c.argv.includes('reset'))),
      'Disable must issue tailscale serve teardown',
    );

    // 4. Logged-out state with AuthURL surfaces error & auth_url cleanly.
    ts.setState({
      backendState: 'NeedsLogin',
      dnsName: '',
      authUrl: 'https://login.tailscale.com/a/e2e-auth-xyz',
      funnelReady: false,
    });
    const checkOut = await node.httpJson('GET', '/v1/tunnel/tailscale-check');
    assert.equal(checkOut.status, 200, checkOut.text);
    assert.equal(checkOut.json.data.logged_in, false);
    assert.equal(checkOut.json.data.auth_url, 'https://login.tailscale.com/a/e2e-auth-xyz');

    const enableOut = await node.httpJson('POST', '/v1/tunnel/tailscale-enable', {
      body: { tailscale_mode: 'funnel' },
    });
    assert.equal(enableOut.status, 409, enableOut.text);
    assert.equal(enableOut.json?.ok, false, enableOut.text);
    assert.equal(enableOut.json?.error?.code, 'consent_required', enableOut.text);
    assert.match(enableOut.text, /login\.tailscale\.com\/a\/e2e-auth-xyz|login|auth/i);
  } finally {
    if (node) {
      try {
        await node.httpJson('POST', '/v1/tunnel/disable', { body: {}, timeoutMs: 2_000 });
      } catch {
        // Ignore if node already stopped or unreachable.
      }
      await node.stop();
    }
    if (binDir) removeTempDir(binDir);
  }
});

test('tier2_r2_tunnel_and_new_control_routes_enforce_auth_and_port_boundaries', async () => {
  let node = null;
  try {
    node = await startNode({ name: 'SecBoundaryNode' });

    const getRoutes = ['/v1/tunnel/status', '/v1/tunnel/tailscale-check', '/v1/node/profile', '/v1/version'];
    const postRoutes = [
      ['/v1/tunnel/enable', { mode: 'quick' }],
      ['/v1/tunnel/disable', {}],
      ['/v1/tunnel/tailscale-enable', { tailscale_mode: 'funnel' }],
      ['/v1/node/profile', { ai_model: 'claude-sonnet-4' }],
      ['/v1/auth/export', { format: 'json' }],
      ['/v1/auth/import', { content: '{}' }],
      ['/v1/version/check', {}],
    ];

    for (const route of getRoutes) {
      const noAuth = await rawHttp(node.baseUrl, 'GET', route, {
        headers: { host: `127.0.0.1:${node.mcpPort}` },
      });
      assert.equal(noAuth.status, 401, `GET ${route} without token expected 401, got ${noAuth.status}`);

      const wrongAuth = await rawHttp(node.baseUrl, 'GET', route, {
        headers: { host: `127.0.0.1:${node.mcpPort}`, authorization: 'Bearer wrong-token' },
      });
      assert.equal(wrongAuth.status, 401, `GET ${route} wrong token expected 401, got ${wrongAuth.status}`);

      const badHost = await rawHttp(node.baseUrl, 'GET', route, {
        headers: { host: 'evil.example:8787', authorization: `Bearer ${node.token}` },
      });
      assert.equal(badHost.status, 403, `GET ${route} bad Host expected 403, got ${badHost.status}`);
    }

    for (const [route, body] of postRoutes) {
      const noAuth = await rawHttp(node.baseUrl, 'POST', route, {
        headers: { host: `127.0.0.1:${node.mcpPort}` },
        body,
      });
      assert.equal(noAuth.status, 401, `POST ${route} without token expected 401, got ${noAuth.status}`);

      const wrongAuth = await rawHttp(node.baseUrl, 'POST', route, {
        headers: { host: `127.0.0.1:${node.mcpPort}`, authorization: 'Bearer wrong-token' },
        body,
      });
      assert.equal(wrongAuth.status, 401, `POST ${route} wrong token expected 401, got ${wrongAuth.status}`);
    }

    // Explicit ingress port colliding with control or metrics port must refuse startup/binding.
    const [occupiedPort, peerPort2, metricsPort2] = await allocatePorts(3);
    await assert.rejects(
      () => startNode({
        name: 'BadIngressPortNode',
        mcpPort: occupiedPort,
        peerPort: peerPort2,
        metricsPort: metricsPort2,
        env: { PEERPACT_PORT_TUNNEL_INGRESS: String(occupiedPort) },
      }),
      /exited early|port|bind|tunnel|ingress/i,
    );
  } finally {
    if (node) await node.stop();
  }
});

// ============================================================================
// R3: Swarm-like Graph Tab, Node AI Models & PeerUI DOM Rendering
// ============================================================================

test('tier2_r3_node_ai_profile_sync_extended_graph_deck_and_peerui_swarm_views', async () => {
  let nodeA = null;
  let nodeB = null;
  let peerUiA = null;
  let peerUiB = null;
  let uiA = null;
  try {
    nodeA = await startNode({ name: 'SwarmAlpha', initGit: true });
    nodeB = await startNode({ name: 'SwarmBeta', initGit: true });
    await pairTwoNodes(nodeA, nodeB, { projectId: 'proj-swarm-r3' });

    peerUiA = await startPeerUiHttpServer(nodeA);
    peerUiB = await startPeerUiHttpServer(nodeB);

    // 1. Validate negative profile inputs (control chars & oversized >128 chars).
    const badCtrl = await nodeA.httpJson('POST', '/v1/node/profile', {
      body: { ai_model: 'bad\x01model' },
    });
    assert.equal(badCtrl.status, 400, badCtrl.text);
    assert.equal(badCtrl.json?.ok, false, badCtrl.text);

    const tooLong = await nodeA.httpJson('POST', '/v1/node/profile', {
      body: { ai_model: 'm'.repeat(129) },
    });
    assert.equal(tooLong.status, 400, tooLong.text);
    assert.equal(tooLong.json?.ok, false, tooLong.text);

    // 2. Set Node A profile via HTTP /v1/node/profile and Node B via PeerUI /api/actions/node-profile.
    const profA = await nodeA.httpJson('POST', '/v1/node/profile', {
      body: {
        ai_model: 'claude-sonnet-4',
        ai_provider: 'anthropic',
        adapter: 'antigravity',
      },
    });
    assert.equal(profA.status, 200, profA.text);
    assert.equal(profA.json?.ok, true, profA.text);
    assert.equal(profA.json.data.ai_model, 'claude-sonnet-4');

    const getProfA = await nodeA.httpJson('GET', '/v1/node/profile');
    assert.equal(getProfA.status, 200, getProfA.text);
    assert.equal(getProfA.json.data.ai_model, 'claude-sonnet-4');
    assert.equal(getProfA.json.data.ai_provider, 'anthropic');
    assert.equal(getProfA.json.data.adapter, 'antigravity');

    const profB = await fetch(`${peerUiB.baseUrl}/api/actions/node-profile`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        ai_model: 'gpt-4o',
        ai_provider: 'openai',
        adapter: 'codex',
      }),
    });
    const profBJson = await profB.json();
    assert.equal(profB.status, 200, JSON.stringify(profBJson));
    assert.equal(profBJson.ok, true);

    // 3. Create workflow/goal and exchange directional board messages.
    const wf = await nodeA.toolCall('peerpact_workflow_run', {
      mode: 'teamwork',
      goal: 'Deliver R3 Swarm Graph Telemetry',
      project_id: 'proj-swarm-r3',
      roles: ['author', 'reviewer'],
      owned_paths: ['src/graph.rs', 'tests/graph_test.rs'],
    }, { requireOk: true });
    assert.ok(wf.data.goal_id, `Expected goal_id: ${JSON.stringify(wf.data)}`);

    await nodeA.toolCall('peerpact_board_post', {
      project_id: 'proj-swarm-r3',
      channel: 'architecture',
      to: nodeB.deviceFp,
      text: 'Hello Beta, please review graph telemetry',
    }, { requireOk: true });
    await nodeB.toolCall('peerpact_board_post', {
      project_id: 'proj-swarm-r3',
      channel: 'architecture',
      to: nodeA.deviceFp,
      text: '[checkpoint] Verified model sync from Beta',
    }, { requireOk: true });

    // Wait for Node A's /v1/graph to reflect B's synced AI model and directional flow.
    const graphData = await waitFor(async () => {
      const r = await nodeA.httpJson('GET', '/v1/graph?project_id=proj-swarm-r3');
      if (r.status !== 200 || !r.json?.ok) return null;
      const g = r.json.data;
      const nodeBEntry = (g.nodes || []).find((n) => n.id === nodeB.deviceFp);
      const hasBModel = nodeBEntry && nodeBEntry.ai_model === 'gpt-4o';
      const hasFlowWithModels = (g.flows || []).some(
        (f) => f.from_fp === nodeB.deviceFp && f.to_fp === nodeA.deviceFp && f.from_model === 'gpt-4o',
      );
      return hasBModel && hasFlowWithModels ? g : null;
    }, { timeoutMs: 15_000, message: 'Node A /v1/graph did not sync Node B ai_model and directional flow' });

    const localInGraph = graphData.nodes.find((n) => n.id === nodeA.deviceFp);
    const peerBInGraph = graphData.nodes.find((n) => n.id === nodeB.deviceFp);
    assert.equal(localInGraph.ai_model, 'claude-sonnet-4');
    assert.equal(localInGraph.ai_provider, 'anthropic');
    assert.equal(localInGraph.adapter, 'antigravity');
    assert.equal(peerBInGraph.ai_model, 'gpt-4o');
    assert.equal(peerBInGraph.ai_provider, 'openai');
    assert.equal(peerBInGraph.adapter, 'codex');

    // Verify all additive Swarm GraphSnapshot fields.
    assert.ok(Array.isArray(graphData.members) && graphData.members.length >= 2, 'graph.members missing');
    assert.ok(
      graphData.members.some((m) => m.fingerprint === nodeB.deviceFp && m.ai_model === 'gpt-4o'),
      'graph.members missing Node B ai_model',
    );
    assert.ok(Array.isArray(graphData.projects) && graphData.projects.length >= 1, 'graph.projects missing');
    assert.ok(
      graphData.projects.some((p) => p.project_id === 'proj-swarm-r3'),
      'graph.projects missing proj-swarm-r3',
    );
    assert.ok(graphData.plan && typeof graphData.plan === 'object', 'graph.plan missing');
    assert.ok(
      JSON.stringify(graphData.plan).includes('Deliver R3 Swarm Graph Telemetry'),
      'graph.plan missing created goal',
    );
    assert.ok(Array.isArray(graphData.conversations) && graphData.conversations.length >= 1, 'graph.conversations missing');
    assert.ok(
      JSON.stringify(graphData.conversations).includes('architecture'),
      'graph.conversations missing architecture channel',
    );
    assert.ok(graphData.overview && typeof graphData.overview === 'object', 'graph.overview missing');
    assert.ok(typeof graphData.overview.total_members === 'number', 'graph.overview.total_members missing');
    assert.ok(graphData.tunnel && typeof graphData.tunnel === 'object', 'graph.tunnel missing');

    // Verify /v1/deck preserves top-level WorkflowOverview AND includes graph.overview + local_node model fields.
    const deckRes = await nodeA.httpJson('GET', '/v1/deck?project_id=proj-swarm-r3');
    assert.equal(deckRes.status, 200, deckRes.text);
    const deck = deckRes.json.data;
    assert.equal(deck.local_node.ai_model, 'claude-sonnet-4');
    assert.equal(deck.local_node.ai_provider, 'anthropic');
    assert.equal(deck.local_node.adapter, 'antigravity');
    assert.ok(deck.overview && typeof deck.overview === 'object', 'deck.overview missing');
    assert.ok('attention' in deck.overview && 'counts' in deck.overview, 'deck.overview WorkflowOverview was clobbered');
    assert.ok(deck.graph?.overview && typeof deck.graph.overview.total_members === 'number', 'deck.graph.overview missing');

    // 4. Evaluate real PeerUI DOM/SVG in Node vm against live PeerUI HTTP server + live Node A.
    uiA = await evalPeerUiFrontend(peerUiA.baseUrl);
    const projectFilter = uiA.getById('project-filter');
    if (projectFilter) {
      uiA.setValue(projectFilter, 'proj-swarm-r3');
      await uiA.flush();
    }

    const graphTabBtn = uiA.querySelector('[data-tab="graph"]');
    assert.ok(graphTabBtn, 'Graph tab button missing');
    await uiA.click(graphTabBtn);

    const graphPanel = uiA.getById('tab-graph');
    assert.ok(graphPanel, '#tab-graph missing');

    await uiA.waitForUi(
      () => graphPanel.textContent.includes('claude-sonnet-4') && graphPanel.textContent.includes('gpt-4o'),
      { timeoutMs: 10_000, message: 'PeerUI Graph tab did not render AI model badges' },
    );

    assert.ok(graphPanel.querySelector('svg'), 'Graph tab Comms view should render SVG');

    // Switch through Swarm sub-views inside #tab-graph, asserting visible state only.
    let previousView = uiA.getById('graph-comms-view');
    for (const [label, expectedSubstring] of [
      ['overview', 'total_members|members|online|active|claude-sonnet-4'],
      ['plan', 'Deliver R3 Swarm Graph Telemetry'],
      ['members', 'gpt-4o'],
      ['projects', 'proj-swarm-r3'],
      ['conversations', 'architecture'],
    ]) {
      const subBtn = uiA.getById(`graph-view-${label}`);
      const selectedView = uiA.getById(`graph-${label}-view`);
      assert.ok(subBtn && isHarnessElementVisible(subBtn, graphPanel), `#tab-graph missing visible ${label} sub-view button`);
      assert.ok(selectedView, `#tab-graph missing #graph-${label}-view`);
      await uiA.click(subBtn);
      await uiA.waitForUi(() => {
        if (subBtn.getAttribute('aria-pressed') !== 'true') return false;
        if (!isHarnessElementVisible(selectedView, graphPanel) || selectedView.classList.contains('hidden')) return false;
        if (!new RegExp(expectedSubstring, 'i').test(selectedView.textContent)) return false;
        if (previousView === selectedView) return true;
        return previousView.classList.contains('hidden') || !isHarnessElementVisible(previousView, graphPanel);
      }, { timeoutMs: 6_000, message: `#tab-graph ${label} sub-view did not become the sole visible view with expected content (${expectedSubstring})` });
      for (const other of graphPanel.querySelectorAll('.graph-view')) {
        if (other !== selectedView) {
          assert.ok(other.classList.contains('hidden') || !isHarnessElementVisible(other, graphPanel),
            `${label} selection left a stale graph view visible: ${other.id}`);
        }
      }
      previousView = selectedView;
    }

    assert.equal(graphPanel.querySelectorAll('img, script, foreignObject').length, 0);
    assert.deepEqual(uiA.getErrors(), [], `Unexpected PeerUI errors: ${JSON.stringify(uiA.getErrors())}`);
  } finally {
    if (uiA) uiA.dispose();
    if (peerUiA) await peerUiA.close();
    if (peerUiB) await peerUiB.close();
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});

// ============================================================================
// R4: Quick Connect (peerpact-auth) Tab & Embedded Tunnel Relay Delivery
// ============================================================================

test('tier2_r4_quick_connect_tunnel_url_injection_ui_import_and_two_node_e2ee_relay', async () => {
  let nodeA = null;
  let nodeB = null;
  let binDir = null;
  let peerUiA = null;
  let peerUiB = null;
  let uiA = null;
  let uiB = null;
  try {
    binDir = createTempDir('peerpact-e2e-qc-cf-');
    const cf = createFakeCloudflaredBin(binDir, {
      quickUrl: 'https://qc-tunnel-e2e.trycloudflare.com',
    });

    nodeA = await startNode({
      name: 'QuickHostA',
      env: {
        PEERPACT_CLOUDFLARED_BIN: cf.binPath,
        PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE: '1',
      },
    });
    // Node B has NO PEERPACT_RELAY_URL and NO external relay; it will connect via Node A's card.
    nodeB = await startNode({ name: 'QuickJoinB' });

    peerUiA = await startPeerUiHttpServer(nodeA);
    peerUiB = await startPeerUiHttpServer(nodeB);

    // 1. Enable fake cloudflared tunnel on Node A.
    const tunOn = await nodeA.httpJson('POST', '/v1/tunnel/enable', { body: { mode: 'quick' } });
    assert.equal(tunOn.status, 200, tunOn.text);
    const ingressPort = tunOn.json.data.ingress_port;
    assert.ok(ingressPort > 0);

    // 2. Call POST /v1/auth/export omitting relay_url -> auto-injects active tunnel effective_url.
    const expAuto = await nodeA.httpJson('POST', '/v1/auth/export', {
      body: { format: 'md', project_id: 'proj-qc', display_name: 'QuickHostA' },
    });
    assert.equal(expAuto.status, 200, expAuto.text);
    assert.equal(expAuto.json?.ok, true, expAuto.text);
    assert.equal(expAuto.json.data.relay_url, cf.quickUrl);
    assert.equal(expAuto.json.data.tunnel_injected, true);
    assert.ok(expAuto.json.data.card_text.includes('peerpact-auth'));
    assert.ok(expAuto.json.data.card_text.includes(cf.quickUrl));

    // Also verify PeerUI /api/actions/auth-export auto-injects the tunnel URL.
    const uiExpRes = await fetch(`${peerUiA.baseUrl}/api/actions/auth-export`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ format: 'json', project_id: 'proj-qc' }),
    });
    const uiExpJson = await uiExpRes.json();
    assert.equal(uiExpRes.status, 200, JSON.stringify(uiExpJson));
    assert.equal(uiExpJson.data.relay_url, cf.quickUrl);
    assert.equal(uiExpJson.data.tunnel_injected, true);

    // 3. Verify PeerUI #tab-connect DOM flows (Connect tab exists, generates card, rejects bad import).
    uiA = await evalPeerUiFrontend(peerUiA.baseUrl);
    const connectTabA = uiA.querySelector('[data-tab="connect"]');
    assert.ok(connectTabA, 'Connect tab button [data-tab="connect"] missing');
    await uiA.click(connectTabA);
    const connectPanelA = uiA.getById('tab-connect');
    assert.ok(connectPanelA, '#tab-connect panel missing');
    assert.ok(
      connectPanelA.textContent.includes(cf.quickUrl),
      `#tab-connect should display active tunnel URL ${cf.quickUrl}`,
    );

    const authExportCard = connectPanelA.querySelector('#auth-export-card') || connectPanelA;
    const genBtn = authExportCard.querySelector('#auth-export-btn')
      || findButtonByTextOrDataset(authExportCard, [/generate/i, /export/i]);
    assert.ok(genBtn, '#tab-connect missing Generate peerpact-auth button');
    const genForm = genBtn.closest('form');
    if (genForm && genBtn.type === 'submit') await uiA.submit(genForm);
    else await uiA.click(genBtn);
    await uiA.waitForUi(
      () => [...connectPanelA.querySelectorAll('textarea')].some((ta) => (ta.value || '').includes('peerpact-peer-auth-v1')),
      { timeoutMs: 6_000, message: '#tab-connect Generate did not populate textarea with peerpact-auth card' },
    );

    // 4. Negative validation on /v1/auth/import & /api/actions/auth-import.
    const badCard = await nodeB.httpJson('POST', '/v1/auth/import', {
      body: { content: 'not-a-valid-peerpact-auth-card', role: 'collaborator' },
    });
    assert.equal(badCard.status, 400, badCard.text);
    assert.equal(badCard.json?.ok, false, badCard.text);

    const badRole = await nodeB.httpJson('POST', '/v1/auth/import', {
      body: { content: expAuto.json.data.card_text, role: 'superadmin' },
    });
    assert.equal(badRole.status, 400, badRole.text);
    assert.equal(badRole.json?.ok, false, badRole.text);

    // 5. Real two-node quick connect over Node A's embedded tunnel ingress (no direct TCP endpoint!).
    const localIngressRelay = `http://127.0.0.1:${ingressPort}`;
    const expAForRelay = await nodeA.httpJson('POST', '/v1/auth/export', {
      body: {
        format: 'md',
        project_id: 'proj-qc-live',
        display_name: 'QuickHostA',
        relay_url: localIngressRelay,
      },
    });
    assert.equal(expAForRelay.status, 200, expAForRelay.text);

    // Node B exports with NO endpoint and NO relay_url (one-sided NAT joiner).
    const expBNoNet = await nodeB.httpJson('POST', '/v1/auth/export', {
      body: {
        format: 'md',
        project_id: 'proj-qc-live',
        display_name: 'QuickJoinB',
      },
    });
    assert.equal(expBNoNet.status, 200, expBNoNet.text);

    // Node A imports Node B's card first (accept_pair: false) so A has pinned B before B's UI Hello arrives.
    const impBOnA = await fetch(`${peerUiA.baseUrl}/api/actions/auth-import`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        content: expBNoNet.json.data.card_text,
        role: 'collaborator',
        accept_pair: false,
      }),
    });
    const impBJson = await impBOnA.json();
    assert.equal(impBOnA.status, 200, JSON.stringify(impBJson));
    assert.equal(impBJson.data.imported, true);

    // Import Node A's card into Node B via PeerUI Connect tab UI (accept_pair: true)!
    uiB = await evalPeerUiFrontend(peerUiB.baseUrl);
    const connectTabB = uiB.querySelector('[data-tab="connect"]');
    assert.ok(connectTabB, 'Node B Connect tab missing');
    await uiB.click(connectTabB);
    const connectPanelB = uiB.getById('tab-connect');
    const authImportCard = connectPanelB.querySelector('#auth-import-card') || connectPanelB;
    const pasteAreas = authImportCard.querySelectorAll('textarea');
    const importTextarea = authImportCard.querySelector('#auth-import-input') || pasteAreas[pasteAreas.length - 1];
    assert.ok(importTextarea, '#tab-connect missing paste textarea for import');
    setFieldAndDispatch(uiB, importTextarea, expAForRelay.json.data.card_text);

    const roleSelect = authImportCard.querySelector('#auth-import-role')
      || [...authImportCard.querySelectorAll('select')].find((sel) =>
        sel.querySelectorAll('option').some((opt) => (opt.value || opt.textContent).includes('collaborator')),
      );
    assert.ok(roleSelect, '#tab-connect missing canonical role selector (observer/collaborator/owner)');
    setFieldAndDispatch(uiB, roleSelect, 'collaborator');

    const connectBtn = authImportCard.querySelector('#auth-import-btn')
      || findButtonByTextOrDataset(authImportCard, [/connect.*pair/i, /import/i, /^connect$/i]);
    assert.ok(connectBtn, '#tab-connect missing Connect & Pair button');
    const connectForm = connectBtn.closest('form');
    if (connectForm && connectBtn.type === 'submit') await uiB.submit(connectForm);
    else await uiB.click(connectBtn);

    // Verify both peers pin each other and establish live online session over A's embedded ingress.
    await waitFor(async () => {
      const [peersA, peersB] = await Promise.all([
        nodeA.toolCall('peerpact_peer_list', { project_id: 'proj-qc-live' }, { requireOk: true }),
        nodeB.toolCall('peerpact_peer_list', { project_id: 'proj-qc-live' }, { requireOk: true }),
      ]);
      const bOnA = peersA.data.peers.find((p) => p.fingerprint === nodeB.deviceFp && p.online === true);
      const aOnB = peersB.data.peers.find((p) => p.fingerprint === nodeA.deviceFp && p.online === true);
      return bOnA && aOnB ? { bOnA, aOnB } : null;
    }, { timeoutMs: 12_000, message: 'Nodes A and B did not establish online session via Connect tab import' });

    // Wait for encrypted session + bidirectional E2EE message delivery over Node A's embedded ingress relay.
    await nodeB.toolCall('peerpact_board_post', {
      project_id: 'proj-qc-live',
      channel: 'general',
      text: 'E2EE_OVER_TUNNEL_INGRESS_B_TO_A',
    }, { requireOk: true });

    await nodeA.toolCall('peerpact_board_post', {
      project_id: 'proj-qc-live',
      channel: 'general',
      text: 'E2EE_OVER_TUNNEL_INGRESS_A_TO_B',
    }, { requireOk: true });

    await waitFor(async () => {
      const [deckA, deckB] = await Promise.all([
        nodeA.httpJson('GET', '/v1/deck?project_id=proj-qc-live'),
        nodeB.httpJson('GET', '/v1/deck?project_id=proj-qc-live'),
      ]);
      const aGotB = (deckA.json?.data?.board_messages || []).some((m) => String(m.body).includes('E2EE_OVER_TUNNEL_INGRESS_B_TO_A'));
      const bGotA = (deckB.json?.data?.board_messages || []).some((m) => String(m.body).includes('E2EE_OVER_TUNNEL_INGRESS_A_TO_B'));
      return aGotB && bGotA;
    }, { timeoutMs: 15_000, message: 'Bidirectional E2EE delivery over Node A embedded tunnel ingress failed' });

    assert.deepEqual(uiA.getErrors(), []);
    assert.deepEqual(uiB.getErrors(), []);
  } finally {
    if (uiA) uiA.dispose();
    if (uiB) uiB.dispose();
    if (peerUiA) await peerUiA.close();
    if (peerUiB) await peerUiB.close();
    if (nodeA) {
      try {
        await nodeA.httpJson('POST', '/v1/tunnel/disable', { body: {}, timeoutMs: 2_000 });
      } catch {
        // Ignore if nodeA already stopped or unreachable.
      }
      await nodeA.stop();
    }
    if (nodeB) await nodeB.stop();
    if (binDir) removeTempDir(binDir);
  }
});

// ============================================================================
// R5: Version Check, Changelog, Notification Badge & Incremental/Clean Updates
// ============================================================================

test('tier2_r5_version_check_changelog_offline_fallback_and_updates_ui_badge', async () => {
  let manifestServer = null;
  let node = null;
  let offlineNode = null;
  let peerUi = null;
  let ui = null;
  try {
    manifestServer = await startMockUpdateManifestServer({
      latest_version: '0.9.0',
    });

    node = await startNode({
      name: 'VersionCheckNode',
      env: {
        PEERPACT_UPDATE_MANIFEST_URL: manifestServer.url,
        PEERPACT_CHANGELOG_PATH: path.join(REPO_ROOT, 'CHANGELOG.md'),
      },
    });

    const verRes = await node.httpJson('GET', '/v1/version');
    assert.equal(verRes.status, 200, verRes.text);
    assert.equal(verRes.json?.ok, true, verRes.text);
    const v = verRes.json.data;
    assert.ok(v.current_version, 'current_version missing');
    assert.equal(v.latest_version, '0.9.0');
    assert.equal(v.has_update, true);
    assert.equal(v.offline, false);
    assert.match(JSON.stringify(v.changelog), /cloudflared? (?:&|and) Tailscale/i);

    // Force refresh via POST /v1/version/check hits manifest server again.
    const beforeReqs = manifestServer.state.requests;
    manifestServer.state.manifest.latest_version = '0.9.1';
    const checkRes = await node.httpJson('POST', '/v1/version/check', { body: {} });
    assert.equal(checkRes.status, 200, checkRes.text);
    assert.equal(checkRes.json.data.latest_version, '0.9.1');
    assert.equal(checkRes.json.data.has_update, true);
    assert.ok(manifestServer.state.requests > beforeReqs);

    // Verify PeerUI Updates tab shows notification badge, version info, and changelog.
    peerUi = await startPeerUiHttpServer(node);
    ui = await evalPeerUiFrontend(peerUi.baseUrl);
    const updatesTabBtn = ui.querySelector('[data-tab="updates"]');
    assert.ok(updatesTabBtn, 'Updates tab button [data-tab="updates"] missing');

    await ui.waitForUi(
      () => {
        const badge = updatesTabBtn.querySelector('.badge, .tab-badge, .tab-count, .dot, [data-badge]');
        if (badge) return isHarnessElementVisible(badge, updatesTabBtn);
        return updatesTabBtn.textContent.trim().length > 'Updates'.length;
      },
      { timeoutMs: 8_000, message: 'Updates tab notification badge did not become visible when has_update=true' },
    );

    await ui.click(updatesTabBtn);
    const updatesPanel = ui.getById('tab-updates');
    assert.ok(updatesPanel, '#tab-updates panel missing');
    await ui.waitForUi(
      () => updatesPanel.textContent.includes('0.9.1')
        && /cloudflared? (?:&|and) Tailscale/i.test(updatesPanel.textContent)
        && updatesPanel.querySelectorAll('#changelog-viewer .field-label').length >= 1,
      { timeoutMs: 6_000, message: '#tab-updates did not render latest version, changelog, and section headings' },
    );
    const sectionLabels = updatesPanel
      .querySelectorAll('#changelog-viewer .field-label')
      .map((el) => el.textContent.trim());
    assert.ok(
      sectionLabels.some((label) => /added/i.test(label)),
      `Expected changelog section heading 'Added', got: ${JSON.stringify(sectionLabels)}`,
    );
    assert.equal(updatesPanel.querySelectorAll('img, script, foreignObject').length, 0);
    assert.deepEqual(ui.getErrors(), []);

    // A real manifest failure returns 200 with offline=true, has_update=false, and local changelog.
    const beforeOfflineReqs = manifestServer.state.requests;
    manifestServer.state.status = 503;
    offlineNode = await startNode({
      name: 'OfflineVerNode',
      env: {
        PEERPACT_UPDATE_MANIFEST_URL: manifestServer.url,
        PEERPACT_CHANGELOG_PATH: path.join(REPO_ROOT, 'CHANGELOG.md'),
      },
    });
    const offRes = await offlineNode.httpJson('GET', '/v1/version');
    assert.equal(offRes.status, 200, offRes.text);
    assert.equal(offRes.json?.ok, true, offRes.text);
    assert.equal(offRes.json.data.offline, true);
    assert.equal(offRes.json.data.has_update, false);
    assert.ok(offRes.json.data.local_changelog, 'offline mode should still return local_changelog');
    assert.ok(manifestServer.state.requests > beforeOfflineReqs, 'offline fallback must attempt the real manifest request');
  } finally {
    if (ui) ui.dispose();
    if (peerUi) await peerUi.close();
    if (node) await node.stop();
    if (offlineNode) await offlineNode.stop();
    if (manifestServer) await manifestServer.close();
  }
});

test('tier2_r5_update_apply_incremental_and_clean_reinstall_modes_and_symlink_guard', async () => {
  const installerPath = path.join(PLUGIN_ROOT, 'scripts', 'install-antigravity.mjs');
  let tmpRoot = null;
  let node = null;
  let peerUi = null;
  let ui = null;
  const savedAllowTestPaths = process.env.PEERPACT_ALLOW_TEST_UPDATE_PATHS;
  const savedPluginSourceDir = process.env.PEERPACT_PLUGIN_SOURCE_DIR;
  const savedUpdateSource = process.env.PEERPACT_UPDATE_SOURCE;
  const savedHome = process.env.HOME;
  const savedUserProfile = process.env.USERPROFILE;
  try {
    delete process.env.PEERPACT_PLUGIN_SOURCE_DIR;
    delete process.env.PEERPACT_UPDATE_SOURCE;
    tmpRoot = createTempDir('peerpact-e2e-updater-');
    const env = buildIsolatedEnv(tmpRoot);
    const incTarget = path.join(tmpRoot, 'inc-target', 'peerpact');
    const cleanTarget = path.join(tmpRoot, 'clean-target', 'peerpact');
    const symTarget = path.join(tmpRoot, 'sym-target', 'peerpact');
    const uiHome = path.join(tmpRoot, 'ui-home');
    const uiTarget = path.join(uiHome, '.gemini', 'config', 'plugins', 'peerpact');

    // Seed incremental, clean, symlink, and UI-default targets via real install-antigravity.mjs.
    for (const [mode, dir] of [['copy', incTarget], ['copy', cleanTarget], ['copy', uiTarget], ['symlink', symTarget]]) {
      const init = await runHookScript(installerPath, ['--apply', '--mode', mode, '--target', dir], { env });
      assert.equal(init.code, 0, `Initial ${mode} install failed: ${init.stderr}`);
    }

    // Add a custom user file inside incremental target + induce outdated managed file.
    const customFile = path.join(incTarget, 'user-custom-notes.txt');
    writeFileSync(customFile, 'preserve-my-custom-notes\n', 'utf8');
    writeFileSync(path.join(incTarget, 'hooks.json'), '{"stale":true}\n', 'utf8');

    // Add a stale managed file entry into cleanTarget's .peerpact-install.json to verify clean removes it.
    const staleRel = 'scripts/stale-removed-helper.mjs';
    const staleAbs = path.join(cleanTarget, staleRel);
    writeFileSync(staleAbs, '// stale managed asset\n', 'utf8');
    const cleanMarkerPath = path.join(cleanTarget, '.peerpact-install.json');
    const cleanMarker = JSON.parse(readFileSync(cleanMarkerPath, 'utf8'));
    cleanMarker.files[staleRel] = 'a'.repeat(64);
    writeFileSync(cleanMarkerPath, `${JSON.stringify(cleanMarker, null, 2)}\n`, 'utf8');

    node = await startNode({ name: 'UpdaterNode', env: { PEERPACT_UPDATE_OFFLINE: '1' } });
    process.env.PEERPACT_ALLOW_TEST_UPDATE_PATHS = '1';
    peerUi = await startPeerUiHttpServer(node);

    // 1. Dry-run update leaves files untouched.
    const dryRes = await fetch(`${peerUi.baseUrl}/api/actions/update-apply`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        mode: 'clean',
        dry_run: true,
        target_dir: cleanTarget,
        source_dir: PLUGIN_ROOT,
      }),
    });
    const dryJson = await dryRes.json();
    assert.equal(dryRes.status, 200, JSON.stringify(dryJson));
    assert.equal(dryJson.ok, true);
    assert.equal(existsSync(staleAbs), true, 'dry_run must not remove stale file');

    // 2. Incremental update preserves customFile, updates managed files, and passes --check.
    const incRes = await fetch(`${peerUi.baseUrl}/api/actions/update-apply`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        mode: 'incremental',
        target_dir: incTarget,
        source_dir: PLUGIN_ROOT,
      }),
    });
    const incJson = await incRes.json();
    assert.equal(incRes.status, 200, JSON.stringify(incJson));
    assert.equal(incJson.ok, true);
    assert.equal(readFileSync(customFile, 'utf8'), 'preserve-my-custom-notes\n', 'incremental update must preserve user custom files');
    const incMarker = JSON.parse(readFileSync(path.join(incTarget, '.peerpact-install.json'), 'utf8'));
    assert.equal(incMarker.version, 1);
    assert.equal(incMarker.name, 'peerpact');
    assert.equal(incMarker.mode, 'copy');

    const incCheck = await runHookScript(installerPath, ['--check', '--target', incTarget], { env });
    assert.equal(incCheck.code, 0, `Incremental updated target failed installer --check: ${incCheck.stderr}`);

    // 3. Clean reinstall removes stale managed file, writes fresh copy, and passes --check.
    const cleanRes = await fetch(`${peerUi.baseUrl}/api/actions/update-apply`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        mode: 'clean',
        target_dir: cleanTarget,
        source_dir: PLUGIN_ROOT,
      }),
    });
    const cleanJson = await cleanRes.json();
    assert.equal(cleanRes.status, 200, JSON.stringify(cleanJson));
    assert.equal(cleanJson.ok, true);
    assert.equal(existsSync(staleAbs), false, 'clean reinstall must remove stale managed file');
    const updatedCleanMarker = JSON.parse(readFileSync(cleanMarkerPath, 'utf8'));
    assert.equal(updatedCleanMarker.version, 1);
    assert.equal(updatedCleanMarker.name, 'peerpact');
    assert.equal(updatedCleanMarker.mode, 'copy');

    const cleanCheck = await runHookScript(installerPath, ['--check', '--target', cleanTarget], { env });
    assert.equal(cleanCheck.code, 0, `Clean reinstalled target failed installer --check: ${cleanCheck.stderr}`);

    // 4. Symlink target must be refused safely without mutating repo plugin/.
    const symRes = await fetch(`${peerUi.baseUrl}/api/actions/update-apply`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        mode: 'clean',
        target_dir: symTarget,
        source_dir: PLUGIN_ROOT,
      }),
    });
    const symJson = await symRes.json();
    assert.equal(symRes.status, 400, `Symlink target must be refused with HTTP 400: ${JSON.stringify(symJson)}`);
    assert.equal(symJson.ok, false, JSON.stringify(symJson));
    assert.ok(lstatSync(symTarget).isSymbolicLink(), 'Symlink target must remain intact');

    // Also verify install-antigravity.mjs --update-mode incremental|clean CLI parity.
    writeFileSync(staleAbs, '// stale again\n', 'utf8');
    const cliClean = await runHookScript(
      installerPath,
      ['--apply', '--mode', 'copy', '--update-mode', 'clean', '--target', cleanTarget],
      { env },
    );
    assert.equal(cliClean.code, 0, `install-antigravity.mjs --update-mode clean failed: ${cliClean.stderr}`);
    assert.equal(existsSync(staleAbs), false, 'CLI --update-mode clean must remove stale managed file');

    // 5. Submit #update-apply-form in the real PeerUI VM DOM harness against isolated uiHome.
    const uiStaleRel = 'scripts/ui-stale-removed.mjs';
    const uiStaleAbs = path.join(uiTarget, uiStaleRel);
    writeFileSync(uiStaleAbs, '// stale ui asset\n', 'utf8');
    writeFileSync(path.join(uiTarget, 'hooks.json'), '{"outdated":true}\n', 'utf8');
    const uiMarkerPath = path.join(uiTarget, '.peerpact-install.json');
    const uiMarker = JSON.parse(readFileSync(uiMarkerPath, 'utf8'));
    uiMarker.files[uiStaleRel] = 'b'.repeat(64);
    writeFileSync(uiMarkerPath, `${JSON.stringify(uiMarker, null, 2)}\n`, 'utf8');

    process.env.HOME = uiHome;
    process.env.USERPROFILE = uiHome;
    ui = await evalPeerUiFrontend(peerUi.baseUrl);
    const updatesTab = ui.querySelector('[data-tab="updates"]');
    assert.ok(updatesTab, 'Updates tab button missing');
    await ui.click(updatesTab);

    const cleanRadio = ui.getById('update-mode-clean');
    assert.ok(cleanRadio, '#update-mode-clean radio missing');
    await ui.click(cleanRadio);
    const dryRunBox = ui.getById('update-dry-run');
    if (dryRunBox && dryRunBox.checked) {
      await ui.click(dryRunBox);
    }

    await ui.submit('#update-apply-form');
    const resultLog = ui.getById('update-result-log');
    assert.ok(resultLog, '#update-result-log missing');
    await ui.waitForUi(
      () => /updated:\s*[1-9]\d*/i.test(resultLog.textContent) && /removed:\s*[1-9]\d*/i.test(resultLog.textContent),
      { timeoutMs: 8_000, message: `#update-result-log did not report non-zero updated/removed counts: ${resultLog.textContent}` },
    );
    const updatedMatch = resultLog.textContent.match(/updated:\s*(\d+)/i);
    const removedMatch = resultLog.textContent.match(/removed:\s*(\d+)/i);
    assert.ok(updatedMatch && Number(updatedMatch[1]) >= 1, `Expected updated >= 1, got: ${resultLog.textContent}`);
    assert.ok(removedMatch && Number(removedMatch[1]) >= 1, `Expected removed >= 1, got: ${resultLog.textContent}`);
    assert.equal(existsSync(uiStaleAbs), false, 'PeerUI clean update must remove stale managed file');

    const uiCheck = await runHookScript(installerPath, ['--check', '--target', uiTarget], { env });
    assert.equal(uiCheck.code, 0, `PeerUI updated target failed installer --check: ${uiCheck.stderr}`);
    assert.deepEqual(ui.getErrors(), []);
  } finally {
    if (savedHome === undefined) delete process.env.HOME;
    else process.env.HOME = savedHome;
    if (savedUserProfile === undefined) delete process.env.USERPROFILE;
    else process.env.USERPROFILE = savedUserProfile;
    if (savedAllowTestPaths === undefined) delete process.env.PEERPACT_ALLOW_TEST_UPDATE_PATHS;
    else process.env.PEERPACT_ALLOW_TEST_UPDATE_PATHS = savedAllowTestPaths;
    if (savedPluginSourceDir === undefined) delete process.env.PEERPACT_PLUGIN_SOURCE_DIR;
    else process.env.PEERPACT_PLUGIN_SOURCE_DIR = savedPluginSourceDir;
    if (savedUpdateSource === undefined) delete process.env.PEERPACT_UPDATE_SOURCE;
    else process.env.PEERPACT_UPDATE_SOURCE = savedUpdateSource;
    if (ui) ui.dispose();
    if (peerUi) await peerUi.close();
    if (node) await node.stop();
    if (tmpRoot) removeTempDir(tmpRoot);
  }
});
