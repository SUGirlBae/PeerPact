// Shared opaque-box E2E test harness for PeerPact.
// Spawns real peerpact-node / peerpact-relay binaries, Node scripts, and PeerUI HTTP proxy
// over ephemeral loopback TCP ports with isolated temp directories and deterministic cleanup.

import { spawn } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import vm from 'node:vm';

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
export const TESTS_E2E_DIR = path.resolve(THIS_DIR, '..');
export const REPO_ROOT = path.resolve(TESTS_E2E_DIR, '..');
export const PLUGIN_ROOT = path.join(REPO_ROOT, 'plugin');
export const PEER_UI_DIR = path.join(PLUGIN_ROOT, 'sidecars', 'peer_ui');

/** Exact 52 canonical MCP tool names in SPEC_NAMES order (crates/peerpact-node/src/mcp.rs). */
export const CANONICAL_52_TOOLS = Object.freeze([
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
  'peerpact_probe',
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
  'peerpact_artifact_transfer',
]);

/** Backward-compatible alias for callers not yet renamed to CANONICAL_52_TOOLS. */
export const CANONICAL_51_TOOLS = CANONICAL_52_TOOLS;

/** Programmatically assembled ToS patterns matching tos_guard.rs without embedding forbidden literals. */
export const FORBIDDEN_TOS_MATCHERS = Object.freeze([
  { name: 'oauth2-google-host', regex: new RegExp(['oauth2', 'google', 'com'].join('\\.')) },
  { name: 'accounts-oauth2-path', regex: new RegExp(`${['accounts', 'google', 'com'].join('\\.')}/o/${'oauth2'}`) },
  { name: 'genlang-host', regex: new RegExp(['generativelanguage', 'googleapis', 'com'].join('\\.')) },
  { name: 'api-key-shape', regex: new RegExp(`${['AI', 'za'].join('')}[0-9A-Za-z_-]{35}`) },
  { name: 'oauth-token-shape', regex: new RegExp(`${['ya', '29'].join('')}\\.`) },
  { name: 'v1beta-path', regex: new RegExp(`${'/v1'}${'beta'}/${'models'}`) },
  { name: 'v1-path', regex: new RegExp(`${'/v1/'}${'models'}`) },
  { name: 'env-key-1', regex: new RegExp(['GEMINI', 'API', 'KEY'].join('_')) },
  { name: 'env-key-2', regex: new RegExp(['GOOGLE', 'APPLICATION', 'CREDENTIALS'].join('_')) },
]);

const trackedChildren = new Set();
const trackedTempDirs = new Set();
let trapsRegistered = false;

function registerCleanupTraps() {
  if (trapsRegistered) return;
  trapsRegistered = true;

  const syncEmergencyCleanup = () => {
    for (const child of trackedChildren) {
      try {
        if (child && child.exitCode === null && child.signalCode === null) {
          child.kill('SIGKILL');
        }
      } catch {
        // Ignore already-exited processes.
      }
    }
    trackedChildren.clear();

    const waitArray = typeof SharedArrayBuffer === 'function'
      ? new Int32Array(new SharedArrayBuffer(4))
      : null;

    for (const dir of trackedTempDirs) {
      for (let attempt = 0; attempt < 15; attempt += 1) {
        try {
          rmSync(dir, { recursive: true, force: true });
          break;
        } catch (err) {
          const code = err && typeof err === 'object' ? err.code : '';
          if ((code === 'ENOTEMPTY' || code === 'EBUSY' || code === 'EPERM') && attempt < 14 && waitArray) {
            Atomics.wait(waitArray, 0, 0, 20);
            continue;
          }
          break;
        }
      }
    }
    trackedTempDirs.clear();
  };

  process.once('exit', syncEmergencyCleanup);
  process.once('SIGINT', () => {
    syncEmergencyCleanup();
    process.exit(130);
  });
  process.once('SIGTERM', () => {
    syncEmergencyCleanup();
    process.exit(143);
  });
}

export function sleep(ms) {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    if (typeof timer.unref === 'function') timer.unref();
  });
}

export async function waitFor(fn, { timeoutMs = 15_000, intervalMs = 50, message = 'waitFor timed out' } = {}) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const value = await fn();
      if (value) return value;
    } catch (err) {
      lastErr = err;
    }
    await sleep(intervalMs);
  }
  const suffix = lastErr ? `: ${lastErr instanceof Error ? lastErr.message : String(lastErr)}` : '';
  throw new Error(`${message} (after ${timeoutMs}ms)${suffix}`);
}

/**
 * Resolve a PeerPact binary (`peerpact-node` or `peerpact-relay`) deterministically.
 * Order: PEERPACT_E2E_{NODE,RELAY}_BIN -> target/{debug,release}/ -> ~/.local/bin/ -> PATH.
 */
export function resolveBinary(name) {
  const isNode = name === 'peerpact-node';
  const envKey = isNode ? 'PEERPACT_E2E_NODE_BIN' : 'PEERPACT_E2E_RELAY_BIN';
  const envOverride = process.env[envKey]?.trim();
  if (envOverride) {
    if (!existsSync(envOverride)) {
      throw new Error(`${envKey} points to missing binary: ${envOverride}`);
    }
    return envOverride;
  }

  const exe = process.platform === 'win32' ? `${name}.exe` : name;
  const debugBin = path.join(REPO_ROOT, 'target', 'debug', exe);
  const releaseBin = path.join(REPO_ROOT, 'target', 'release', exe);
  const hasDebug = existsSync(debugBin);
  const hasRelease = existsSync(releaseBin);

  if (hasDebug && hasRelease) {
    const dMtime = statSync(debugBin).mtimeMs;
    const rMtime = statSync(releaseBin).mtimeMs;
    return rMtime > dMtime ? releaseBin : debugBin;
  }
  if (hasDebug) return debugBin;
  if (hasRelease) return releaseBin;

  const currentHomeBin = path.join(os.homedir(), '.local', 'bin', exe);
  if (existsSync(currentHomeBin)) return currentHomeBin;
  const localBin = path.join('/home/antigravity/.local/bin', exe);
  if (existsSync(localBin)) return localBin;

  const pathDirs = (process.env.PATH || '').split(path.delimiter).filter(Boolean);
  for (const dir of pathDirs) {
    const candidate = path.join(dir, exe);
    if (existsSync(candidate)) return candidate;
  }

  throw new Error(`Unable to locate ${name} binary (checked ${envKey}, target/{debug,release}, ~/.local/bin, /home/antigravity/.local/bin, PATH)`);
}

export function resolveNodeBinary() {
  return resolveBinary('peerpact-node');
}

export function resolveRelayBinary() {
  return resolveBinary('peerpact-relay');
}

// Never reissue an automatically allocated port within this test process.
// A closed reservation is not yet a child listener, so tracking allocations
// also prevents concurrent fixtures from selecting a port during that gap.
const allocatedFixturePorts = new Set();

/** Allocate a single free ephemeral TCP port on 127.0.0.1. */
export async function allocatePort() {
  const [port] = await allocatePorts(1);
  return port;
}

/** Allocate N distinct free ephemeral TCP ports simultaneously. */
export async function allocatePorts(count) {
  const servers = [];
  const ports = [];
  try {
    for (let attempts = 0; ports.length < count; attempts += 1) {
      if (attempts >= count + 256) throw new Error('Could not allocate distinct fixture ports');
      const srv = net.createServer();
      srv.unref();
      await new Promise((resolve, reject) => {
        srv.once('error', reject);
        srv.listen(0, '127.0.0.1', resolve);
      });
      servers.push(srv);
      const addr = srv.address();
      const port = typeof addr === 'object' && addr !== null ? addr.port : 0;
      if (port === 0 || allocatedFixturePorts.has(port)) continue;
      allocatedFixturePorts.add(port);
      ports.push(port);
    }
    return ports;
  } finally {
    await Promise.all(
      servers.map((srv) => new Promise((resolve) => srv.close(() => resolve()))),
    );
  }
}

// Serialize allocation through child readiness: the kernel cannot keep a
// reservation open while a separate node/relay process binds that same port.
let fixtureStartupTail = Promise.resolve();
function serializeFixtureStartup(start) {
  const result = fixtureStartupTail.then(start);
  fixtureStartupTail = result.catch(() => {});
  return result;
}

export function createTempDir(prefix = 'peerpact-e2e-') {
  registerCleanupTraps();
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  trackedTempDirs.add(dir);
  return dir;
}

export function removeTempDir(dir) {
  if (!dir) return;
  trackedTempDirs.delete(dir);
  const waitArray = typeof SharedArrayBuffer === 'function'
    ? new Int32Array(new SharedArrayBuffer(4))
    : null;
  for (let attempt = 0; attempt < 15; attempt += 1) {
    try {
      rmSync(dir, { recursive: true, force: true });
      return;
    } catch (err) {
      const code = err && typeof err === 'object' ? err.code : '';
      if ((code === 'ENOTEMPTY' || code === 'EBUSY' || code === 'EPERM') && attempt < 14) {
        if (waitArray) Atomics.wait(waitArray, 0, 0, 20);
        continue;
      }
      throw err;
    }
  }
}

export function buildIsolatedEnv(baseDir, extraEnv = {}) {
  const homeDir = path.join(baseDir, 'home');
  const xdgConfig = path.join(baseDir, 'xdg-config');
  const xdgData = path.join(baseDir, 'xdg-data');
  mkdirSync(homeDir, { recursive: true });
  mkdirSync(xdgConfig, { recursive: true });
  mkdirSync(xdgData, { recursive: true });

  const env = { ...process.env };
  // Scrub ALL ambient PEERPACT_* and ANTIGRAVITY_* vars from host environment so tests are hermetically isolated.
  for (const key of Object.keys(env)) {
    const upper = key.toUpperCase();
    if (upper.startsWith('PEERPACT_') || upper.startsWith('ANTIGRAVITY_')) {
      delete env[key];
    }
  }

  Object.assign(env, {
    HOME: homeDir,
    USERPROFILE: homeDir,
    XDG_CONFIG_HOME: xdgConfig,
    XDG_DATA_HOME: xdgData,
    PEERPACT_HOOK_STATE_DIR: path.join(baseDir, 'hook-state'),
  });

  for (const [k, v] of Object.entries(extraEnv || {})) {
    if (v === undefined || v === null) delete env[k];
    else env[k] = String(v);
  }
  return env;
}

function spawnTrackedCommand(bin, args, opts = {}) {
  registerCleanupTraps();
  const timeoutMs = opts.timeoutMs ?? 15_000;
  return new Promise((resolve, reject) => {
    let settled = false;
    let timedOut = false;
    let sigkillTimer = null;
    let forceResolveTimer = null;

    const child = spawn(bin, args, {
      env: opts.env,
      cwd: opts.cwd || REPO_ROOT,
      stdio: ['ignore', 'pipe', 'pipe'],
      shell: false,
      windowsHide: true,
    });
    trackedChildren.add(child);

    let stdout = '';
    let stderr = '';
    child.stdout?.setEncoding('utf8');
    child.stderr?.setEncoding('utf8');
    child.stdout?.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr?.on('data', (chunk) => {
      stderr += chunk;
    });

    const clearTimers = () => {
      clearTimeout(timeoutTimer);
      if (sigkillTimer) clearTimeout(sigkillTimer);
      if (forceResolveTimer) clearTimeout(forceResolveTimer);
    };

    const finish = (err, result) => {
      if (settled) return;
      settled = true;
      clearTimers();
      trackedChildren.delete(child);
      if (err) reject(err);
      else resolve(result);
    };

    const timeoutTimer = setTimeout(() => {
      timedOut = true;
      try {
        if (child.exitCode === null && child.signalCode === null) {
          child.kill('SIGTERM');
        }
      } catch {
        // Ignore.
      }
      sigkillTimer = setTimeout(() => {
        try {
          if (child.exitCode === null && child.signalCode === null) {
            child.kill('SIGKILL');
          }
        } catch {
          // Ignore.
        }
        forceResolveTimer = setTimeout(() => {
          finish(null, {
            code: -1,
            stdout,
            stderr: stderr || `Command timed out after ${timeoutMs}ms: ${bin}`,
            timedOut: true,
          });
        }, 250);
        forceResolveTimer.unref?.();
      }, 250);
      sigkillTimer.unref?.();
    }, timeoutMs);
    timeoutTimer.unref?.();

    child.on('error', (err) => {
      finish(opts.rejectOnError ? err : null, {
        code: -1,
        stdout,
        stderr: `${stderr}${err.message}`,
        timedOut,
      });
    });

    child.on('close', (code) => {
      finish(null, {
        code: typeof code === 'number' ? code : -1,
        stdout,
        stderr: timedOut && !stderr ? `Command timed out after ${timeoutMs}ms: ${bin}` : stderr,
        timedOut,
      });
    });
  });
}

export async function initGitRepo(wsDir, files = {}) {
  mkdirSync(wsDir, { recursive: true });
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(wsDir, rel);
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, content, 'utf8');
  }
  const runGit = async (args) => {
    const res = await spawnTrackedCommand('git', args, {
      cwd: wsDir,
      env: process.env,
      timeoutMs: 15_000,
      rejectOnError: true,
    });
    if (res.code !== 0) {
      throw new Error(`git ${args.join(' ')} failed (${res.code}): ${res.stderr || res.stdout}`);
    }
    return res;
  };
  await runGit(['init']);
  await runGit(['config', 'user.name', 'PeerPact E2E']);
  await runGit(['config', 'user.email', 'e2e@peerpact.local']);
  if (Object.keys(files).length > 0) {
    await runGit(['add', '.']);
    await runGit(['commit', '-m', 'init']);
  }
}

export async function stopChildProcess(child, timeoutMs = 2_000) {
  if (!child) return;
  trackedChildren.delete(child);
  const closeStreams = () => {
    try { child.stdin?.destroy(); } catch { /* Ignore. */ }
    try { child.stdout?.destroy(); } catch { /* Ignore. */ }
    try { child.stderr?.destroy(); } catch { /* Ignore. */ }
  };
  if (child.exitCode !== null || child.signalCode !== null) {
    closeStreams();
    return;
  }

  await new Promise((resolve) => {
    let settled = false;
    let timer = null;
    let killTimer = null;
    const done = () => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (killTimer) clearTimeout(killTimer);
      closeStreams();
      resolve();
    };
    child.once('close', done);

    try {
      child.kill('SIGTERM');
    } catch {
      done();
      return;
    }

    timer = setTimeout(() => {
      try {
        if (child.exitCode === null && child.signalCode === null) {
          child.kill('SIGKILL');
        }
      } catch {
        // Ignore.
      }
      killTimer = setTimeout(done, 250);
      killTimer.unref?.();
    }, timeoutMs);
    timer.unref?.();
  });
}

/**
 * Low-level loopback HTTP request via node:http so custom Host/Origin/Authorization headers work genuinely.
 */
export function rawHttp(baseUrlOrParts, method, urlPath, { body, headers = {}, timeoutMs = 10_000 } = {}) {
  let host;
  let port;
  if (typeof baseUrlOrParts === 'string') {
    const parsed = new URL(baseUrlOrParts);
    host = parsed.hostname;
    port = Number(parsed.port || (parsed.protocol === 'https:' ? 443 : 80));
  } else {
    host = baseUrlOrParts.host || '127.0.0.1';
    port = baseUrlOrParts.port;
  }

  const reqHeaders = {};
  for (const [k, v] of Object.entries(headers)) {
    if (v !== undefined && v !== null) reqHeaders[k] = String(v);
  }

  let payload = null;
  if (body !== undefined) {
    payload = typeof body === 'string' ? body : JSON.stringify(body);
    const hasCt = Object.keys(reqHeaders).some((k) => k.toLowerCase() === 'content-type');
    if (!hasCt) reqHeaders['content-type'] = 'application/json';
    reqHeaders['content-length'] = String(Buffer.byteLength(payload, 'utf8'));
  }

  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (fn, val) => {
      if (settled) return;
      settled = true;
      fn(val);
    };

    const req = http.request(
      {
        host,
        port,
        method: method.toUpperCase(),
        path: urlPath,
        headers: reqHeaders,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('error', (err) => finish(reject, err));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = text.trim() ? JSON.parse(text) : null;
          } catch {
            json = null;
          }
          finish(resolve, {
            status: res.statusCode ?? 0,
            headers: res.headers,
            text,
            json,
          });
        });
      },
    );

    req.setTimeout(timeoutMs, () => {
      req.destroy();
      finish(reject, new Error(`HTTP ${method} ${urlPath} timed out after ${timeoutMs}ms`));
    });
    req.on('error', (err) => finish(reject, err));
    if (payload !== null) req.write(payload);
    req.end();
  });
}

export async function httpJson(target, method, urlPath, opts = {}) {
  const baseUrl = typeof target === 'string' ? target : target.baseUrl;
  const token = opts.token !== undefined
    ? opts.token
    : (typeof target === 'object' && target !== null ? target.token : undefined);

  const headers = {
    accept: 'application/json',
    ...(opts.headers || {}),
  };
  const hasAuthHeader = Object.keys(headers).some((k) => k.toLowerCase() === 'authorization');
  if (!opts.omitAuth && !hasAuthHeader && typeof token === 'string' && token.length > 0) {
    headers.authorization = `Bearer ${token}`;
  }
  const hasHostHeader = Object.keys(headers).some((k) => k.toLowerCase() === 'host');
  if (!hasHostHeader) {
    const parsed = new URL(baseUrl);
    headers.host = parsed.host;
  }

  return rawHttp(baseUrl, method, urlPath, {
    body: opts.body,
    headers,
    timeoutMs: opts.timeoutMs,
  });
}

export async function mcpRpc(node, method, params = {}, id = 1, opts = {}) {
  const payload = { jsonrpc: '2.0', method, ...(params !== undefined ? { params } : {}) };
  if (id !== undefined && id !== null) payload.id = id;
  const res = await httpJson(node, 'POST', '/mcp', { ...opts, body: payload });
  let parsedContent = null;
  const text = res.json?.result?.content?.[0]?.text;
  if (typeof text === 'string') {
    try {
      parsedContent = JSON.parse(text);
    } catch {
      parsedContent = null;
    }
  }
  return { ...res, parsedContent };
}

export async function toolCallRaw(node, toolName, args = {}, opts = {}) {
  return httpJson(node, 'POST', `/v1/tools/${encodeURIComponent(toolName)}`, {
    ...opts,
    body: args,
  });
}

export async function toolCall(node, toolName, args = {}, opts = {}) {
  const res = await toolCallRaw(node, toolName, args, opts);
  if (res.status !== 200) {
    throw new Error(`POST /v1/tools/${toolName} returned HTTP ${res.status}: ${res.text}`);
  }
  if (!res.json || typeof res.json !== 'object') {
    throw new Error(`POST /v1/tools/${toolName} returned non-JSON: ${res.text}`);
  }
  if (opts.requireOk && !res.json.ok) {
    throw new Error(`Tool ${toolName} returned ok=false: ${res.text}`);
  }
  return res.json;
}

export async function runCli(args, opts = {}) {
  registerCleanupTraps();
  const bin = resolveNodeBinary();
  const fullArgs = [];
  if (opts.dataDir) fullArgs.push('--data-dir', opts.dataDir);
  if (opts.mcpPort) fullArgs.push('--mcp-port', String(opts.mcpPort));
  if (opts.peerPort) fullArgs.push('--peer-port', String(opts.peerPort));
  if (opts.metricsPort) fullArgs.push('--metrics-port', String(opts.metricsPort));
  if (opts.json !== false) fullArgs.push('--json');
  fullArgs.push(...args);

  let selfTempDir = null;
  let env = opts.env;
  if (!env) {
    const baseDir = opts.tempDir || (selfTempDir = createTempDir('peerpact-cli-'));
    env = buildIsolatedEnv(baseDir);
  }
  try {
    const res = await spawnTrackedCommand(bin, fullArgs, {
      env,
      cwd: opts.cwd || REPO_ROOT,
      timeoutMs: opts.timeoutMs ?? 15_000,
    });
    let json = null;
    try {
      json = res.stdout.trim() ? JSON.parse(res.stdout) : null;
    } catch {
      json = null;
    }
    return {
      code: res.code,
      stdout: res.stdout,
      stderr: res.stderr,
      json,
    };
  } finally {
    if (selfTempDir) removeTempDir(selfTempDir);
  }
}

export function startRelay(opts = {}) {
  return serializeFixtureStartup(() => startRelayUnlocked(opts));
}

async function startRelayUnlocked(opts) {
  registerCleanupTraps();
  const ownsTempDir = !opts.tempDir;
  const tempDir = opts.tempDir || createTempDir('peerpact-relay-');
  const port = opts.port || await allocatePort();
  const relayBin = resolveRelayBinary();
  const token = opts.token;
  const env = buildIsolatedEnv(tempDir, {
    ...(token ? { PEERPACT_RELAY_TOKEN: token } : {}),
    ...(opts.env || {}),
  });

  const child = spawn(relayBin, ['--port', String(port)], {
    env,
    cwd: tempDir,
    stdio: ['ignore', 'pipe', 'pipe'],
    shell: false,
    windowsHide: true,
  });
  trackedChildren.add(child);

  const logs = [];
  child.stdout?.on('data', (c) => logs.push(String(c)));
  child.stderr?.on('data', (c) => logs.push(String(c)));

  const url = `http://127.0.0.1:${port}`;
  try {
    await waitFor(async () => {
      if (child.exitCode !== null) {
        throw new Error(`peerpact-relay exited early (${child.exitCode}): ${logs.join('')}`);
      }
      const res = await rawHttp(url, 'GET', '/health', { timeoutMs: 1_000 });
      return res.status === 200;
    }, { timeoutMs: 15_000, intervalMs: 50, message: `peerpact-relay health check on ${url}` });
  } catch (err) {
    await stopChildProcess(child);
    if (ownsTempDir) removeTempDir(tempDir);
    throw err;
  }

  const stop = async () => {
    await stopChildProcess(child);
    if (ownsTempDir) removeTempDir(tempDir);
  };

  return { port, url, token: token || null, tempDir, process: child, logs, stop };
}

export async function startNode(opts = {}) {
  registerCleanupTraps();
  const ownsTempDir = !opts.tempDir;
  const tempDir = opts.tempDir || createTempDir('peerpact-node-');
  const dataDir = opts.dataDir || path.join(tempDir, 'data');
  const wsDir = opts.wsDir || path.join(tempDir, 'workspace');
  mkdirSync(dataDir, { recursive: true });
  mkdirSync(wsDir, { recursive: true });

  if (opts.initGit) {
    await initGitRepo(wsDir, opts.wsFiles || { 'README.md': 'peerpact e2e\n' });
  } else if (opts.wsFiles) {
    for (const [rel, content] of Object.entries(opts.wsFiles)) {
      const full = path.join(wsDir, rel);
      mkdirSync(path.dirname(full), { recursive: true });
      writeFileSync(full, content, 'utf8');
    }
  }

  const nodeBin = resolveNodeBinary();
  const baseEnv = buildIsolatedEnv(tempDir, {
    PEERPACT_DATA_DIR: dataDir,
    PEERPACT_WORKSPACE: wsDir,
    PEERPACT_MAINTENANCE_INTERVAL_S: String(opts.maintenanceIntervalS ?? 1),
    ...(opts.relayUrl ? { PEERPACT_RELAY_URL: opts.relayUrl } : {}),
    ...(opts.relayToken ? { PEERPACT_RELAY_TOKEN: opts.relayToken } : {}),
    ...(opts.controlToken !== undefined ? { PEERPACT_CONTROL_TOKEN: opts.controlToken } : {}),
    ...(opts.env || {}),
  });

  if (opts.name && !opts.skipInit) {
    const initRes = await runCli(['init', '--name', opts.name], {
      dataDir,
      env: baseEnv,
      cwd: tempDir,
    });
    if (initRes.code !== 0) {
      if (ownsTempDir) removeTempDir(tempDir);
      throw new Error(`peerpact-node init failed: ${initRes.stderr || initRes.stdout}`);
    }
  }

  const spawnInstance = (portOverrides = {}) => serializeFixtureStartup(async () => {
    const [mcpPort, peerPort, metricsPort] = (
      portOverrides.mcpPort && portOverrides.peerPort && portOverrides.metricsPort
    )
      ? [portOverrides.mcpPort, portOverrides.peerPort, portOverrides.metricsPort]
      : await allocatePorts(3);

    const args = [
      '--data-dir', dataDir,
      '--mcp-port', String(mcpPort),
      '--peer-port', String(peerPort),
      '--metrics-port', String(metricsPort),
      'serve',
    ];
    const child = spawn(nodeBin, args, {
      env: baseEnv,
      cwd: tempDir,
      stdio: ['ignore', 'pipe', 'pipe'],
      shell: false,
      windowsHide: true,
    });
    trackedChildren.add(child);

    const logs = [];
    child.stdout?.on('data', (c) => logs.push(String(c)));
    child.stderr?.on('data', (c) => logs.push(String(c)));

    const baseUrl = `http://127.0.0.1:${mcpPort}`;
    const metricsUrl = `http://127.0.0.1:${metricsPort}`;

    try {
      await waitFor(async () => {
        if (child.exitCode !== null) {
          throw new Error(`peerpact-node exited early (${child.exitCode}): ${logs.join('')}`);
        }
        const res = await rawHttp(metricsUrl, 'GET', '/health', { timeoutMs: 1_000 });
        return res.status === 200;
      }, { timeoutMs: 15_000, intervalMs: 50, message: `peerpact-node health check on ${metricsUrl}` });

      let token = opts.controlToken;
      if (token === undefined) {
        const tokenPath = path.join(dataDir, 'control.token');
        token = await waitFor(() => {
          if (!existsSync(tokenPath)) return null;
          const val = readFileSync(tokenPath, 'utf8').trim();
          return val.length > 0 ? val : null;
        }, { timeoutMs: 10_000, intervalMs: 40, message: `control.token in ${dataDir}` });
      }

      return { child, mcpPort, peerPort, metricsPort, baseUrl, metricsUrl, token, logs };
    } catch (err) {
      await stopChildProcess(child);
      throw err;
    }
  });

  let proc;
  try {
    proc = await spawnInstance({
      mcpPort: opts.mcpPort,
      peerPort: opts.peerPort,
      metricsPort: opts.metricsPort,
    });
  } catch (err) {
    if (ownsTempDir) removeTempDir(tempDir);
    throw err;
  }

  const nodeHandle = {
    name: opts.name || 'node',
    tempDir,
    dataDir,
    wsDir,
    homeDir: path.join(tempDir, 'home'),
    env: baseEnv,
    get mcpPort() { return proc.mcpPort; },
    get peerPort() { return proc.peerPort; },
    get metricsPort() { return proc.metricsPort; },
    get baseUrl() { return proc.baseUrl; },
    get metricsUrl() { return proc.metricsUrl; },
    get token() { return proc.token; },
    get process() { return proc.child; },
    get logs() { return proc.logs; },
    deviceFp: '',
    httpJson: (method, urlPath, requestOpts) => httpJson(nodeHandle, method, urlPath, requestOpts),
    mcpRpc: (method, params, id, requestOpts) => mcpRpc(nodeHandle, method, params, id, requestOpts),
    toolCallRaw: (name, args, requestOpts) => toolCallRaw(nodeHandle, name, args, requestOpts),
    toolCall: (name, args, requestOpts) => toolCall(nodeHandle, name, args, requestOpts),
    stop: async ({ keepTempDir = false } = {}) => {
      await stopChildProcess(proc.child);
      if (ownsTempDir && !keepTempDir) removeTempDir(tempDir);
    },
    restart: async (portOverrides = {}) => {
      await stopChildProcess(proc.child);
      proc = await spawnInstance(portOverrides);
      if (opts.bindWorkspace) {
        await nodeHandle.toolCall('peerpact_channel_join', { project_id: 'default', channel: 'general' }, { requireOk: true });
        await nodeHandle.toolCall('peerpact_workspace_bind', { abs_root: wsDir }, { requireOk: true });
      }
      const st = await nodeHandle.toolCall('peerpact_status', {}, { requireOk: true });
      nodeHandle.deviceFp = st.data.device_fp;
      return nodeHandle;
    },
  };

  try {
    if (opts.bindWorkspace) {
      await nodeHandle.toolCall('peerpact_channel_join', { project_id: 'default', channel: 'general' }, { requireOk: true });
      await nodeHandle.toolCall('peerpact_workspace_bind', { abs_root: wsDir }, { requireOk: true });
    }
    const st = await nodeHandle.toolCall('peerpact_status', {}, { requireOk: true });
    nodeHandle.deviceFp = st.data.device_fp;
  } catch (err) {
    await stopChildProcess(proc.child);
    if (ownsTempDir) removeTempDir(tempDir);
    throw err;
  }

  return nodeHandle;
}

/**
 * Pair two live peerpact-node instances via signed manual peer auth cards (or relay).
 * Establishes bidirectional encrypted sessions over real TCP/relay sockets.
 */
export async function pairTwoNodes(nodeA, nodeB, opts = {}) {
  const projectId = opts.projectId ?? 'default';
  const roleA = opts.roleA ?? 'collaborator';
  const roleB = opts.roleB ?? 'collaborator';
  const mode = opts.mode ?? 'direct';

  if (mode === 'relay' && projectId !== 'default') {
    // Ensure serve_relay_client subscribes to non-default project_id right away.
    await Promise.all([
      nodeA.toolCall('peerpact_pair_create', { project_id: projectId, role: roleB }, { requireOk: true }),
      nodeB.toolCall('peerpact_pair_create', { project_id: projectId, role: roleA }, { requireOk: true }),
    ]);
  }

  const exportOptsA = {
    format: 'json',
    project_id: projectId,
    display_name: nodeA.name,
    ...(mode === 'direct' ? { endpoint: `127.0.0.1:${nodeA.peerPort}` } : {}),
    ...(opts.relayUrl ? { relay_url: opts.relayUrl } : {}),
  };
  const exportOptsB = {
    format: 'json',
    project_id: projectId,
    display_name: nodeB.name,
    ...(mode === 'direct' ? { endpoint: `127.0.0.1:${nodeB.peerPort}` } : {}),
    ...(opts.relayUrl ? { relay_url: opts.relayUrl } : {}),
  };

  const expA = await nodeA.toolCall('peerpact_auth_export', exportOptsA, { requireOk: true });
  const expB = await nodeB.toolCall('peerpact_auth_export', exportOptsB, { requireOk: true });

  const preAuditA = await nodeA.toolCall('peerpact_audit_tail', { limit: 20 }, { requireOk: true });
  const beforeHelloId = Math.max(
    0,
    ...(preAuditA.data.entries || [])
      .filter((e) => e.action === 'hello.receive' && e.target === nodeB.deviceFp)
      .map((e) => e.entry_id || 0),
  );

  await nodeB.toolCall('peerpact_auth_import', {
    content: expA.data.content,
    format: 'json',
    role: roleB,
    accept_pair: false,
  }, { requireOk: true });

  await nodeA.toolCall('peerpact_auth_import', {
    content: expB.data.content,
    format: 'json',
    role: roleA,
    accept_pair: true,
  }, { requireOk: true });

  await waitFor(async () => {
    const [peersA, peersB, auditA] = await Promise.all([
      nodeA.toolCall('peerpact_peer_list', { project_id: projectId }, { requireOk: true }),
      nodeB.toolCall('peerpact_peer_list', { project_id: projectId }, { requireOk: true }),
      nodeA.toolCall('peerpact_audit_tail', { limit: 20 }, { requireOk: true }),
    ]);
    const aHasB = peersA.data.peers.some((p) => p.fingerprint === nodeB.deviceFp && p.online === true);
    const bHasA = peersB.data.peers.some((p) => p.fingerprint === nodeA.deviceFp && p.online === true);
    const helloDone = (auditA.data.entries || []).some(
      (e) => e.action === 'hello.receive' && e.target === nodeB.deviceFp && (e.entry_id || 0) > beforeHelloId,
    );
    return aHasB && bHasA && helloDone;
  }, { timeoutMs: opts.timeoutMs ?? 15_000, intervalMs: 50, message: `pairing ${nodeA.name} <-> ${nodeB.name}` });

  return { projectId, fpA: nodeA.deviceFp, fpB: nodeB.deviceFp };
}

/** Run a plugin Node script (e.g. 'wait-event.mjs' or 'install-antigravity.mjs') with optional stdin. */
export function runHookScript(scriptRelPath, args = [], opts = {}) {
  registerCleanupTraps();
  const fullPath = path.isAbsolute(scriptRelPath)
    ? scriptRelPath
    : path.join(PLUGIN_ROOT, 'scripts', scriptRelPath);

  const timeoutMs = opts.procTimeoutMs ?? opts.timeoutMs
    ?? (path.basename(fullPath) === 'install-antigravity.mjs' ? 60_000 : 15_000);
  let selfTempDir = null;
  let env = opts.env;
  if (!env) {
    const baseDir = opts.tempDir || (selfTempDir = createTempDir('peerpact-hook-'));
    env = buildIsolatedEnv(baseDir);
  }

  return new Promise((resolve) => {
    let settled = false;
    const finish = (res) => {
      if (settled) return;
      settled = true;
      if (selfTempDir) removeTempDir(selfTempDir);
      resolve(res);
    };

    const child = spawn(process.execPath, [fullPath, ...args], {
      cwd: opts.cwd || REPO_ROOT,
      env,
      stdio: ['pipe', 'pipe', 'pipe'],
      shell: false,
      windowsHide: true,
    });
    trackedChildren.add(child);

    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (c) => { stdout += c; });
    child.stderr.on('data', (c) => { stderr += c; });

    const timer = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch {}
      trackedChildren.delete(child);
      finish({ code: -1, stdout, stderr, json: null, timedOut: true });
    }, timeoutMs);
    timer.unref?.();

    child.on('error', (err) => {
      clearTimeout(timer);
      trackedChildren.delete(child);
      finish({ code: -1, stdout, stderr: `${stderr}${err.message}`, json: null, timedOut: false });
    });

    child.on('close', (code) => {
      clearTimeout(timer);
      trackedChildren.delete(child);
      let json = null;
      try {
        json = stdout.trim() ? JSON.parse(stdout.trim()) : null;
      } catch {
        json = null;
      }
      finish({ code: typeof code === 'number' ? code : -1, stdout, stderr, json, timedOut: false });
    });

    child.stdin.on('error', () => {
      // Ignore EPIPE if child enforces an input cap and exits early.
    });
    if (opts.stdin !== undefined) {
      const text = typeof opts.stdin === 'string' ? opts.stdin : JSON.stringify(opts.stdin);
      child.stdin.write(text);
    }
    child.stdin.end();
  });
}

/** Run mcp-stdio-bridge.mjs subprocess over real stdin/stdout JSON-RPC lines. */
export async function runStdioBridge(requests, opts = {}) {
  const bridgePath = path.join(PLUGIN_ROOT, 'scripts', 'mcp-stdio-bridge.mjs');
  const args = [];
  if (opts.url) args.push('--url', opts.url);
  if (opts.timeoutMs) args.push('--timeout-ms', String(opts.timeoutMs));

  let selfTempDir = null;
  const baseDir = opts.tempDir || (selfTempDir = createTempDir('peerpact-bridge-'));
  const env = buildIsolatedEnv(baseDir, {
    ...(opts.token !== undefined ? { PEERPACT_CONTROL_TOKEN: opts.token } : {}),
    ...(opts.dataDir ? { PEERPACT_DATA_DIR: opts.dataDir } : {}),
    ...(opts.env || {}),
  });

  try {
    const stdinText = requests
      .map((item) => (typeof item === 'string' ? item : JSON.stringify(item)))
      .join('\n') + '\n';

    const res = await runHookScript(bridgePath, args, {
      stdin: stdinText,
      env,
      timeoutMs: opts.procTimeoutMs ?? 15_000,
    });
    const responses = res.stdout
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => JSON.parse(line));

    return { ...res, responses };
  } finally {
    if (selfTempDir) removeTempDir(selfTempDir);
  }
}

/** Create an executable Node shim command in a temp bin directory for coldstart-daemon tests. */
export function createMockAdapterBin(binDir, name) {
  mkdirSync(binDir, { recursive: true });
  const logPath = path.join(binDir, `${name}.calls.jsonl`);
  const scriptPath = path.join(binDir, process.platform === 'win32' ? `${name}.cmd` : name);
  const mjsPath = process.platform === 'win32' ? path.join(binDir, `${name}.mjs`) : scriptPath;
  const content = [
    ...(process.platform === 'win32' ? [] : [`#!${process.execPath}`]),
    "import { appendFileSync } from 'node:fs';",
    `appendFileSync(${JSON.stringify(logPath)}, JSON.stringify({ argv: process.argv.slice(2), ts: Date.now() }) + '\\n', 'utf8');`,
    '',
  ].join('\n');
  writeFileSync(mjsPath, content, 'utf8');
  if (process.platform === 'win32') {
    writeFileSync(scriptPath, `@echo off\r\n"${process.execPath}" "${mjsPath}" %*\r\n`, 'utf8');
  } else {
    chmodSync(scriptPath, 0o755);
  }
  return { scriptPath, logPath, mjsPath };
}

/**
 * Host the REAL PeerUI handler + node_client over an ephemeral 127.0.0.1 HTTP server.
 */
export async function startPeerUiHttpServer(nodeOrOpts = {}) {
  const { createNodeClient } = await import(pathToFileURL(path.join(PEER_UI_DIR, 'lib', 'node_client.mjs')).href);
  const { createPeerUiHandler } = await import(pathToFileURL(path.join(PEER_UI_DIR, 'lib', 'handler.mjs')).href);

  const opts = nodeOrOpts && typeof nodeOrOpts === 'object' ? nodeOrOpts : {};
  const trimStr = (val) => (typeof val === 'string' ? val.trim() : '');
  const trimmedDataDir = trimStr(opts.dataDir);
  const trimmedHomeDir = trimStr(opts.homeDir);
  const envInput = opts.env && typeof opts.env === 'object' ? opts.env : {};
  const hasTokenSource = opts.token !== undefined
    || trimmedDataDir.length > 0
    || trimmedHomeDir.length > 0
    || trimStr(envInput.PEERPACT_CONTROL_TOKEN).length > 0
    || trimStr(envInput.PEERPACT_DATA_DIR).length > 0
    || trimStr(envInput.PEERPACT_HOME).length > 0
    || trimStr(envInput.HOME).length > 0
    || trimStr(envInput.USERPROFILE).length > 0;

  const isolatedEnv = {
    ...(trimmedHomeDir ? { HOME: trimmedHomeDir, USERPROFILE: trimmedHomeDir } : {}),
    ...envInput,
  };
  if (trimmedHomeDir && !trimStr(isolatedEnv.HOME)) isolatedEnv.HOME = trimmedHomeDir;
  if (trimmedHomeDir && !trimStr(isolatedEnv.USERPROFILE)) isolatedEnv.USERPROFILE = trimmedHomeDir;

  const {
    token: rawToken,
    dataDir: _ignoredDataDir,
    homeDir: _ignoredHomeDir,
    env: _ignoredEnv,
    ...restOpts
  } = opts;
  const tokenProp = rawToken !== undefined
    ? { token: rawToken }
    : (!hasTokenSource ? { token: '' } : {});

  const clientOpts = opts.baseUrl
    ? {
        baseUrl: opts.baseUrl,
        ...tokenProp,
        ...(trimmedDataDir ? { dataDir: trimmedDataDir } : {}),
        ...(trimmedHomeDir ? { homeDir: trimmedHomeDir } : {}),
        ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
        env: isolatedEnv,
      }
    : {
        ...restOpts,
        ...tokenProp,
        ...(trimmedDataDir ? { dataDir: trimmedDataDir } : {}),
        ...(trimmedHomeDir ? { homeDir: trimmedHomeDir } : {}),
        env: isolatedEnv,
      };

  const nodeClient = createNodeClient(clientOpts);
  const handler = createPeerUiHandler({
    nodeClient,
    ...(opts.handlerEnv && typeof opts.handlerEnv === 'object' ? { env: opts.handlerEnv } : {}),
  });

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      const body = Buffer.concat(chunks).toString('utf8');
      if (req.method === 'GET' && req.url === '/preload.js') {
        res.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8' });
        res.end('window.sidecar = window.sidecar || { fetch: (u, init) => window.fetch(u, init) };\n');
        return;
      }
      try {
        const reply = await handler.dispatch({ method: req.method, url: req.url, body });
        const outBody = typeof reply.body === 'string' ? reply.body : JSON.stringify(reply.body ?? {});
        res.writeHead(reply.status, {
          'content-type': reply.contentType || 'application/json; charset=utf-8',
          ...(reply.headers || {}),
        });
        res.end(outBody);
      } catch (err) {
        res.writeHead(500, { 'content-type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: false, error: 'internal_error', message: String(err) }));
      }
    });
  });

  await new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });

  const addr = server.address();
  const port = typeof addr === 'object' && addr !== null ? addr.port : 0;
  const baseUrl = `http://127.0.0.1:${port}`;

  return {
    port,
    baseUrl,
    handler,
    nodeClient,
    close: () => new Promise((resolve) => {
      server.closeAllConnections?.();
      server.close(() => resolve());
    }),
  };
}

// ---------------------------------------------------------------------------
// Minimal standards-faithful DOM + SVG harness for evaluating real PeerUI JS
// ---------------------------------------------------------------------------

function toKebab(prop) {
  return String(prop).replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`);
}

function toCamel(attr) {
  return String(attr).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
}

function parseAttributes(rawAttrs) {
  const attrs = {};
  const re = /([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(rawAttrs)) !== null) {
    const key = m[1];
    if (!key) continue;
    const val = m[2] ?? m[3] ?? m[4] ?? '';
    attrs[key] = val
      .replaceAll('&amp;', '&')
      .replaceAll('&lt;', '<')
      .replaceAll('&gt;', '>')
      .replaceAll('&quot;', '"');
  }
  return attrs;
}

class HarnessEvent {
  constructor(type, init = {}) {
    this.type = type;
    this.bubbles = init.bubbles ?? true;
    this.cancelable = init.cancelable ?? true;
    this.defaultPrevented = false;
    this.propagationStopped = false;
    this.immediatePropagationStopped = false;
    this.target = null;
    this.currentTarget = null;
    Object.assign(this, init);
  }
  preventDefault() {
    this.defaultPrevented = true;
  }
  stopPropagation() {
    this.propagationStopped = true;
  }
  stopImmediatePropagation() {
    this.propagationStopped = true;
    this.immediatePropagationStopped = true;
  }
}

class HarnessNode {
  constructor(nodeType, ownerDocument) {
    this.nodeType = nodeType;
    this.ownerDocument = ownerDocument;
    this.parentNode = null;
    this.childNodes = [];
  }

  get children() {
    return this.childNodes.filter((n) => n.nodeType === 1);
  }

  get firstChild() {
    return this.childNodes[0] || null;
  }

  get lastChild() {
    return this.childNodes[this.childNodes.length - 1] || null;
  }

  appendChild(child) {
    if (!child) return child;
    if (child.nodeType === 11) {
      const items = [...child.childNodes];
      child.childNodes = [];
      for (const item of items) this.appendChild(item);
      return child;
    }
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }

  insertBefore(newNode, refNode) {
    if (!refNode) return this.appendChild(newNode);
    if (newNode.nodeType === 11) {
      const items = [...newNode.childNodes];
      newNode.childNodes = [];
      for (const item of items) this.insertBefore(item, refNode);
      return newNode;
    }
    if (newNode.parentNode) newNode.parentNode.removeChild(newNode);
    const idx = this.childNodes.indexOf(refNode);
    if (idx === -1) return this.appendChild(newNode);
    newNode.parentNode = this;
    this.childNodes.splice(idx, 0, newNode);
    return newNode;
  }

  removeChild(child) {
    const idx = this.childNodes.indexOf(child);
    if (idx !== -1) {
      this.childNodes.splice(idx, 1);
      child.parentNode = null;
    }
    return child;
  }

  remove() {
    if (this.parentNode) this.parentNode.removeChild(this);
  }

  replaceChildren(...nodes) {
    for (const c of [...this.childNodes]) c.parentNode = null;
    this.childNodes = [];
    for (const n of nodes) {
      if (typeof n === 'string') {
        this.appendChild(this.ownerDocument.createTextNode(n));
      } else if (n) {
        this.appendChild(n);
      }
    }
  }

  _coerceNode(n) {
    if (typeof n === 'string' || typeof n === 'number') {
      return this.ownerDocument.createTextNode(String(n));
    }
    return n;
  }

  append(...nodes) {
    for (const n of nodes) {
      const node = this._coerceNode(n);
      if (node) this.appendChild(node);
    }
  }

  prepend(...nodes) {
    const ref = this.childNodes[0] || null;
    for (const n of nodes) {
      const node = this._coerceNode(n);
      if (node) this.insertBefore(node, ref);
    }
  }

  replaceChild(newChild, oldChild) {
    const idx = this.childNodes.indexOf(oldChild);
    if (idx === -1) return oldChild;
    const ref = this.childNodes[idx + 1] || null;
    this.removeChild(oldChild);
    this.insertBefore(newChild, ref);
    return oldChild;
  }

  replaceWith(...nodes) {
    const parent = this.parentNode;
    if (!parent) return;
    const ref = parent.childNodes[parent.childNodes.indexOf(this) + 1] || null;
    parent.removeChild(this);
    for (const n of nodes) {
      const node = parent._coerceNode(n);
      if (node) parent.insertBefore(node, ref);
    }
  }
}

class HarnessText extends HarnessNode {
  constructor(text, ownerDocument) {
    super(3, ownerDocument);
    this.nodeValue = String(text ?? '');
  }
  get textContent() {
    return this.nodeValue;
  }
  set textContent(val) {
    this.nodeValue = String(val ?? '');
  }
}

class HarnessFragment extends HarnessNode {
  constructor(ownerDocument) {
    super(11, ownerDocument);
  }
}

function matchesSingleSelector(el, selector) {
  if (!el || el.nodeType !== 1) return false;
  let rest = selector.trim();
  if (!rest) return false;
  if (rest === '*') return true;

  // Parse tag at start if present.
  const tagMatch = rest.match(/^([a-zA-Z0-9_-]+)/);
  if (tagMatch) {
    if (el.tagName.toLowerCase() !== tagMatch[1].toLowerCase()) return false;
    rest = rest.slice(tagMatch[1].length);
  }

  while (rest.length > 0) {
    if (rest[0] === '#') {
      const m = rest.match(/^#([a-zA-Z0-9_-]+)/);
      if (!m) return false;
      if (el.id !== m[1]) return false;
      rest = rest.slice(m[0].length);
    } else if (rest[0] === '.') {
      const m = rest.match(/^\.([a-zA-Z0-9_-]+)/);
      if (!m) return false;
      if (!el.classList.contains(m[1])) return false;
      rest = rest.slice(m[0].length);
    } else if (rest[0] === '[') {
      const m = rest.match(/^\[([a-zA-Z0-9_:-]+)(?:([*^$~]?=)(?:"([^"]*)"|'([^']*)'|([^\]]*)))?\]/);
      if (!m) return false;
      const attrName = m[1];
      const op = m[2];
      const expected = m[3] ?? m[4] ?? m[5];
      if (!el.hasAttribute(attrName)) return false;
      if (op !== undefined && expected !== undefined) {
        const actual = el.getAttribute(attrName) ?? '';
        if (op === '=' && actual !== expected) return false;
        if (op === '*=' && !actual.includes(expected)) return false;
        if (op === '^=' && !actual.startsWith(expected)) return false;
        if (op === '$=' && !actual.endsWith(expected)) return false;
        if (op === '~=' && !actual.split(/\s+/).includes(expected)) return false;
      }
      rest = rest.slice(m[0].length);
    } else {
      return false;
    }
  }
  return true;
}

function matchesSelectorList(el, selectorList) {
  for (const part of selectorList.split(',')) {
    const chain = part.trim().split(/\s+/).filter(Boolean);
    if (chain.length === 0) continue;
    if (!matchesSingleSelector(el, chain[chain.length - 1])) continue;
    let cur = el.parentNode;
    let idx = chain.length - 2;
    while (idx >= 0 && cur && cur.nodeType === 1) {
      if (matchesSingleSelector(cur, chain[idx])) idx -= 1;
      cur = cur.parentNode;
    }
    if (idx < 0) return true;
  }
  return false;
}

class HarnessElement extends HarnessNode {
  constructor(tagName, ownerDocument, namespaceURI = 'http://www.w3.org/1999/xhtml') {
    super(1, ownerDocument);
    this.namespaceURI = namespaceURI;
    this.tagName = namespaceURI === 'http://www.w3.org/2000/svg'
      ? tagName
      : tagName.toUpperCase();
    this._attrs = new Map();
    this._listeners = new Map();
    this._value = '';
    this.style = { cssText: '' };

    const self = this;
    this.classList = {
      _set() {
        const raw = self._attrs.get('class') || '';
        return new Set(raw.split(/\s+/).filter(Boolean));
      },
      _save(set) {
        self._attrs.set('class', [...set].join(' '));
      },
      add(...tokens) {
        const s = this._set();
        for (const t of tokens) if (t) s.add(t);
        this._save(s);
      },
      remove(...tokens) {
        const s = this._set();
        for (const t of tokens) s.delete(t);
        this._save(s);
      },
      toggle(token, force) {
        const s = this._set();
        const next = force === undefined ? !s.has(token) : Boolean(force);
        if (next) s.add(token);
        else s.delete(token);
        this._save(s);
        return next;
      },
      contains(token) {
        return this._set().has(token);
      },
    };

    this.dataset = new Proxy({}, {
      get(_target, prop) {
        if (typeof prop !== 'string') return undefined;
        return self.getAttribute(`data-${toKebab(prop)}`) ?? undefined;
      },
      set(_target, prop, val) {
        if (typeof prop !== 'string') return false;
        self.setAttribute(`data-${toKebab(prop)}`, String(val));
        return true;
      },
      has(_target, prop) {
        return typeof prop === 'string' && self.hasAttribute(`data-${toKebab(prop)}`);
      },
    });
  }

  get id() {
    return this._attrs.get('id') || '';
  }
  set id(val) {
    this._attrs.set('id', String(val));
  }

  get className() {
    return this._attrs.get('class') || '';
  }
  set className(val) {
    this._attrs.set('class', String(val ?? ''));
  }

  get type() {
    return this._attrs.get('type') ?? '';
  }
  set type(v) {
    if (v === null || v === undefined) this._attrs.delete('type');
    else this._attrs.set('type', String(v));
  }

  get placeholder() {
    return this._attrs.get('placeholder') ?? '';
  }
  set placeholder(v) {
    if (v === null || v === undefined) this._attrs.delete('placeholder');
    else this._attrs.set('placeholder', String(v));
  }

  get disabled() {
    if (!this._attrs.has('disabled')) return false;
    return this._attrs.get('disabled') !== 'false';
  }
  set disabled(v) {
    if (v) this._attrs.set('disabled', '');
    else this._attrs.delete('disabled');
  }

  get value() {
    if (this.tagName === 'SELECT' && !this._attrs.has('value') && this._value === '') {
      const opts = this.querySelectorAll('option');
      const selected = opts.find((o) => o.hasAttribute('selected')) || opts[0];
      return selected ? (selected.getAttribute('value') ?? selected.textContent) : '';
    }
    return this._value;
  }
  set value(v) {
    const str = String(v ?? '');
    this._value = str;
    this._attrs.set('value', str);
  }

  get checked() {
    if (!this._attrs.has('checked')) return false;
    return this._attrs.get('checked') !== 'false';
  }
  set checked(v) {
    if (v) this._attrs.set('checked', '');
    else this._attrs.delete('checked');
  }

  _reflectStringAttr(name, v) {
    if (v === null || v === undefined) this._attrs.delete(name);
    else this._attrs.set(name, String(v));
  }

  get hidden() {
    if (!this._attrs.has('hidden')) return false;
    return this._attrs.get('hidden') !== 'false';
  }
  set hidden(v) {
    if (v) this._attrs.set('hidden', '');
    else this._attrs.delete('hidden');
  }

  get name() {
    return this._attrs.get('name') ?? '';
  }
  set name(v) {
    this._reflectStringAttr('name', v);
  }

  get title() {
    return this._attrs.get('title') ?? '';
  }
  set title(v) {
    this._reflectStringAttr('title', v);
  }

  get htmlFor() {
    return this._attrs.get('for') ?? '';
  }
  set htmlFor(v) {
    this._reflectStringAttr('for', v);
  }

  get role() {
    return this._attrs.get('role') ?? '';
  }
  set role(v) {
    this._reflectStringAttr('role', v);
  }

  get ariaLabel() {
    return this._attrs.get('aria-label') ?? null;
  }
  set ariaLabel(v) {
    this._reflectStringAttr('aria-label', v);
  }

  get tabIndex() {
    if (this._attrs.has('tabindex')) {
      const n = Number.parseInt(this._attrs.get('tabindex'), 10);
      if (Number.isFinite(n)) return n;
    }
    return /^(?:A|BUTTON|INPUT|SELECT|TEXTAREA)$/.test(this.tagName) ? 0 : -1;
  }
  set tabIndex(v) {
    this._attrs.set('tabindex', String(Math.trunc(Number(v)) || 0));
  }

  get min() {
    return this._attrs.get('min') ?? '';
  }
  set min(v) {
    this._reflectStringAttr('min', v);
  }

  get max() {
    return this._attrs.get('max') ?? '';
  }
  set max(v) {
    this._reflectStringAttr('max', v);
  }

  get step() {
    return this._attrs.get('step') ?? '';
  }
  set step(v) {
    this._reflectStringAttr('step', v);
  }

  get clientWidth() {
    return 800;
  }
  get clientHeight() {
    return 500;
  }
  get offsetWidth() {
    return 800;
  }
  get offsetHeight() {
    return 500;
  }

  getBoundingClientRect() {
    return {
      x: 0, y: 0, top: 0, left: 0, right: 800, bottom: 500, width: 800, height: 500,
    };
  }

  get textContent() {
    return this.childNodes.map((n) => n.textContent).join('');
  }
  set textContent(val) {
    const str = val === undefined || val === null ? '' : String(val);
    this.replaceChildren(str ? this.ownerDocument.createTextNode(str) : null);
  }

  get innerHTML() {
    return '';
  }
  set innerHTML(_val) {
    const err = new Error('XSS_GUARD: innerHTML setter is strictly forbidden in PeerUI');
    this.ownerDocument._recordedErrors.push(err);
    throw err;
  }

  setAttribute(name, value) {
    const key = String(name);
    const val = String(value);
    this._attrs.set(key, val);
    if (key === 'value') this._value = val;
  }

  setAttributeNS(_ns, name, value) {
    this.setAttribute(name, value);
  }

  getAttribute(name) {
    const key = String(name);
    return this._attrs.has(key) ? this._attrs.get(key) : null;
  }

  getAttributeNS(_ns, name) {
    return this.getAttribute(name);
  }

  hasAttribute(name) {
    return this._attrs.has(String(name));
  }

  hasAttributeNS(_ns, name) {
    return this.hasAttribute(name);
  }

  removeAttribute(name) {
    const key = String(name);
    this._attrs.delete(key);
    if (key === 'value') this._value = '';
  }

  removeAttributeNS(_ns, name) {
    this.removeAttribute(name);
  }

  contains(other) {
    let cur = other;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode;
    }
    return false;
  }

  focus() {}
  blur() {}
  scrollIntoView() {}

  addEventListener(type, listener, options = undefined) {
    if (typeof listener !== 'function') return;
    let list = this._listeners.get(type);
    if (!list) {
      list = [];
      this._listeners.set(type, list);
    }
    const once = Boolean(options && typeof options === 'object' && options.once);
    list.push({ fn: listener, once });
  }

  removeEventListener(type, listener) {
    const list = this._listeners.get(type);
    if (!list) return;
    this._listeners.set(type, list.filter((entry) => entry.fn !== listener));
  }

  dispatchEvent(ev) {
    const eventObj = ev instanceof HarnessEvent ? ev : new HarnessEvent(String(ev?.type || 'event'), ev);
    eventObj.target = this;
    const isConnected = Boolean(this.ownerDocument?.documentElement?.contains(this));
    let cur = this;
    while (cur && !eventObj.propagationStopped) {
      this.ownerDocument._invokeListeners(cur, eventObj);
      if (!eventObj.bubbles) break;
      cur = cur.parentNode;
    }
    if (!eventObj.propagationStopped && eventObj.bubbles && isConnected && this.ownerDocument) {
      this.ownerDocument.dispatchEvent(eventObj);
    }
    return !eventObj.defaultPrevented;
  }

  click() {
    if (this.disabled) return;
    if (this.tagName === 'INPUT' && this.type === 'checkbox') {
      this.checked = !this.checked;
      this.dispatchEvent(new HarnessEvent('change'));
    }
    this.dispatchEvent(new HarnessEvent('click'));
  }

  matches(selector) {
    return matchesSelectorList(this, selector);
  }

  closest(selector) {
    let cur = this;
    while (cur && cur.nodeType === 1) {
      if (cur.matches(selector)) return cur;
      cur = cur.parentNode;
    }
    return null;
  }

  querySelectorAll(selector) {
    const hits = [];
    const walk = (node) => {
      for (const child of node.childNodes) {
        if (child.nodeType === 1) {
          if (child.matches(selector)) hits.push(child);
          walk(child);
        }
      }
    };
    walk(this);
    return hits;
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }
}

class HarnessDocument {
  constructor() {
    this._recordedErrors = [];
    this._pendingPromises = new Set();
    this._listeners = new Map();
    this._windowTarget = null;
    this.readyState = 'loading';
    this.hidden = false;
    this.documentElement = new HarnessElement('html', this);
    this.head = new HarnessElement('head', this);
    this.body = new HarnessElement('body', this);
    this.documentElement.appendChild(this.head);
    this.documentElement.appendChild(this.body);
  }

  _trackPromise(p) {
    this._pendingPromises.add(p);
    p.catch((err) => this._recordedErrors.push(err)).finally(() => {
      this._pendingPromises.delete(p);
    });
  }

  _invokeListeners(target, eventObj) {
    eventObj.currentTarget = target;
    const list = target._listeners?.get(eventObj.type);
    if (!list || list.length === 0) return;
    const snapshot = [...list];
    for (const entry of snapshot) {
      if (eventObj.immediatePropagationStopped) break;
      if (entry.once) {
        target.removeEventListener(eventObj.type, entry.fn);
      }
      try {
        const out = entry.fn.call(target, eventObj);
        if (out && typeof out.then === 'function') {
          this._trackPromise(out);
        }
      } catch (err) {
        this._recordedErrors.push(err);
      }
    }
  }

  addEventListener(type, listener, options = undefined) {
    if (typeof listener !== 'function') return;
    let list = this._listeners.get(type);
    if (!list) {
      list = [];
      this._listeners.set(type, list);
    }
    const once = Boolean(options && typeof options === 'object' && options.once);
    list.push({ fn: listener, once });
  }

  removeEventListener(type, listener) {
    const list = this._listeners.get(type);
    if (!list) return;
    this._listeners.set(type, list.filter((entry) => entry.fn !== listener));
  }

  dispatchEvent(ev) {
    const eventObj = ev instanceof HarnessEvent ? ev : new HarnessEvent(String(ev?.type || 'event'), ev);
    if (!eventObj.target) eventObj.target = this;
    this._invokeListeners(this, eventObj);
    if (!eventObj.propagationStopped && eventObj.bubbles && this._windowTarget) {
      this._windowTarget.dispatchEvent(eventObj);
    }
    return !eventObj.defaultPrevented;
  }

  createElement(tag) {
    return new HarnessElement(tag, this, 'http://www.w3.org/1999/xhtml');
  }

  createElementNS(ns, tag) {
    return new HarnessElement(tag, this, ns);
  }

  createTextNode(text) {
    return new HarnessText(text, this);
  }

  createDocumentFragment() {
    return new HarnessFragment(this);
  }

  getElementById(id) {
    const walk = (node) => {
      for (const child of node.childNodes) {
        if (child.nodeType === 1) {
          if (child.id === id) return child;
          const nested = walk(child);
          if (nested) return nested;
        }
      }
      return null;
    };
    return walk(this.documentElement);
  }

  querySelectorAll(selector) {
    return this.documentElement.querySelectorAll(selector);
  }

  querySelector(selector) {
    return this.documentElement.querySelector(selector);
  }
}

const VOID_HTML_TAGS = new Set(['meta', 'link', 'input', 'br', 'hr', 'img']);

function buildDomFromHtml(html) {
  const doc = new HarnessDocument();
  const stack = [doc.body];
  let currentContainer = doc.body;
  const scripts = [];

  const tokenRe = /<!--[\s\S]*?-->|<\/([a-zA-Z0-9-]+)\s*>|<([a-zA-Z0-9-]+)([^>]*?)\s*(\/?)>|([^<]+)/g;
  let m;
  while ((m = tokenRe.exec(html)) !== null) {
    if (m[1]) {
      const closing = m[1].toLowerCase();
      if (closing === 'head') {
        currentContainer = doc.body;
        continue;
      }
      if (closing === 'body' || closing === 'html') continue;
      if (stack.length > 1 && stack[stack.length - 1].tagName.toLowerCase() === closing) {
        stack.pop();
      }
    } else if (m[2]) {
      const tag = m[2].toLowerCase();
      const attrs = parseAttributes(m[3] || '');
      const selfClose = m[4] === '/' || VOID_HTML_TAGS.has(tag);
      if (tag === 'html' || tag === 'body') {
        currentContainer = doc.body;
        continue;
      }
      if (tag === 'head') {
        currentContainer = doc.head;
        continue;
      }
      if (tag === 'script' && attrs.src) {
        scripts.push(attrs.src);
      }
      const el = (() => {
        const SVG_NS = 'http://www.w3.org/2000/svg';
        const parentForNs = stack.length > 1 ? stack[stack.length - 1] : currentContainer;
        const parentIsSvg = parentForNs.namespaceURI === SVG_NS
          && parentForNs.tagName.toLowerCase() !== 'foreignobject';
        if (tag === 'svg' || parentIsSvg) return doc.createElementNS(SVG_NS, m[2]);
        return doc.createElement(tag);
      })();
      for (const [k, v] of Object.entries(attrs)) {
        el.setAttribute(k, v);
      }
      const parent = stack.length > 1 ? stack[stack.length - 1] : currentContainer;
      parent.appendChild(el);
      if (!selfClose) {
        stack.push(el);
      }
    } else if (m[5]) {
      const text = m[5];
      if (text.trim()) {
        const parent = stack.length > 1 ? stack[stack.length - 1] : currentContainer;
        parent.appendChild(doc.createTextNode(text));
      }
    }
  }

  return { doc, scripts };
}

/**
 * Evaluate the real PeerUI frontend HTML + JS scripts inside an isolated Node vm DOM/SVG harness
 * wired over HTTP to a live PeerUI HTTP server.
 */
export async function evalPeerUiFrontend(peerUiBaseUrl, opts = {}) {
  const htmlRes = await fetch(`${peerUiBaseUrl}/`);
  if (htmlRes.status !== 200) {
    throw new Error(`GET ${peerUiBaseUrl}/ failed with status ${htmlRes.status}`);
  }
  const htmlText = await htmlRes.text();
  const { doc, scripts } = buildDomFromHtml(htmlText);

  const timers = new Set();
  const intervals = new Set();
  let disposed = false;

  const fetchWrapper = async (urlPath, init) => {
    const resolved = new URL(urlPath, peerUiBaseUrl).toString();
    return fetch(resolved, init);
  };

  const sandbox = {
    console,
    URL,
    URLSearchParams,
    TextEncoder,
    TextDecoder,
    JSON,
    Math,
    Date,
    Array,
    Object,
    Map,
    Set,
    Promise,
    Error,
    Number,
    String,
    Boolean,
    RegExp,
    parseInt,
    parseFloat,
    isNaN,
    isFinite,
    encodeURIComponent,
    decodeURIComponent,
    document: doc,
    Event: HarnessEvent,
    CustomEvent: HarnessEvent,
    MutationObserver: class {
      observe() {}
      disconnect() {}
    },
    ResizeObserver: class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
    AbortController,
    AbortSignal,
    performance,
    queueMicrotask,
    structuredClone,
    innerWidth: 1024,
    innerHeight: 768,
    devicePixelRatio: 1,
    getComputedStyle: () => ({ color: 'rgb(247, 247, 248)' }),
    fetch: fetchWrapper,
    sidecar: {
      fetch: fetchWrapper,
    },
    setTimeout: (fn, ms = 0, ...args) => {
      if (disposed) return 0;
      const handle = setTimeout(() => {
        timers.delete(handle);
        if (disposed) return;
        try {
          const r = fn(...args);
          if (r && typeof r.then === 'function') doc._trackPromise(r);
        } catch (err) {
          doc._recordedErrors.push(err);
        }
      }, ms);
      handle.unref?.();
      timers.add(handle);
      return handle;
    },
    clearTimeout: (handle) => {
      timers.delete(handle);
      clearTimeout(handle);
    },
    setInterval: (fn, ms = 1000, ...args) => {
      if (disposed) return 0;
      const handle = setInterval(() => {
        if (disposed) return;
        try {
          const r = fn(...args);
          if (r && typeof r.then === 'function') doc._trackPromise(r);
        } catch (err) {
          doc._recordedErrors.push(err);
        }
      }, ms);
      handle.unref?.();
      intervals.add(handle);
      return handle;
    },
    clearInterval: (handle) => {
      intervals.delete(handle);
      clearInterval(handle);
    },
    requestAnimationFrame: (fn) => sandbox.setTimeout(() => fn(Date.now()), 0),
    cancelAnimationFrame: (h) => sandbox.clearTimeout(h),
  };
  const windowListeners = new Map();
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;
  sandbox.self = sandbox;
  sandbox.addEventListener = (type, listener, options = undefined) => {
    if (typeof listener !== 'function') return;
    let list = windowListeners.get(type);
    if (!list) {
      list = [];
      windowListeners.set(type, list);
    }
    const once = Boolean(options && typeof options === 'object' && options.once);
    list.push({ fn: listener, once });
  };
  sandbox.removeEventListener = (type, listener) => {
    const list = windowListeners.get(type);
    if (!list) return;
    windowListeners.set(type, list.filter((entry) => entry.fn !== listener));
  };
  sandbox.dispatchEvent = (ev) => {
    const eventObj = ev instanceof HarnessEvent ? ev : new HarnessEvent(String(ev?.type || 'event'), ev);
    if (!eventObj.target) eventObj.target = sandbox;
    eventObj.currentTarget = sandbox;
    const list = windowListeners.get(eventObj.type);
    if (list && list.length > 0) {
      for (const entry of [...list]) {
        if (eventObj.immediatePropagationStopped) break;
        if (entry.once) {
          sandbox.removeEventListener(eventObj.type, entry.fn);
        }
        try {
          const out = entry.fn.call(sandbox, eventObj);
          if (out && typeof out.then === 'function') {
            doc._trackPromise(out);
          }
        } catch (err) {
          doc._recordedErrors.push(err);
        }
      }
    }
    return !eventObj.defaultPrevented;
  };
  doc._windowTarget = sandbox;

  const ctx = vm.createContext(sandbox);

  for (const srcPath of scripts) {
    if (srcPath === '/preload.js') continue;
    const jsRes = await fetch(new URL(srcPath, peerUiBaseUrl).toString());
    if (jsRes.status !== 200) {
      throw new Error(`GET ${srcPath} returned HTTP ${jsRes.status}`);
    }
    const jsCode = await jsRes.text();
    vm.runInContext(jsCode, ctx, { filename: srcPath });
  }

  doc.readyState = 'complete';
  doc.dispatchEvent(new HarnessEvent('DOMContentLoaded', { bubbles: true, cancelable: false }));

  const flush = async (rounds = 4) => {
    for (let i = 0; i < rounds; i += 1) {
      if (doc._pendingPromises.size > 0) {
        await Promise.allSettled([...doc._pendingPromises]);
      }
      await sleep(25);
    }
  };

  await flush();

  const waitForUi = async (predicate, waitOpts = {}) => {
    return waitFor(async () => {
      await flush(1);
      return predicate();
    }, waitOpts);
  };

  const dispose = () => {
    try { sandbox.dispatchEvent(new HarnessEvent('pagehide')); } catch { /* ignore */ }
    disposed = true;
    for (const t of timers) clearTimeout(t);
    for (const i of intervals) clearInterval(i);
    timers.clear();
    intervals.clear();
    doc._listeners.clear();
    windowListeners.clear();
    const clearNodeListeners = (node) => {
      if (node._listeners) node._listeners.clear();
      for (const c of node.childNodes) clearNodeListeners(c);
    };
    clearNodeListeners(doc.documentElement);
  };

  if (opts.waitForLive !== false) {
    await waitForUi(() => {
      const lbl = doc.getElementById('live-label')?.textContent || '';
      return lbl !== '' && lbl !== 'Connecting';
    }, { timeoutMs: opts.timeoutMs ?? 8_000, intervalMs: 40, message: 'PeerUI initial live render' });
  }

  return {
    document: doc,
    window: sandbox,
    scripts,
    flush,
    waitForUi,
    getById: (id) => doc.getElementById(id),
    querySelector: (sel) => doc.querySelector(sel),
    querySelectorAll: (sel) => doc.querySelectorAll(sel),
    click: async (target) => {
      const el = typeof target === 'string' ? doc.querySelector(target) : target;
      if (!el) throw new Error(`UI element not found for click: ${target}`);
      el.click();
      await flush();
    },
    setValue: (target, value) => {
      const el = typeof target === 'string' ? doc.querySelector(target) : target;
      if (!el) throw new Error(`UI element not found for setValue: ${target}`);
      el.value = String(value ?? '');
      el.dispatchEvent(new HarnessEvent('input'));
      el.dispatchEvent(new HarnessEvent('change'));
    },
    submit: async (target) => {
      const form = typeof target === 'string' ? doc.querySelector(target) : target;
      if (!form) throw new Error(`UI form not found for submit: ${target}`);
      form.dispatchEvent(new HarnessEvent('submit'));
      await flush();
    },
    getLogic: () => sandbox.__PEER_UI_LOGIC__,
    getErrors: () => [...doc._recordedErrors],
    dispose,
  };
}

/** Split camelCase / PascalCase identifiers into space-separated tokens ("orgLayoutBtn" -> "org Layout Btn"). */
export function splitCamelTokens(s) {
  return String(s || '')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2');
}

/** Visibility check mirroring a browser: `.hidden` class, [hidden], inline display:none / visibility:hidden on any ancestor. */
export function isHarnessElementVisible(el, stopAt = null) {
  let cur = el;
  while (cur && cur.nodeType === 1) {
    if (cur.classList?.contains('hidden')) return false;
    if (cur.hasAttribute?.('hidden') && cur.getAttribute('hidden') !== 'false') return false;
    const inlineStyle = `${cur.style?.cssText || ''} ${cur.getAttribute?.('style') || ''}`.toLowerCase();
    if (/display\s*:\s*none|visibility\s*:\s*hidden/.test(inlineStyle)) return false;
    if (String(cur.style?.display || '').trim().toLowerCase() === 'none') return false;
    if (String(cur.style?.visibility || '').trim().toLowerCase() === 'hidden') return false;
    if (stopAt && cur === stopAt) break;
    cur = cur.parentNode;
  }
  return true;
}

/**
 * Locate the visible Graph-tab button that switches to the Org/Hive view.
 * Scoring (highest wins, document order breaks ties):
 *   3 = explicit dataset.view|mode|graphView|tab|subtab names org/organization/hive
 *   2 = visible label (aria-label/title/text) names org/organization/hive and is not a toolbar verb
 *   1 = only the id names org/organization/hive and neither id nor label is a toolbar verb.
 * Toolbar verbs (organize/layout/zoom/fit/reset/clear/refresh/export/...) never qualify as a view switch.
 */
export function findOrgViewToggle(root, isVisible = isHarnessElementVisible) {
  const BOUNDARY_BEFORE = '(?:^|[\\s_.:/(\\[\\-,;\'"!?|&+])';
  const BOUNDARY_AFTER = '(?=$|[\\s_.:/)\\]\\-,;\'"!?|&+])';
  const ORG_TOKEN_RE = new RegExp(`${BOUNDARY_BEFORE}(?:org|organi[sz]ation|hive)${BOUNDARY_AFTER}`, 'i');
  const TOOLBAR_VERB_RE = new RegExp(
    `${BOUNDARY_BEFORE}(?:organi[sz]e|reorgani[sz]e|layout|zoom|fit|reset|clear|refresh|export|expand|collapse|pan|center)${BOUNDARY_AFTER}`,
    'i',
  );
  let best = null;
  let bestScore = 0;
  for (const b of root.querySelectorAll('button')) {
    if (!isVisible(b, root)) continue;
    const dsMeta = splitCamelTokens(
      `${b.dataset?.view || ''} ${b.dataset?.mode || ''} ${b.dataset?.graphView || ''} ${b.dataset?.tab || ''} ${b.dataset?.subtab || ''}`,
    );
    const label = splitCamelTokens(
      `${b.getAttribute('aria-label') || ''} ${b.getAttribute('title') || ''} ${b.textContent || ''}`,
    ).trim();
    const idMeta = splitCamelTokens(b.id || '');
    let score = 0;
    if (ORG_TOKEN_RE.test(dsMeta)) {
      score = 3;
    } else if (ORG_TOKEN_RE.test(label) && !TOOLBAR_VERB_RE.test(label)) {
      score = 2;
    } else if (
      ORG_TOKEN_RE.test(idMeta)
      && !TOOLBAR_VERB_RE.test(idMeta)
      && !TOOLBAR_VERB_RE.test(label)
    ) {
      score = 1;
    }
    if (score > bestScore) {
      best = b;
      bestScore = score;
    }
  }
  return best;
}
