// Framework-independent request router for the PeerUI sidecar.
// Serves static Web UI files and proxies `/api/*` requests to `nodeClient`.

import { readFileSync, statSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const DEFAULT_ASSET_DIR = join(dirname(fileURLToPath(import.meta.url)), '..');

let updaterModule = null;
try {
  updaterModule = await import('../../../scripts/updater.mjs');
} catch {
  updaterModule = null;
}

const STATIC_ASSETS = {
  '/': { file: 'index.html', contentType: 'text/html; charset=utf-8' },
  '/index.html': { file: 'index.html', contentType: 'text/html; charset=utf-8' },
  '/hive.js': { file: 'hive.js', contentType: 'application/javascript; charset=utf-8' },
  '/app.js': { file: 'app.js', contentType: 'application/javascript; charset=utf-8' },
  '/styles.css': { file: 'styles.css', contentType: 'text/css; charset=utf-8' },
};

const SIDECAR_MODULES = Object.freeze(['main.mjs', 'lib/handler.mjs', 'lib/node_client.mjs']);
const MAX_CLIPBOARD_BYTES = 128 * 1024;

const GET_ROUTES = {
  '/api/state': (client, data, query) => client.fetchDeck(query?.project_id ?? data?.project_id),
  '/api/graph': (client, data, query) => client.fetchGraph({
    project_id: query?.project_id ?? data?.project_id,
    window_ms: query?.window_ms ?? data?.window_ms,
    limit: query?.limit ?? data?.limit,
  }),
  '/api/sync-settings': (client, data, query) => client.fetchSyncSettings(query?.project_id ?? data?.project_id),
  '/api/tunnel/status': (client) => client.tunnelStatus(),
  '/api/tunnel/tailscale-check': (client) => client.tailscaleCheck(),
  '/api/node/profile': (client) => client.getNodeProfile(),
  '/api/actions/probe-status': (client) => client.probeStatus(),
  '/api/version': (client) => client.getVersion(),
};

const ACTION_ROUTES = {
  '/api/actions/task-pause': (client, data) => client.pauseTask(data),
  '/api/actions/task-resume': (client, data) => client.resumeTask(data),
  '/api/actions/probe': (client, data) => client.probe(data),
  '/api/actions/kill-switch': (client, data) => client.setKillSwitch(data),
  '/api/actions/board-post': (client, data) => client.postBoard(data),
  '/api/actions/workflow-run': (client, data) => client.runWorkflow(data),
  '/api/actions/member-tags': (client, data) => client.updateMemberTags(data),
  '/api/actions/sync-settings': (client, data) => client.updateSyncSettings(data),
  '/api/actions/tunnel-cloudflare': (client, data) => client.tunnelEnable(data),
  '/api/actions/tunnel-tailscale': (client, data) => client.tailscaleEnable(data),
  '/api/actions/tunnel-disable': (client) => client.tunnelDisable(),
  '/api/actions/node-profile': (client, data) => client.setNodeProfile(data),
  '/api/actions/auth-export': (client, data) => client.authExport(data),
  '/api/actions/auth-import': (client, data) => client.authImport(data),
  '/api/actions/version-check': (client) => client.checkVersion(),
};

const UPDATE_APPLY_PATH = '/api/actions/update-apply';
const BROWSER_LAUNCH_PATH = '/api/actions/browser-launch';

function launchUrl(value) {
  // Validate both the authority as supplied and the parsed URL. Do not accept
  // userinfo, shorthand numeric hosts, protocol-relative URLs or tunnel hosts.
  if (typeof value !== 'string' || !/^https?:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?(?:[/?#]|$)/i.test(value)
      || /[\\\s\p{Cc}]/u.test(value)) return null;
  try {
    const parsed = new URL(value);
    if (!['localhost', '127.0.0.1'].includes(parsed.hostname) || parsed.username || parsed.password) return null;
    return parsed.href;
  } catch { return null; }
}

function validMeshSettings(data) {
  if (data.auto_mesh !== undefined && typeof data.auto_mesh !== 'boolean') return false;
  if (data.role_callsign === undefined) return data.auto_mesh !== undefined;
  if (typeof data.role_callsign !== 'string') return false;
  const match = /^@?[a-z0-9][a-z0-9_-]{0,31}(?:\(([^\p{Cc}\p{Cf}\p{Zl}\p{Zp}@()\[\]{}<>]{1,128})\))?$/u.exec(data.role_callsign);
  return Boolean(match && (match[1] === undefined || match[1].trim()));
}

// The daemon resolves these relative names against the project's bound root.
function validWorktreeRequest(data) {
  const { branch } = data;
  if (branch !== undefined && (typeof branch !== 'string' || !/^[a-zA-Z0-9_][a-zA-Z0-9_.\/-]{0,254}$/.test(branch)
      || branch.includes('..') || branch.split('/').some((part) => !part || part.startsWith('.') || part.endsWith('.') || part.endsWith('.lock')))) return false;
  return [data.path, data.worktree_path].every((value) => value === undefined || (
    typeof value === 'string' && value.length <= 4096 && !/[\p{Cc}:<>"|?*%]/u.test(value)
      && value.split(/[\\/]/).every((part) => part && part === part.trim() && !part.endsWith('.') && part.toLowerCase() !== '.git')
  ));
}

// Version checks and apply replies may carry the same coordinator snapshot.
function updateStatus(version) {
  const coordinator = version.update_coordinator ?? version;
  const pending = coordinator.pending_update ?? version.pending_update;
  const state = pending?.state ?? coordinator.state ?? version.state;
  const ready = ['readyToApply', 'ready_to_apply', 'ReadyToApply'].includes(state);
  const deferred = state === 'queuedUntilIdle' || coordinator.queued === true || version.queued === true;
  const busy = [coordinator, version].some((snapshot) =>
    ['active_tasks', 'active_leases', 'outbox_pending'].some((key) => snapshot[key] !== undefined && snapshot[key] !== 0));
  const daemon_update_pending = Boolean(pending || ready || deferred || version.daemon_update_pending || version.has_update);
  const queued = deferred || Boolean(pending && !ready) || (daemon_update_pending && busy);
  return { daemon_update_pending, queued, ready: ready && !queued };
}

function jsonReply(status, body) {
  return {
    status,
    contentType: 'application/json; charset=utf-8',
    headers: {
      'cache-control': 'no-store',
    },
    body,
  };
}

export async function copyTextToClipboard(text, options = {}) {
  if (typeof text !== 'string') throw new TypeError('text must be a string');
  const bytes = Buffer.byteLength(text, 'utf8');
  if (bytes > MAX_CLIPBOARD_BYTES) throw new RangeError('Clipboard text exceeds 128 KiB');
  if (options.clipboardCopy) {
    await options.clipboardCopy(text);
    return { bytes };
  }
  const platform = options.platform ?? process.platform;
  const candidates = platform === 'win32' ? [['clip.exe', []]]
    : platform === 'darwin' ? [['pbcopy', []]]
      : platform === 'linux' ? [['wl-copy', []], ['xclip', ['-selection', 'clipboard']], ['xsel', ['--clipboard', '--input']]] : [];
  if (!candidates.length) throw new Error(`Unsupported platform: ${platform}`);
  const spawnChild = options.spawn ?? spawn;
  let lastError;
  for (const [binary, args] of candidates) {
    try {
      await new Promise((resolve, reject) => {
        const child = spawnChild(binary, args, { shell: false, stdio: ['pipe', 'ignore', 'ignore'], windowsHide: true, timeout: 5_000 });
        let settled = false;
        const finish = (error) => { if (settled) return; settled = true; error ? reject(error) : resolve(); };
        child.once('error', finish);
        child.once('close', (code) => finish(code === 0 ? null : new Error(`${binary} exited with status ${code}`)));
        child.stdin.once('error', finish);
        child.stdin.end(text, 'utf8');
      });
      return { binary, bytes };
    } catch (error) {
      lastError = error;
      if (error?.code !== 'ENOENT' && !/exited with status/.test(error?.message ?? '')) throw error;
    }
  }
  throw lastError ?? new Error('No clipboard utility available');
}

/**
 * Create the PeerUI router.
 *
 * @param {{
 *   nodeClient: ReturnType<import('./node_client.mjs').createNodeClient>,
 *   assetDir?: string,
 *   env?: NodeJS.ProcessEnv,
 *   applyPluginUpdate?: (opts: any) => any,
 * }} options
 */
export function createPeerUiHandler(options) {
  if (!options?.nodeClient) {
    throw new Error('createPeerUiHandler requires nodeClient');
  }
  const { nodeClient } = options;
  const assetDir = options.assetDir || DEFAULT_ASSET_DIR;
  const env = options.env ?? process.env;
  const assetCache = new Map();
  let baselineUi = assetMtimes();
  const baselineSidecar = sidecarMtimes();
  let restartScheduled = false;

  function statMtime(file) {
    try { return statSync(file).mtimeMs; } catch { return null; }
  }

  function assetMtimes() {
    return new Map(Object.entries(STATIC_ASSETS).filter(([route]) => route !== '/').map(([route, spec]) => [route, statMtime(join(assetDir, spec.file))]));
  }

  function sidecarMtimes() {
    return new Map(SIDECAR_MODULES.map((relative) => [`/${relative}`, statMtime(join(assetDir, relative))]));
  }

  function changedSince(previous, current) {
    return [...current].filter(([name, mtime]) => previous.has(name) && previous.get(name) !== mtime).map(([name]) => name).sort();
  }

  function readAsset(pathname) {
    if (!Object.hasOwn(STATIC_ASSETS, pathname)) return null;
    const spec = STATIC_ASSETS[pathname];
    const file = join(assetDir, spec.file);
    const mtimeMs = statMtime(file);
    let cached = assetCache.get(pathname);
    if (!cached || cached.mtimeMs !== mtimeMs) {
      cached = { mtimeMs, text: readFileSync(file, 'utf-8') };
      assetCache.set(pathname, cached);
    }
    const text = cached.text;
    return {
      status: 200,
      contentType: spec.contentType,
      headers: { 'cache-control': 'no-cache' },
      body: text,
    };
  }

  function validateUpdatePaths(payload) {
    const paths = [payload.source_dir, payload.sourceDir, payload.target_dir, payload.targetDir];
    if (paths.some((value) => value != null && typeof value !== 'string')) {
      return jsonReply(400, { ok: false, error: { code: 'invalid_params', message: 'Update paths must be strings' } });
    }
    if (paths.some((value) => value?.trim()) && !(process.env.NODE_TEST_CONTEXT && env.PEERPACT_ALLOW_TEST_UPDATE_PATHS === '1')) {
      return jsonReply(403, { ok: false, error: { code: 'forbidden', message: 'Custom update paths are disabled' } });
    }
    return null;
  }

  async function handleUpdateApply(payload) {
    if (typeof nodeClient.hasValidToken === 'function' && !nodeClient.hasValidToken()) {
      return jsonReply(401, {
        ok: false,
        error: 'missing_control_token',
        message: 'Local PeerPact control token is missing or empty',
      });
    }

    const mode = typeof payload?.mode === 'string' && payload.mode.trim() !== ''
      ? payload.mode.trim()
      : 'incremental';
    if (mode !== 'incremental' && mode !== 'clean') {
      return jsonReply(400, {
        ok: false,
        error: { code: 'invalid_params', message: "mode must be 'incremental' or 'clean'" },
      });
    }
    if (payload?.dry_run !== undefined && typeof payload.dry_run !== 'boolean') {
      return jsonReply(400, {
        ok: false,
        error: { code: 'invalid_params', message: 'dry_run must be a boolean' },
      });
    }
    const dryRun = Boolean(payload?.dry_run);

    const invalidPaths = validateUpdatePaths(payload);
    if (invalidPaths) return invalidPaths;

    const runUpdate = options.applyPluginUpdate ?? updaterModule?.applyPluginUpdate;
    if (typeof runUpdate !== 'function') {
      return jsonReply(501, {
        ok: false,
        error: { code: 'unavailable', message: 'Plugin updater module is unavailable in this environment' },
      });
    }

    const defaultTarget = updaterModule?.defaultPluginTargetDir?.(env);
    const targetDir = (payload.target_dir ?? payload.targetDir)?.trim() || defaultTarget;
    const sourceDir = (payload.source_dir ?? payload.sourceDir)?.trim() || undefined;

    try {
      const result = await runUpdate({ mode, dryRun, targetDir, sourceDir, env });
      return jsonReply(200, { ok: true, data: result });
    } catch (error) {
      return jsonReply(400, {
        ok: false,
        error: { code: 'invalid_params', message: error?.message || 'Plugin update failed' },
      });
    }
  }

  async function handleBrowserLaunch() {
    try {
      const result = await nodeClient.createUiLaunchTicket();
      if (result?.ok === false) {
        return jsonReply(result.status >= 400 ? result.status : 502, { ok: false, error: 'browser_launch_failed' });
      }
      const data = result?.data ?? result?.body?.data;
      const url = launchUrl(data?.url ?? data?.launch_url);
      if (url) return jsonReply(200, { ok: true, data: { url } });
    } catch { /* Never include ticket material in diagnostics. */ }
    return jsonReply(502, { ok: false, error: 'browser_launch_unavailable' });
  }

  async function hotReloadCheck() {
    const ui = assetMtimes();
    const sidecar = sidecarMtimes();
    const changedAssets = changedSince(baselineUi, ui);
    const changedModules = changedSince(baselineSidecar, sidecar);
    let versionResult = null;
    try { versionResult = await nodeClient.getVersion?.(); } catch { versionResult = null; }
    const version = versionResult?.ok === false ? {} : versionResult?.data ?? versionResult?.body?.data ?? versionResult?.body ?? {};
    return {
      ui_changed: changedAssets.length > 0, sidecar_changed: changedModules.length > 0,
      changed_assets: changedAssets, changed_sidecar_modules: changedModules, ...updateStatus(version),
    };
  }

  async function handleHotReload(payload) {
    const invalidPaths = validateUpdatePaths(payload);
    if (invalidPaths) return invalidPaths;
    for (const flag of ['apply_plugin_update', 'apply_daemon_update', 'dry_run']) {
      if (payload[flag] !== undefined && typeof payload[flag] !== 'boolean') {
        return jsonReply(400, { ok: false, error: 'invalid_params' });
      }
    }
    // Only plugin sync supports a dry run; never swap the daemon on a preview.
    if (payload.apply_daemon_update && payload.dry_run) {
      return jsonReply(400, { ok: false, error: 'unsupported_daemon_dry_run' });
    }
    const check = await hotReloadCheck();
    let update = null;
    let daemonUpdate = null;
    const deferred = () => jsonReply(202, {
      ok: true, ...check, ready: false, queued: true, state: 'queuedUntilIdle', restarting: false, update,
    });
    if (payload.apply_daemon_update && check.queued) return deferred();
    if (payload.apply_daemon_update && !check.ready) {
      return jsonReply(409, { ok: false, error: 'no_ready_update', ...check });
    }
    if (payload.apply_plugin_update) {
      const result = await handleUpdateApply(payload);
      if (!result.body.ok) return result;
      update = result.body.data;
    }
    if (payload.apply_daemon_update) {
      // The daemon rechecks its drain counters atomically at apply time.
      try { daemonUpdate = await nodeClient.applyPendingUpdate(); } catch {
        return jsonReply(502, { ok: false, error: 'daemon_update_failed' });
      }
      if (!daemonUpdate?.ok) return jsonReply(daemonUpdate?.status >= 400 ? daemonUpdate.status : 502, { ok: false, error: 'daemon_update_failed' });
      const result = daemonUpdate.data ?? daemonUpdate.body?.data ?? {};
      if (daemonUpdate.status === 202 || updateStatus(result).queued) return deferred();
    }
    assetCache.clear();
    baselineUi = assetMtimes();
    const updatedSidecar = check.sidecar_changed || (!payload.dry_run && update?.files_updated?.some((file) =>
      SIDECAR_MODULES.some((module) => file === `sidecars/peer_ui/${module}`)));
    if (updatedSidecar && !restartScheduled) {
      restartScheduled = true;
      const scheduleExit = options.scheduleExit ?? ((delay, exit) => { setTimeout(exit, delay).unref(); });
      scheduleExit(150, options.exit ?? (() => process.exit(0)));
    }
    return jsonReply(200, { ok: true, ...check, update, daemon_update: daemonUpdate?.data ?? null, restarting: restartScheduled });
  }

  async function handleNamespaceProxy(method, pathname, payload, query) {
    const route = pathname + (method === 'GET' && query && Object.keys(query).length ? `?${new URLSearchParams(query)}` : '');
    if (typeof nodeClient.proxy !== 'function') return jsonReply(502, { ok: false, error: 'proxy_unavailable' });
    const result = await nodeClient.proxy(method, route, payload);
    return jsonReply(result.status || 502, result.body ?? { ok: false, error: 'empty_reply' });
  }

  async function handleApi(method, pathname, data = {}, query = {}) {
    const upperMethod = String(method || 'GET').toUpperCase();
    if (upperMethod === 'POST' && (!data || typeof data !== 'object' || Array.isArray(data))) {
      return jsonReply(400, { ok: false, error: 'invalid_json_object' });
    }
    if (pathname === BROWSER_LAUNCH_PATH) {
      if (upperMethod !== 'POST') return jsonReply(405, { ok: false, error: 'method_not_allowed' });
      if (Object.keys(data).length) return jsonReply(400, { ok: false, error: 'invalid_params' });
      return handleBrowserLaunch();
    }
    if (pathname === '/api/hot-reload/check') {
      if (upperMethod !== 'GET') return jsonReply(405, { ok: false, error: 'method_not_allowed' });
      return jsonReply(200, { ok: true, ...(await hotReloadCheck()) });
    }
    if (pathname === '/api/actions/hot-reload') {
      if (upperMethod !== 'POST') return jsonReply(405, { ok: false, error: 'method_not_allowed' });
      return handleHotReload(data);
    }
    if (pathname === '/api/actions/clipboard-copy') {
      if (upperMethod !== 'POST') return jsonReply(405, { ok: false, error: 'method_not_allowed' });
      if (typeof data.text !== 'string') return jsonReply(400, { ok: false, error: 'invalid_text' });
      try {
        const { bytes } = await copyTextToClipboard(data.text, options);
        return jsonReply(200, { ok: true, data: { copied: true, bytes } });
      } catch (error) {
        if (error instanceof RangeError) return jsonReply(413, { ok: false, error: 'payload_too_large', message: 'Clipboard text exceeds 128 KiB' });
        return jsonReply(503, { ok: false, error: 'clipboard_unavailable' });
      }
    }
    if (/^\/api\/(ops|mesh|sessions|harness)\//.test(pathname)) {
      if (upperMethod !== 'GET' && upperMethod !== 'POST') return jsonReply(405, { ok: false, error: 'method_not_allowed' });
      if (upperMethod === 'POST') {
        if (pathname === '/api/ops/debug-bundle') return jsonReply(405, { ok: false, error: 'method_not_allowed' });
        if (pathname === '/api/mesh/settings' && !validMeshSettings(data)) return jsonReply(400, { ok: false, error: 'invalid_mesh_settings' });
        if (['/api/harness/worktree', '/api/harness/integrate'].includes(pathname) && !validWorktreeRequest(data)) {
          return jsonReply(400, { ok: false, error: 'invalid_worktree' });
        }
      }
      return handleNamespaceProxy(upperMethod, pathname, data, query);
    }
    if (Object.hasOwn(GET_ROUTES, pathname)) {
      if (upperMethod !== 'GET') {
        return jsonReply(405, { ok: false, error: 'method_not_allowed' });
      }
      const route = GET_ROUTES[pathname];
      const result = await route(nodeClient, data, query);
      return jsonReply(result.status || 502, result.body ?? { ok: false, error: 'empty_reply' });
    }

    if (pathname === UPDATE_APPLY_PATH) {
      if (upperMethod !== 'POST') {
        return jsonReply(405, { ok: false, error: 'method_not_allowed' });
      }
      const payload = data && typeof data === 'object' && !Array.isArray(data) ? data : {};
      return handleUpdateApply(payload);
    }

    if (Object.hasOwn(ACTION_ROUTES, pathname)) {
      const action = ACTION_ROUTES[pathname];
      if (upperMethod !== 'POST') {
        return jsonReply(405, { ok: false, error: 'method_not_allowed' });
      }
      const payload = data && typeof data === 'object' && !Array.isArray(data) ? data : {};
      const result = await action(nodeClient, payload);
      return jsonReply(result.status || 502, result.body ?? { ok: false, error: 'empty_reply' });
    }

    return jsonReply(404, { ok: false, error: 'not_found' });
  }

  async function dispatch({ method = 'GET', url = '/', body = '' } = {}) {
    const upperMethod = String(method).toUpperCase();
    const parsed = new URL(url, 'http://127.0.0.1');
    const pathname = parsed.pathname;

    if (upperMethod === 'GET' && Object.hasOwn(STATIC_ASSETS, pathname)) {
      return readAsset(pathname);
    }

    if (
      Object.hasOwn(GET_ROUTES, pathname)
      || Object.hasOwn(ACTION_ROUTES, pathname)
      || pathname === UPDATE_APPLY_PATH
      || pathname === BROWSER_LAUNCH_PATH
      || pathname === '/api/hot-reload/check'
      || pathname === '/api/actions/hot-reload'
      || pathname === '/api/actions/clipboard-copy'
      || /^\/api\/(ops|mesh|sessions|harness)\//.test(pathname)
    ) {
      let data = {};
      if (upperMethod === 'POST' && body) {
        if (typeof body === 'string') {
          try {
            data = JSON.parse(body);
          } catch {
            return jsonReply(400, { ok: false, error: 'invalid_json' });
          }
        } else if (typeof body === 'object') {
          data = body;
        }
      }
      const query = Object.fromEntries(parsed.searchParams.entries());
      return handleApi(upperMethod, pathname, data, query);
    }

    if (Object.hasOwn(STATIC_ASSETS, pathname)) {
      return jsonReply(405, { ok: false, error: 'method_not_allowed' });
    }
    return {
      status: 404,
      contentType: 'text/plain; charset=utf-8',
      headers: {},
      body: 'Not found',
    };
  }

  return {
    readAsset,
    handleApi,
    dispatch,
  };
}
