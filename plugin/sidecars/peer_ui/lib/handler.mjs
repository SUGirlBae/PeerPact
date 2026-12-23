// Framework-independent request router for the PeerUI sidecar.
// Serves static Web UI files and proxies `/api/*` requests to `nodeClient`.

import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { spawn, spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const DEFAULT_ASSET_DIR = join(dirname(fileURLToPath(import.meta.url)), '..');
const REQUIRED_PLUGIN_ENTRYPOINTS = Object.freeze([
  'plugin.json',
  'hooks.json',
  'mcp_config.json',
  'scripts/updater.mjs',
  'scripts/install-antigravity.mjs',
  'sidecars/peer_ui/main.mjs',
  'rules/AGENTS.md',
]);

let updaterModule = null;
try {
  updaterModule = await import('../../../scripts/updater.mjs');
} catch {
  updaterModule = null;
}

let sessionTreeModule = null;
try {
  sessionTreeModule = await import('../../../scripts/session-tree-sync.mjs');
} catch {
  sessionTreeModule = null;
}

let harnessManagerModule = null;
try {
  harnessManagerModule = await import('../../../scripts/harness-manager.mjs');
} catch {
  harnessManagerModule = null;
}

const STATIC_ASSETS = {
  '/': { file: 'index.html', contentType: 'text/html; charset=utf-8' },
  '/index.html': { file: 'index.html', contentType: 'text/html; charset=utf-8' },
  '/hive.js': { file: 'hive.js', contentType: 'application/javascript; charset=utf-8' },
  '/preload.js': { file: 'preload.js', contentType: 'application/javascript; charset=utf-8' },
  '/app.js': { file: 'app.js', contentType: 'application/javascript; charset=utf-8' },
  '/styles.css': { file: 'styles.css', contentType: 'text/css; charset=utf-8' },
};

const SIDECAR_MODULES = Object.freeze(['main.mjs', 'lib/handler.mjs', 'lib/node_client.mjs']);
const MAX_CLIPBOARD_BYTES = 128 * 1024;
const MAX_PEER_CONTENT_BYTES = 64 * 1024;
const MAX_NODE_RESPONSE_BYTES = 4 * 1024 * 1024;
const PEER_PROXY_ROUTES = Object.freeze({
  '/api/provider/state': 'GET',
  '/api/provider/observe-only': 'POST',
  '/api/handoff/v2/prepare': 'POST',
  '/api/handoff/v2/receive': 'POST',
});

const POST_BODY_CAP_ROUTES = new Set([
  '/api/provider/observe-only',
  '/api/handoff/v2/prepare',
  '/api/handoff/v2/receive',
]);

const SIDECAR_CAPABILITIES = Object.freeze({
  plugin_update: true,
  open_in_browser: true,
  clipboard_backend: true,
  remote_fork: false,
});

function withSidecarCapabilities(result) {
  const data = result?.body?.data;
  if (!data || typeof data !== 'object' || Array.isArray(data)) return result;
  return {
    ...result,
    body: {
      ...result.body,
      data: {
        ...data,
        capabilities: { ...(data.capabilities ?? {}), ...SIDECAR_CAPABILITIES },
      },
    },
  };
}

export const GET_ROUTES = Object.freeze({
  '/api/events/pending': (client, data, query, opts) => client.fetchEventsPending({
    since: query?.since ?? data?.since, limit: query?.limit ?? data?.limit, project_id: query?.project_id ?? data?.project_id,
  }, { signal: opts?.signal }),
  '/api/events/next': (client, data, query, opts) => client.fetchEventsNext({
    since: query?.since ?? data?.since, timeout: query?.timeout ?? data?.timeout, project_id: query?.project_id ?? data?.project_id, projection_epoch: query?.projection_epoch ?? data?.projection_epoch,
  }, { signal: opts?.signal }),
  '/api/state': (client, data, query) => Promise.resolve(client.fetchDeck(query?.project_id ?? data?.project_id)).then(withSidecarCapabilities),
  '/api/graph': (client, data, query) => client.fetchGraph({
    project_id: query?.project_id ?? data?.project_id,
    window_ms: query?.window_ms ?? data?.window_ms,
    limit: query?.limit ?? data?.limit,
  }),
  '/api/sync-settings': (client, data, query) => client.fetchSyncSettings(query?.project_id ?? data?.project_id),
  '/api/tunnel/status': (client) => client.tunnelStatus(),
  '/api/tunnel/tailscale-check': (client) => client.tailscaleCheck(),
  '/api/node/profile': (client) => client.getNodeProfile(),
  '/api/actions/probe-status': (client, data, query) => client.probeStatus(query?.project_id ?? data?.project_id),
  '/api/connection/report': (client, data, query) => client.connectionReport({ project_id: query?.project_id ?? data?.project_id }),
  '/api/version': (client) => client.getVersion(),
});

export const ACTION_ROUTES = Object.freeze({
  '/api/actions/events-subscribe': (client) => client.createUiEventsTicket(),
  '/api/actions/task-pause': (client, data) => client.pauseTask(data),
  '/api/actions/task-resume': (client, data) => client.resumeTask(data),
  '/api/actions/probe': (client, data) => client.probe(data),
  '/api/actions/peer-reconnect': (client, data) => client.reconnectPeer(data),
  '/api/actions/peer-route': (client, data) => client.updatePeerRoute(data),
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
});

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
  const staged = Boolean(pending || version.daemon_update_pending || coordinator.daemon_update_pending);
  const state = pending?.state ?? coordinator.state ?? version.state;
  const ready = staged && ['readyToApply', 'ready_to_apply', 'ReadyToApply'].includes(state);
  const deferred = staged && (state === 'queuedUntilIdle' || coordinator.queued === true || version.queued === true);
  const busy = [coordinator, version].some((snapshot) =>
    ['active_tasks', 'active_leases', 'outbox_pending'].some((key) => snapshot[key] !== undefined && snapshot[key] !== 0));
  const daemon_update_pending = staged;
  const queued = staged && (deferred || Boolean(pending && !ready) || busy);
  return {
    release_available: Boolean(version.has_update || version.release_available),
    daemon_update_pending,
    queued,
    ready: ready && !queued,
  };
}

function jsonReply(status, body, headers = {}) {
  return {
    status,
    contentType: 'application/json; charset=utf-8',
    headers: {
      'cache-control': 'no-store',
      ...headers,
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
function createDefaultHealthVerifier(nodeClient, targetDir, env) {
  const installer = join(targetDir, 'scripts', 'install-antigravity.mjs');
  const markerPath = join(targetDir, '.peerpact-install.json');
  const digest = (file) => createHash('sha256').update(readFileSync(file)).digest('hex');
  return async () => {
    try {
      const verifyTree = (dir) => {
        for (const name of readdirSync(dir)) {
          const file = join(dir, name);
          const info = lstatSync(file);
          if (info.isSymbolicLink()) throw new Error(`Installed plugin contains symlink: ${file}`);
          if (info.isDirectory()) verifyTree(file);
          else if (!info.isFile()) throw new Error(`Installed plugin contains unsupported entry: ${file}`);
        }
      };
      const rootInfo = lstatSync(targetDir);
      if (!rootInfo.isDirectory() || rootInfo.isSymbolicLink()) return { ok: false, message: 'Installed plugin target must be a non-symlink directory' };
      verifyTree(targetDir);
      const manifestInfo = lstatSync(join(targetDir, 'plugin.json'));
      if (!manifestInfo.isFile() || manifestInfo.isSymbolicLink()) return { ok: false, message: 'plugin.json must be a regular non-symlink file' };
      const manifest = JSON.parse(readFileSync(join(targetDir, 'plugin.json'), 'utf8'));
      if (!manifest || JSON.stringify(Object.keys(manifest).sort()) !== JSON.stringify(['author', 'homepage', 'name', 'repository'])
        || manifest.name !== 'PeerPact') return { ok: false, message: 'plugin.json no longer matches the exact four-key PeerPact manifest' };
      for (const rel of REQUIRED_PLUGIN_ENTRYPOINTS) {
        const info = lstatSync(join(targetDir, rel));
        if (!info.isFile() || info.isSymbolicLink()) return { ok: false, message: `Required plugin entrypoint missing or unsafe: ${rel}` };
      }
      const markerInfo = lstatSync(markerPath);
      if (!markerInfo.isFile() || markerInfo.isSymbolicLink() || markerInfo.nlink !== 1) return { ok: false, message: 'Invalid installed plugin ownership marker' };
      const record = JSON.parse(readFileSync(markerPath, 'utf8'));
      if (record?.version !== 1 || record.name !== 'peerpact' || record.mode !== 'copy'
        || !record.files || typeof record.files !== 'object' || Array.isArray(record.files)) return { ok: false, message: 'Invalid installed plugin ownership marker schema' };
      for (const [rel, expected] of Object.entries(record.files)) {
        const parts = rel.split('/');
        if (!rel || rel === '.peerpact-install.json' || parts.some((part) => !part || part === '.' || part === '..' || /[\\:]/.test(part))
          || !/^[a-f0-9]{64}$/.test(expected)) return { ok: false, message: `Invalid installed ownership entry: ${rel}` };
        const info = lstatSync(join(targetDir, ...parts));
        if (!info.isFile() || info.isSymbolicLink() || digest(join(targetDir, ...parts)) !== expected) return { ok: false, message: `Installed plugin file missing or drifted: ${rel}` };
      }
      const check = spawnSync(process.execPath, ['--check', installer], {
        encoding: 'utf8', timeout: 15_000, windowsHide: true, shell: false,
      });
      if (check.status !== 0) return { ok: false, message: `Installed installer syntax check failed: ${(check.stderr || check.stdout || `exit ${check.status}`).trim()}` };
      let health;
      if (typeof nodeClient.getHealth === 'function') health = await nodeClient.getHealth();
      else if (typeof nodeClient.getState === 'function') health = await nodeClient.getState();
      else if (typeof nodeClient.fetchDeck === 'function') {
        const deck = await nodeClient.fetchDeck();
        health = deck ? { status: deck.status, body: deck.body && typeof deck.body === 'object' ? deck.body : { ok: deck.ok === true }, ok: deck.ok === true } : null;
      } else return { ok: false, message: 'Daemon health client is unavailable' };
      const healthy = health && health.status === 200 && (health.body?.ok === true || health.ok === true);
      if (!healthy) {
        return { ok: false, message: `Daemon health check failed (HTTP ${health?.status ?? 'unreachable'})` };
      }
      return { ok: true, pluginCheck: true, daemonStatus: health.status, manifest: manifest.name };
    } catch (error) {
      return { ok: false, message: error?.message || 'Health verification threw' };
    }
  };
}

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
  let externalChecked = null;
  const externalMode = env.PEERPACT_UPDATE_SOURCE === 'external';
  function externalStateOptions() {
    return {env,stateDir:options.externalReleaseStateDir,releaseStateFile:options.externalReleaseStateFile};
  }
  async function handleExternalVersion(force) {
    if (typeof nodeClient.hasValidToken === 'function' && !nodeClient.hasValidToken()) {
      return jsonReply(401, {ok:false,error:'missing_control_token'});
    }
    if (!force) return jsonReply(200, {ok:true,data:externalChecked?.report ?? {
      source:'external',update_scope:'plugin',has_update:false,release_available:false,offline:false,
      error:'External plugin release: click Check for update to verify the signed catalog.',
    }});
    externalChecked = null;
    try {
      const check = options.checkExternalPluginRelease ?? updaterModule?.checkExternalPluginRelease;
      if (typeof check !== 'function') throw new Error('External updater unavailable');
      const result = await check(externalStateOptions());
      const report = {
        source:'external',update_scope:'plugin',current_version:result.currentVersion,latest_version:result.catalog.tag,
        has_update:result.hasUpdate,release_available:result.hasUpdate,offline:false,checked_at_ms:Date.now(),
      };
      externalChecked = {digest:result.catalog.catalogDigest,report};
      return jsonReply(200,{ok:true,data:report});
    } catch (e) {
      return jsonReply(200,{ok:true,data:{source:'external',update_scope:'plugin',has_update:false,release_available:false,offline:true,
        checked_at_ms:Date.now(),error:e?.message || 'External catalog verification failed'}});
    }
  }
  const sessionIndexCache = new Map();
  const sessionIndexInFlight = new Map();
  const sessionCacheTtlMs = Number.isFinite(Number(options.sessionCacheTtlMs))
    ? Math.max(0, Number(options.sessionCacheTtlMs))
    : 15_000;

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
    const resolveRemote = options.resolveRemotePluginSource ?? updaterModule?.resolveRemotePluginSource;
    if (externalMode) {
      if (!externalChecked?.report.has_update) return jsonReply(409,{ok:false,error:'external_check_required',message:'Verify the signed external catalog using Check for update before Apply'});
      let staged = null;
      try {
        const releaseOpts = {...externalStateOptions(), mode, targetDir, expectedCatalogDigest:externalChecked.digest};
        if (dryRun) {
          staged = await resolveRemote(releaseOpts);
          const result = await runUpdate({mode,dryRun:true,targetDir,sourceDir:staged.sourceDir,env});
          return jsonReply(200,{ok:true,data:{...result,remote_source:'external',remote_version:staged.version}});
        }
        const runRemote = options.applyRemotePluginUpdate ?? updaterModule?.applyRemotePluginUpdate;
        const defaults = updaterModule?.resolveDefaultInstallPaths?.(env);
        const result = await runRemote({...releaseOpts,binaryPaths:options.binaryPaths ?? defaults?.binaryPaths,
          allowedPluginRoots:options.allowedPluginRoots,allowedBinaryRoots:options.allowedBinaryRoots,
          verifyHealth: options.verifyHealth ?? createDefaultHealthVerifier(nodeClient,targetDir,env)});
        externalChecked = null;
        return jsonReply(200,{ok:true,data:{...(result.update ?? result),transaction:result,remote_source:'external',remote_version:result.version}});
      } catch(e) {
        externalChecked = null;
        return jsonReply(502,{ok:false,error:{code:e?.code || 'external_update_failed',message:e?.message || 'External plugin update failed'}});
      } finally { staged?.cleanup?.(); }
    }

    try {
      const result = await runUpdate({ mode, dryRun, targetDir, sourceDir, env });
      return jsonReply(200, { ok: true, data: result });
    } catch (error) {
      const installedCopyWithoutSource = !sourceDir
        && typeof resolveRemote === 'function'
        && /installed plugin copy/i.test(error?.message || '');
      if (!installedCopyWithoutSource) {
        return jsonReply(400, {
          ok: false,
          error: { code: 'invalid_params', message: error?.message || 'Plugin update failed' },
        });
      }
      let staged = null;
      try {
        const legacyMock = options.resolveRemotePluginSource
          && !options.applyRemotePluginUpdate
          && !options.executeClusterTransaction;
        if (!dryRun && !legacyMock) {
          const runRemote = options.applyRemotePluginUpdate
            ?? options.runClusterTransaction
            ?? updaterModule?.applyRemotePluginUpdate;
          if (typeof runRemote !== 'function') {
            throw new Error('Transactional remote plugin updater is unavailable in this environment');
          }
          const verifyHealth = options.verifyHealth ?? createDefaultHealthVerifier(nodeClient, targetDir, env);
          const installDefaults = updaterModule?.resolveDefaultInstallPaths?.(env);
          const remoteResult = await runRemote({
            mode,
            targetDir,
            env,
            stateDir: options.releaseStateDir ?? installDefaults?.stateDir,
            releaseStateFile: options.releaseStateFile ?? installDefaults?.releaseStateFile,
            binaryPaths: options.binaryPaths ?? installDefaults?.binaryPaths,
            allowedPluginRoots: options.allowedPluginRoots,
            allowedBinaryRoots: options.allowedBinaryRoots,
            verifyHealth,
          });
          return jsonReply(200, {
            ok: true,
            data: {
              ...(remoteResult?.update ?? remoteResult ?? {}),
              transaction: remoteResult,
              remote_source: remoteResult?.sourceKind ?? 'github',
              remote_version: remoteResult?.version ?? null,
            },
          });
        }
        staged = await resolveRemote({ env });
        if (!staged?.sourceDir) {
          throw new Error('Remote plugin source resolver did not return a sourceDir');
        }
        const result = await runUpdate({ mode, dryRun, targetDir, sourceDir: staged.sourceDir, env });
        return jsonReply(200, {
          ok: true,
          data: {
            ...result,
            remote_source: staged.sourceKind ?? null,
            remote_version: staged.version ?? null,
          },
        });
      } catch (remoteError) {
        return jsonReply(502, {
          ok: false,
          error: { code: 'remote_source_failed', message: remoteError?.message || 'Failed to resolve remote plugin source' },
        });
      } finally {
        if (typeof staged?.cleanup === 'function') {
          try { await staged.cleanup(); } catch { /* Ignore temp staging cleanup errors. */ }
        }
      }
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
      if (!daemonUpdate?.ok) {
        return jsonReply(daemonUpdate?.status >= 400 ? daemonUpdate.status : 502, {
          ok: false,
          error: daemonUpdate?.body?.error || 'daemon_update_failed',
          ...(daemonUpdate?.body?.message ? { message: daemonUpdate.body.message } : {}),
        });
      }
      const result = daemonUpdate.data ?? daemonUpdate.body?.data ?? {};
      const appliedStatus = updateStatus(result);
      if (daemonUpdate.status === 202 || appliedStatus.queued) {
        if (!appliedStatus.daemon_update_pending) {
          return jsonReply(502, { ok: false, error: 'no_staged_update' });
        }
        return deferred();
      }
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

  async function loadLocalSessions(workspace) {
    const indexer = options.indexSessions ?? sessionTreeModule?.indexSessions;
    if (typeof indexer !== 'function') return [];
    const envRootsRaw = typeof env?.SESSION_TREE_ROOTS === 'string' ? env.SESSION_TREE_ROOTS.trim() : '';
    const roots = options.sessionRoots ?? (
      envRootsRaw
        ? envRootsRaw.split(process.platform === 'win32' ? ';' : ':').filter(Boolean).map((p) => ({ path: p }))
        : undefined
    );
    const cacheKey = `${workspace || ''}|${JSON.stringify(roots || null)}`;
    const cached = sessionIndexCache.get(cacheKey);
    const now = Date.now();
    if (cached && sessionCacheTtlMs > 0 && (now - cached.at) < sessionCacheTtlMs) {
      return cached.sessions;
    }
    if (sessionIndexInFlight.has(cacheKey)) {
      return sessionIndexInFlight.get(cacheKey);
    }
    const promise = (async () => {
      try {
        const indexResult = await indexer({
          ...(workspace ? { workspace } : {}),
          ...(roots ? { roots } : {}),
        });
        const list = Array.isArray(indexResult?.sessions) ? indexResult.sessions : [];
        if (sessionCacheTtlMs > 0) {
          sessionIndexCache.set(cacheKey, { at: Date.now(), sessions: list });
        }
        return list;
      } catch {
        return [];
      } finally {
        sessionIndexInFlight.delete(cacheKey);
      }
    })();
    sessionIndexInFlight.set(cacheKey, promise);
    return promise;
  }

  function normalizeWorkspaceKey(value) {
    return String(value || '').trim().replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
  }

  function matchesWorkspaceScope(candidate, requested) {
    const normReq = normalizeWorkspaceKey(requested);
    if (!normReq) return true;
    const normWs = normalizeWorkspaceKey(candidate);
    if (!normWs) return false;
    return normWs === normReq || normWs.startsWith(`${normReq}/`);
  }

  async function handleSessionsTree(route, query) {
    let nodeReply = null;
    if (typeof nodeClient.proxy === 'function') {
      nodeReply = await nodeClient.proxy('GET', route, undefined);
      if (nodeReply.status === 401 || nodeReply.status === 403) {
        return jsonReply(nodeReply.status, nodeReply.body ?? { ok: false, error: 'unauthorized' });
      }
    }
    const nodeOk = Boolean(nodeReply && nodeReply.status >= 200 && nodeReply.status < 300 && nodeReply.body?.ok !== false);
    if (nodeReply && !nodeOk && nodeReply.status !== 404) {
      return jsonReply(nodeReply.status || 502, nodeReply.body ?? { ok: false, error: 'empty_reply' });
    }
    const nodeData = nodeOk ? (nodeReply.body?.data ?? nodeReply.body ?? {}) : {};
    const nodeSessions = Array.isArray(nodeData?.sessions) ? nodeData.sessions : [];
    const requestedWorkspace = typeof query?.workspace === 'string' && query.workspace.trim() ? query.workspace.trim() : '';
    const requestedProject = typeof query?.project_id === 'string' && query.project_id.trim()
      ? query.project_id.trim()
      : (typeof nodeData?.project_id === 'string' && nodeData.project_id.trim() ? nodeData.project_id.trim() : '');

    const localSessions = await loadLocalSessions(requestedWorkspace);
    const mergedById = new Map();
    const upsert = (raw, fromLocal) => {
      if (!raw || typeof raw !== 'object') return;
      const sid = String(raw.session_id ?? raw.id ?? '').trim();
      if (!sid) return;
      if (fromLocal && requestedWorkspace && !matchesWorkspaceScope(raw.workspace, requestedWorkspace)) return;
      const { messages: rawMessages, ...rest } = raw;
      const normalized = {
        ...rest,
        id: String(raw.id ?? sid),
        session_id: String(raw.session_id ?? sid),
        ...(Array.isArray(rawMessages) && rest.message_count === undefined ? { message_count: rawMessages.length } : {}),
        ...(requestedProject && !rest.project_id ? { project_id: requestedProject } : {}),
      };
      const existing = mergedById.get(sid);
      if (!existing) {
        mergedById.set(sid, normalized);
      } else {
        mergedById.set(sid, {
          ...existing,
          ...normalized,
          id: existing.id || normalized.id,
          session_id: sid,
        });
      }
    };

    for (const item of localSessions) upsert(item, true);
    for (const item of nodeSessions) upsert(item, false);

    return jsonReply(200, {
      ok: true,
      data: {
        ...(nodeData && typeof nodeData === 'object' ? nodeData : {}),
        ...(requestedProject ? { project_id: requestedProject } : {}),
        sessions: [...mergedById.values()],
      },
    });
  }

  async function handleHarnessNamespace(upperMethod, pathname, route, data, query) {
    const daemonOnly = (upperMethod === 'GET' && pathname === '/api/harness/state')
      || (upperMethod === 'POST' && pathname === '/api/harness/permissions');
    if (daemonOnly) {
      if (typeof nodeClient.proxy !== 'function') return jsonReply(502, { ok: false, error: 'proxy_unavailable' });
      const result = await nodeClient.proxy(upperMethod, route, data);
      return jsonReply(result.status || 502, result.body ?? { ok: false, error: 'empty_reply' });
    }
    // M18: Mutation routes must fail closed if proxy is unavailable or returns 404.
    // Do not fall through to the local harnessManager fallback, which bypasses
    // review_id/lease-epoch/permission/projection fencing.
    const requestedAction = String(data?.action || 'review').trim();
    const isMutation = upperMethod === 'POST' && (
      pathname === '/api/harness/worktree'
      || pathname === '/api/harness/integrate/action'
      || (pathname === '/api/harness/integrate' && requestedAction !== 'review')
    );

    if (typeof nodeClient.proxy === 'function') {
      const result = await nodeClient.proxy(upperMethod, route, data);
      if (result.status !== 404) {
        return jsonReply(result.status || 502, result.body ?? { ok: false, error: 'empty_reply' });
      }
      // Proxy returned 404 for a mutation: fall through to fail-closed below.
    }

    if (isMutation) {
      return jsonReply(404, { ok: false, error: 'not_found' });
    }

    const mgr = options.harnessManager ?? harnessManagerModule;
    if (!mgr) {
      return jsonReply(404, { ok: false, error: 'not_found' });
    }
    const projectId = String((upperMethod === 'GET' ? query?.project_id : data?.project_id) || 'default').trim() || 'default';
    const workspace = String((upperMethod === 'GET' ? query?.workspace : data?.workspace) || '').trim();

    if (upperMethod === 'POST' && pathname === '/api/harness/worktree') {
      if (!workspace) {
        return jsonReply(400, { ok: false, error: 'workspace_not_bound', message: 'A bound workspace directory is required to create a worktree' });
      }
      try {
        const created = mgr.createWorktree({
          cwd: workspace,
          worktree_path: data?.worktree_path ?? data?.path,
          branch: data?.branch,
          base: data?.base,
          newBranch: data?.newBranch ?? Boolean(data?.branch),
          detach: data?.detach === true,
          force: data?.force === true,
        });
        return jsonReply(200, { ok: true, data: { ...created, fallback: true } });
      } catch (error) {
        return jsonReply(400, { ok: false, error: 'worktree_failed', message: error?.message || 'Failed to create worktree' });
      }
    }

    if (upperMethod === 'POST' && (pathname === '/api/harness/integrate' || pathname === '/api/harness/integrate/action')) {
      if (!workspace) {
        return jsonReply(400, { ok: false, error: 'workspace_not_bound', message: 'A bound workspace directory is required to review or integrate a worktree' });
      }
      const action = String(data?.action || 'review').trim();
      const worktreePath = data?.worktree_path ?? data?.path;
      try {
        if (action === 'integrate') {
          const merged = mgr.integrateWorktree({
            cwd: workspace,
            worktree_path: worktreePath,
            branch: data?.branch,
            expectedHeadSha: data?.expected_head_sha ?? data?.expectedHeadSha,
            expectedDiffSha256: data?.expected_diff_sha256 ?? data?.expectedDiffSha256,
            expectedDestinationHead: data?.expected_destination_head ?? data?.expectedDestinationHead,
            strategy: data?.strategy ?? 'merge',
            message: data?.message,
            allowDirty: data?.allow_dirty ?? data?.allowDirty === true,
            remove: data?.remove === true,
            forceRemove: data?.force_remove ?? data?.forceRemove === true,
          });
          return jsonReply(200, {
            ok: true,
            data: {
              ...merged,
              message: `Integrated ${merged.branch || worktreePath} (${merged.commit?.slice(0, 8) || 'merged'})`,
              fallback: true,
            },
          });
        }
        const review = mgr.reviewWorktree({
          cwd: workspace,
          worktree_path: worktreePath,
          base: data?.base,
        });
        return jsonReply(200, {
          ok: true,
          data: {
            ...review,
            summary: (review.committed ?? '').slice(0, 4000),
            can_integrate: review.can_integrate === true,
            fallback: true,
          },
        });
      } catch (error) {
        if (error?.code === 'conflict_required') {
          return jsonReply(409, { ok: false, error: 'conflict_required', message: error.message });
        }
        return jsonReply(400, { ok: false, error: 'worktree_integrate_failed', message: error?.message || 'Worktree action failed' });
      }
    }

    return jsonReply(404, { ok: false, error: 'not_found' });
  }

  function isPeerProxyRoute(pathname) {
    return Object.hasOwn(PEER_PROXY_ROUTES, pathname);
  }

  function responseBodyIsValid(body) {
    if (!body || typeof body !== 'object' || Array.isArray(body) || Object.keys(body).length === 0) return false;
    try {
      const encoded = JSON.stringify(body);
      return typeof encoded === 'string' && encoded.length > 0 && Buffer.byteLength(encoded, 'utf8') <= MAX_NODE_RESPONSE_BYTES;
    } catch {
      return false;
    }
  }

  async function handlePeerProxy(method, pathname, payload) {
    const expectedMethod = PEER_PROXY_ROUTES[pathname];
    if (!expectedMethod) return jsonReply(404, { ok: false, error: 'not_found' });
    if (method !== expectedMethod) return jsonReply(405, { ok: false, error: 'method_not_allowed' });
    if (method === 'GET') {
      if (payload && typeof payload === 'object' && Object.keys(payload).length > 0) {
        return jsonReply(400, { ok: false, error: 'body_not_allowed' });
      }
    } else {
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
        return jsonReply(400, { ok: false, error: 'invalid_json_object' });
      }
      if (pathname === '/api/provider/observe-only'
        && (Object.keys(payload).length !== 1 || typeof payload.enabled !== 'boolean')) {
        return jsonReply(400, { ok: false, error: 'invalid_enabled' });
      }
      if (pathname === '/api/handoff/v2/receive'
        && (!Object.hasOwn(payload, 'capsule') || !payload.capsule || typeof payload.capsule !== 'object' || Array.isArray(payload.capsule))) {
        return jsonReply(400, { ok: false, error: 'invalid_capsule' });
      }
    }
    if (typeof nodeClient.proxy !== 'function') return jsonReply(503, { ok: false, error: 'proxy_unavailable' });
    let result;
    try {
      result = await nodeClient.proxy(method, pathname, method === 'POST' ? payload : undefined);
    } catch {
      return jsonReply(503, { ok: false, error: 'daemon_unavailable' });
    }
    if (!result || !Number.isInteger(Number(result.status)) || !responseBodyIsValid(result.body)) {
      return jsonReply(502, { ok: false, error: 'invalid_json' });
    }
    const resultError = result.body?.error;
    if ((Number(result.status) === 502 || Number(result.status) === 504)
      && ['node_unreachable', 'node_timeout', 'node_io_error', 'daemon_unavailable'].includes(resultError)) {
      return jsonReply(503, { ok: false, error: 'daemon_unavailable' });
    }
    return jsonReply(Number(result.status), result.body);
  }

  async function handleNamespaceProxy(method, pathname, payload, query) {
    const route = pathname + (method === 'GET' && query && Object.keys(query).length ? `?${new URLSearchParams(query)}` : '');
    if (method === 'GET' && pathname === '/api/sessions/tree') {
      return handleSessionsTree(route, query);
    }
    if (method === 'POST' && pathname === '/api/sessions/sync') {
      sessionIndexCache.clear();
    }
    if (pathname.startsWith('/api/harness/')) {
      return handleHarnessNamespace(method, pathname, route, payload, query);
    }
    if (typeof nodeClient.proxy !== 'function') return jsonReply(502, { ok: false, error: 'proxy_unavailable' });
    const result = await nodeClient.proxy(method, route, payload);
    return jsonReply(result.status || 502, result.body ?? { ok: false, error: 'empty_reply' });
  }

  async function handleApi(method, pathname, data = {}, query = {}, requestOptions = {}) {
    const upperMethod = String(method || 'GET').toUpperCase();
    if (isPeerProxyRoute(pathname)) {
      const rawBody = requestOptions?.rawBody;
      if (upperMethod === 'POST') {
        let rawBytes = null;
        if (typeof rawBody === 'string') rawBytes = Buffer.byteLength(rawBody, 'utf8');
        else if (Buffer.isBuffer(rawBody)) rawBytes = rawBody.byteLength;
        else if (rawBody instanceof Uint8Array) rawBytes = rawBody.byteLength;
        else {
          try { rawBytes = Buffer.byteLength(JSON.stringify(data ?? {}), 'utf8'); } catch { rawBytes = null; }
        }
        if (rawBytes !== null && rawBytes > MAX_PEER_CONTENT_BYTES) {
          return jsonReply(413, { ok: false, error: 'payload_too_large' });
        }
      }
      return handlePeerProxy(upperMethod, pathname, data);
    }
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
    if (externalMode && pathname === '/api/version' && upperMethod === 'GET') return handleExternalVersion(false);
    if (externalMode && pathname === '/api/actions/version-check' && upperMethod === 'POST') return handleExternalVersion(true);
    if (Object.hasOwn(GET_ROUTES, pathname)) {
      if (upperMethod !== 'GET') {
        return jsonReply(405, { ok: false, error: 'method_not_allowed' });
      }
      const route = GET_ROUTES[pathname];
      const result = await route(nodeClient, data, query, requestOptions);
      const headers = ['/api/events/pending', '/api/events/next'].includes(pathname) ? { 'cache-control': 'no-store' } : {};
      return jsonReply(result.status || 502, result.body ?? { ok: false, error: 'empty_reply' }, headers);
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
      const headers = pathname === '/api/actions/events-subscribe' ? { 'cache-control': 'no-store' } : {};
      return jsonReply(result.status || 502, result.body ?? { ok: false, error: 'empty_reply' }, headers);
    }

    return jsonReply(404, { ok: false, error: 'not_found' });
  }

  async function dispatch({ method = 'GET', url = '/', body = '', signal } = {}) {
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
      || isPeerProxyRoute(pathname)
    ) {
      let data = {};
      let rawBody = undefined;
      if (upperMethod === 'POST') {
        rawBody = body;
        let rawBytes = null;
        if (typeof body === 'string') rawBytes = Buffer.byteLength(body, 'utf8');
        else if (Buffer.isBuffer(body)) rawBytes = body.byteLength;
        else if (body instanceof Uint8Array) rawBytes = body.byteLength;
        else if (body !== null && typeof body === 'object' && POST_BODY_CAP_ROUTES.has(pathname)) {
          try {
            rawBytes = Buffer.byteLength(JSON.stringify(body), 'utf8');
          } catch {
            return jsonReply(400, { ok: false, error: 'invalid_json' });
          }
        }
        if (POST_BODY_CAP_ROUTES.has(pathname) && rawBytes !== null && rawBytes > MAX_PEER_CONTENT_BYTES) {
          return jsonReply(413, { ok: false, error: 'payload_too_large' });
        }
      }
      if (upperMethod === 'POST' && body) {
        if (Buffer.isBuffer(body) || body instanceof Uint8Array) {
          try {
            data = JSON.parse(Buffer.from(body).toString('utf8'));
          } catch {
            return jsonReply(400, { ok: false, error: 'invalid_json' });
          }
        } else if (typeof body === 'string') {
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
      return handleApi(upperMethod, pathname, data, query, { signal, rawBody });
    }

    if (Object.hasOwn(STATIC_ASSETS, pathname)) {
      return jsonReply(405, { ok: false, error: 'method_not_allowed' });
    }
    if (pathname.startsWith('/api/')) return jsonReply(404, { ok: false, error: 'not_found' });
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
