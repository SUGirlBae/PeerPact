// Framework-independent request router for the PeerUI sidecar.
// Serves static Web UI files and proxies `/api/*` requests to `nodeClient`.

import { readFileSync } from 'node:fs';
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
  '/api/version': (client) => client.getVersion(),
};

const ACTION_ROUTES = {
  '/api/actions/task-pause': (client, data) => client.pauseTask(data),
  '/api/actions/task-resume': (client, data) => client.resumeTask(data),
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

  function readAsset(pathname) {
    if (!Object.hasOwn(STATIC_ASSETS, pathname)) return null;
    const spec = STATIC_ASSETS[pathname];
    const text = readFileSync(join(assetDir, spec.file), 'utf-8');
    return {
      status: 200,
      contentType: spec.contentType,
      headers: { 'cache-control': 'no-cache' },
      body: text,
    };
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

    const env = options.env ?? process.env;
    const rawTarget = payload?.target_dir ?? payload?.targetDir;
    const rawSource = payload?.source_dir ?? payload?.sourceDir;
    if (rawTarget !== undefined && rawTarget !== null && typeof rawTarget !== 'string') {
      return jsonReply(400, {
        ok: false,
        error: { code: 'invalid_params', message: 'target_dir must be a string' },
      });
    }
    if (rawSource !== undefined && rawSource !== null && typeof rawSource !== 'string') {
      return jsonReply(400, {
        ok: false,
        error: { code: 'invalid_params', message: 'source_dir must be a string' },
      });
    }
    const hasTargetOverride = typeof rawTarget === 'string' && rawTarget.trim() !== '';
    const hasSourceOverride = typeof rawSource === 'string' && rawSource.trim() !== '';
    if ((hasTargetOverride || hasSourceOverride) && env?.PEERPACT_ALLOW_TEST_UPDATE_PATHS !== '1') {
      return jsonReply(403, {
        ok: false,
        error: {
          code: 'forbidden',
          message: 'Custom target_dir/source_dir overrides require PEERPACT_ALLOW_TEST_UPDATE_PATHS=1',
        },
      });
    }

    const runUpdate = options.applyPluginUpdate ?? updaterModule?.applyPluginUpdate;
    if (typeof runUpdate !== 'function') {
      return jsonReply(501, {
        ok: false,
        error: { code: 'unavailable', message: 'Plugin updater module is unavailable in this environment' },
      });
    }

    const defaultTarget = updaterModule?.defaultPluginTargetDir?.(env);
    const targetDir = hasTargetOverride ? rawTarget.trim() : defaultTarget;
    const sourceDir = hasSourceOverride ? rawSource.trim() : undefined;

    try {
      const result = runUpdate({ mode, dryRun, targetDir, sourceDir, env });
      return jsonReply(200, { ok: true, data: result });
    } catch (error) {
      return jsonReply(400, {
        ok: false,
        error: { code: 'invalid_params', message: error?.message || 'Plugin update failed' },
      });
    }
  }

  async function handleApi(method, pathname, data = {}, query = {}) {
    const upperMethod = String(method || 'GET').toUpperCase();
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
