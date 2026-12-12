// Framework-independent request router for the PeerUI sidecar.
// Serves static Web UI files and proxies `/api/*` requests to `nodeClient`.

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const DEFAULT_ASSET_DIR = join(dirname(fileURLToPath(import.meta.url)), '..');

const STATIC_ASSETS = {
  '/': { file: 'index.html', contentType: 'text/html; charset=utf-8' },
  '/index.html': { file: 'index.html', contentType: 'text/html; charset=utf-8' },
  '/hive.js': { file: 'hive.js', contentType: 'application/javascript; charset=utf-8' },
  '/app.js': { file: 'app.js', contentType: 'application/javascript; charset=utf-8' },
  '/styles.css': { file: 'styles.css', contentType: 'text/css; charset=utf-8' },
};

const ACTION_ROUTES = {
  '/api/actions/task-pause': (client, data) => client.pauseTask(data),
  '/api/actions/task-resume': (client, data) => client.resumeTask(data),
  '/api/actions/kill-switch': (client, data) => client.setKillSwitch(data),
  '/api/actions/board-post': (client, data) => client.postBoard(data),
  '/api/actions/workflow-run': (client, data) => client.runWorkflow(data),
  '/api/actions/member-tags': (client, data) => client.updateMemberTags(data),
  '/api/actions/sync-settings': (client, data) => client.updateSyncSettings(data),
};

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
 * @param {{ nodeClient: ReturnType<import('./node_client.mjs').createNodeClient>, assetDir?: string }} options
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

  async function handleApi(method, pathname, data = {}, query = {}) {
    const upperMethod = String(method || 'GET').toUpperCase();
    if (pathname === '/api/state') {
      if (upperMethod !== 'GET') {
        return jsonReply(405, { ok: false, error: 'method_not_allowed' });
      }
      const projectId = query?.project_id ?? data?.project_id;
      const result = await nodeClient.fetchDeck(projectId);
      return jsonReply(result.status || 502, result.body ?? { ok: false, error: 'empty_reply' });
    }

    if (pathname === '/api/graph') {
      if (upperMethod !== 'GET') {
        return jsonReply(405, { ok: false, error: 'method_not_allowed' });
      }
      const result = await nodeClient.fetchGraph({
        project_id: query?.project_id ?? data?.project_id,
        window_ms: query?.window_ms ?? data?.window_ms,
        limit: query?.limit ?? data?.limit,
      });
      return jsonReply(result.status || 502, result.body ?? { ok: false, error: 'empty_reply' });
    }

    if (pathname === '/api/sync-settings') {
      if (upperMethod !== 'GET') {
        return jsonReply(405, { ok: false, error: 'method_not_allowed' });
      }
      const result = await nodeClient.fetchSyncSettings(query?.project_id ?? data?.project_id);
      return jsonReply(result.status || 502, result.body ?? { ok: false, error: 'empty_reply' });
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

    if (pathname === '/api/state' || pathname === '/api/graph' || pathname === '/api/sync-settings' || Object.hasOwn(ACTION_ROUTES, pathname)) {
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
