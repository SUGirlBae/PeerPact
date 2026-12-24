// Antigravity Aux-Pane Sidecar entrypoint for PeerPact (PeerUI).

import { realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createNodeClient } from './lib/node_client.mjs';
import { createPeerUiHandler } from './lib/handler.mjs';

function toSdkResponse(reply, ResponseType) {
  const body = typeof reply.body === 'string'
    ? reply.body
    : JSON.stringify(reply.body ?? {});
  return new ResponseType(body, {
    contentType: reply.contentType || 'application/json; charset=utf-8',
    status: reply.status || 200,
    headers: reply.headers,
  });
}

/** Register the complete public route manifest on an SDK-compatible app. */
export function registerPeerUiRoutes(app, handler, ResponseType) {
  const respond = (reply) => toSdkResponse(reply, ResponseType);
  app.page('/', () => respond(handler.readAsset('/')));
  app.page('/index.html', () => respond(handler.readAsset('/index.html')));
  app.page('/hive.js', () => respond(handler.readAsset('/hive.js')));
  app.page('/preload.js', () => respond(handler.readAsset('/preload.js')));
  app.page('/app.js', () => respond(handler.readAsset('/app.js')));
  app.page('/styles.css', () => respond(handler.readAsset('/styles.css')));

  for (const apiPath of [
    '/api/state',
    '/api/provider/state',
    '/api/events/pending',
    '/api/events/next',
    '/api/graph',
    '/api/sync-settings',
    '/api/tunnel/status',
    '/api/tunnel/tailscale-check',
    '/api/node/profile',
    '/api/actions/probe-status',
    '/api/connection/report',
    '/api/version',
    '/api/hot-reload/check',
    '/api/ops/logs',
    '/api/ops/debug-bundle',
    '/api/ops/stats',
    '/api/mesh/status',
    '/api/sessions/tree',
    '/api/harness/state',
  ]) {
    app.api(
      apiPath,
      async (data) => respond(await handler.handleApi('GET', apiPath, {}, data, { rawBody: data?.rawBody, signal: data?.signal })),
      'GET',
    );
  }

  for (const apiPath of [
    '/api/actions/task-pause',
    '/api/provider/observe-only',
    '/api/handoff/v2/prepare',
    '/api/handoff/v2/receive',
    '/api/actions/events-subscribe',
    '/api/actions/task-resume',
    '/api/actions/probe',
    '/api/actions/kill-switch',
    '/api/actions/peer-reconnect',
    '/api/actions/peer-route',
    '/api/actions/board-post',
    '/api/actions/workflow-run',
    '/api/actions/member-tags',
    '/api/actions/sync-settings',
    '/api/actions/tunnel-cloudflare',
    '/api/actions/tunnel-tailscale',
    '/api/actions/tunnel-disable',
    '/api/actions/node-profile',
    '/api/actions/auth-export',
    '/api/actions/auth-import',
    '/api/actions/version-check',
    '/api/actions/update-apply',
    '/api/actions/clipboard-copy',
    '/api/actions/browser-launch',
    '/api/actions/hot-reload',
    '/api/mesh/settings',
    '/api/sessions/sync',
    '/api/sessions/fork',
    '/api/harness/worktree',
    '/api/harness/integrate',
    '/api/harness/permissions',
  ]) {
    app.api(
      apiPath,
      async (data) => respond(await handler.handleApi('POST', apiPath, data, {}, { rawBody: data?.rawBody, signal: data?.signal })),
      'POST',
    );
  }
}

export async function startPeerUiSidecar(options = {}) {
  let sdk = options.sdk;
  if (!sdk) {
    try {
      sdk = await import('sidecar_sdk');
    } catch (err) {
      if (err?.code === 'ERR_MODULE_NOT_FOUND' && String(err?.message || '').includes('sidecar_sdk')) {
        throw new Error(
          "sidecar_sdk is provided by Antigravity's sidecar host; launch PeerUI inside Antigravity instead of running main.mjs directly.",
          { cause: err },
        );
      }
      throw err;
    }
  }
  const app = options.app ?? new sdk.SidecarApp();
  const nodeClient = options.nodeClient ?? createNodeClient(options);
  const handler = options.handler ?? createPeerUiHandler({ nodeClient, env: options.env });
  registerPeerUiRoutes(app, handler, sdk.Response);
  const server = await app.run();
  return { app, server, nodeClient, handler };
}

// Keep this entrypoint check inline so the sidecar bundles independently.
function isMainModule(metaUrl, argv1 = process.argv[1]) {
  if (typeof metaUrl !== 'string' || !metaUrl.trim() || typeof argv1 !== 'string' || !argv1.trim()) return false;
  let modulePath;
  try { modulePath = fileURLToPath(metaUrl); } catch { return false; }
  const canonical = (value) => {
    const resolved = path.resolve(value);
    let real;
    try { real = (realpathSync.native ?? realpathSync)(resolved); } catch { real = resolved; }
    return process.platform === 'win32' ? real.toLowerCase() : real;
  };
  return canonical(modulePath) === canonical(argv1);
}

const invokedDirectly = isMainModule(import.meta.url);
if (invokedDirectly) {
  startPeerUiSidecar().catch((err) => {
    console.error('[peer_ui] failed to start sidecar:', err);
    process.exitCode = 1;
  });
}
