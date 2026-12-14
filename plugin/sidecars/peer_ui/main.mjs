// Antigravity Aux-Pane Sidecar entrypoint for PeerPact (PeerUI).

import { realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SidecarApp, Response } from 'sidecar_sdk';
import { createNodeClient } from './lib/node_client.mjs';
import { createPeerUiHandler } from './lib/handler.mjs';

function toSdkResponse(reply) {
  const body = typeof reply.body === 'string'
    ? reply.body
    : JSON.stringify(reply.body ?? {});
  return new Response(body, {
    contentType: reply.contentType || 'application/json; charset=utf-8',
    status: reply.status || 200,
    headers: reply.headers,
  });
}

export function startPeerUiSidecar(options = {}) {
  const app = new SidecarApp();
  const nodeClient = createNodeClient(options);
  const handler = createPeerUiHandler({ nodeClient, env: options.env });

  app.page('/', () => toSdkResponse(handler.readAsset('/')));
  app.page('/index.html', () => toSdkResponse(handler.readAsset('/index.html')));
  app.page('/hive.js', () => toSdkResponse(handler.readAsset('/hive.js')));
  app.page('/app.js', () => toSdkResponse(handler.readAsset('/app.js')));
  app.page('/styles.css', () => toSdkResponse(handler.readAsset('/styles.css')));

  for (const apiPath of [
    '/api/state',
    '/api/graph',
    '/api/sync-settings',
    '/api/tunnel/status',
    '/api/tunnel/tailscale-check',
    '/api/node/profile',
    '/api/actions/probe-status',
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
      async (data) => toSdkResponse(await handler.handleApi('GET', apiPath, data, data)),
      'GET',
    );
  }

  for (const apiPath of [
    '/api/actions/task-pause',
    '/api/actions/task-resume',
    '/api/actions/probe',
    '/api/actions/kill-switch',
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
      async (data) => toSdkResponse(await handler.handleApi('POST', apiPath, data)),
      'POST',
    );
  }

  return app.run().then((server) => ({ app, server, nodeClient, handler }));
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
