// Antigravity Aux-Pane Sidecar entrypoint for PeerPact (PeerUI).

import { pathToFileURL } from 'node:url';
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
  const handler = createPeerUiHandler({ nodeClient });

  app.page('/', () => toSdkResponse(handler.readAsset('/')));
  app.page('/index.html', () => toSdkResponse(handler.readAsset('/index.html')));
  app.page('/hive.js', () => toSdkResponse(handler.readAsset('/hive.js')));
  app.page('/app.js', () => toSdkResponse(handler.readAsset('/app.js')));
  app.page('/styles.css', () => toSdkResponse(handler.readAsset('/styles.css')));

  app.api(
    '/api/state',
    async (data) => toSdkResponse(await handler.handleApi('GET', '/api/state', data, data)),
    'GET',
  );
  app.api(
    '/api/graph',
    async (data) => toSdkResponse(await handler.handleApi('GET', '/api/graph', data, data)),
    'GET',
  );

  app.api(
    '/api/sync-settings',
    async (data) => toSdkResponse(await handler.handleApi('GET', '/api/sync-settings', data, data)),
    'GET',
  );

  for (const path of [
    '/api/actions/task-pause',
    '/api/actions/task-resume',
    '/api/actions/kill-switch',
    '/api/actions/board-post',
    '/api/actions/workflow-run',
    '/api/actions/member-tags',
    '/api/actions/sync-settings',
  ]) {
    app.api(
      path,
      async (data) => toSdkResponse(await handler.handleApi('POST', path, data)),
      'POST',
    );
  }

  return app.run().then((server) => ({ app, server, nodeClient, handler }));
}

const invokedDirectly =
  process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (invokedDirectly) {
  startPeerUiSidecar().catch((err) => {
    console.error('[peer_ui] failed to start sidecar:', err);
    process.exitCode = 1;
  });
}
