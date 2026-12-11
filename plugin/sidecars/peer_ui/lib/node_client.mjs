// Node-side loopback HTTP client for the PeerPact local daemon (127.0.0.1:8787).
// Reads `control.token` in Node via `control-token.mjs` and NEVER exposes it
// to browser HTML, JS, or API responses.

import http from 'node:http';
import {
  resolveControlToken,
  controlAuthHeaders,
} from '../../../scripts/lib/control-token.mjs';

export const DEFAULT_MCP_PORT = 8787;
export const DEFAULT_TIMEOUT_MS = 5_000;

const ALLOWED_LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

/**
 * Resolve a valid loopback MCP port, rejecting empty/NaN/out-of-range values.
 *
 * @param {string | number | undefined} value
 * @returns {number}
 */
export function resolveMcpPort(value) {
  const parsed = Number(value);
  return Number.isInteger(parsed) && parsed > 0 && parsed <= 65535
    ? parsed
    : DEFAULT_MCP_PORT;
}

function parseBaseTarget(options = {}, env = process.env) {
  if (typeof options.baseUrl === 'string' && options.baseUrl.trim() !== '') {
    const parsed = new URL(options.baseUrl);
    if (parsed.protocol !== 'http:') {
      throw new Error(`Unsupported PeerPact node protocol: ${parsed.protocol}`);
    }
    const host = parsed.hostname;
    if (!ALLOWED_LOOPBACK_HOSTS.has(host)) {
      throw new Error(`Refusing non-loopback PeerPact node host: ${host}`);
    }
    const port = parsed.port ? resolveMcpPort(parsed.port) : 80;
    const basePath = parsed.pathname.replace(/\/+$/, '');
    return { host, port, basePath };
  }
  const host = String(options.host || env.PEERPACT_HOST || '127.0.0.1').trim() || '127.0.0.1';
  if (!ALLOWED_LOOPBACK_HOSTS.has(host)) {
    throw new Error(`Refusing non-loopback PeerPact node host: ${host}`);
  }
  const port = options.port !== undefined
    ? resolveMcpPort(options.port)
    : resolveMcpPort(env.PEERPACT_PORT_MCP);
  return { host, port, basePath: '' };
}

function nonEmptyString(value) {
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : '';
}

function buildMissingTokenResult() {
  return {
    ok: false,
    status: 401,
    body: {
      ok: false,
      error: 'missing_control_token',
      message: 'Local PeerPact control token is missing or empty',
    },
  };
}

/**
 * Create a Node-side client for the local PeerPact loopback HTTP server.
 *
 * @param {{
 *   baseUrl?: string,
 *   host?: string,
 *   port?: number,
 *   token?: string | null,
 *   dataDir?: string,
 *   homeDir?: string,
 *   env?: NodeJS.ProcessEnv,
 *   timeoutMs?: number,
 * }} [options]
 */
export function createNodeClient(options = {}) {
  const env = options.env ?? process.env;
  const target = parseBaseTarget(options, env);
  const timeoutMs = Number.isInteger(options.timeoutMs) && options.timeoutMs > 0
    ? options.timeoutMs
    : DEFAULT_TIMEOUT_MS;

  const tokenOptions = {
    env,
    ...(options.token !== undefined ? { token: options.token } : {}),
    ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
    ...(options.homeDir !== undefined ? { homeDir: options.homeDir } : {}),
  };

  function getAuthHeaders() {
    const resolved = resolveControlToken(tokenOptions);
    if (typeof resolved !== 'string' || resolved.trim() === '') {
      return null;
    }
    const headers = controlAuthHeaders({ ...tokenOptions, token: resolved });
    const authVal = headers?.Authorization ?? headers?.authorization;
    if (typeof authVal !== 'string' || authVal.trim() === '') {
      return null;
    }
    return headers;
  }

  function requestJson(method, path, bodyObj = undefined) {
    const authHeaders = getAuthHeaders();
    if (!authHeaders) {
      return Promise.resolve(buildMissingTokenResult());
    }

    const fullPath = `${target.basePath}${path}`;
    const upperMethod = method.toUpperCase();
    const payload = upperMethod === 'POST'
      ? JSON.stringify(bodyObj && typeof bodyObj === 'object' ? bodyObj : {})
      : null;

    const headers = {
      accept: 'application/json',
      ...authHeaders,
    };
    if (payload !== null) {
      headers['content-type'] = 'application/json';
      headers['content-length'] = String(Buffer.byteLength(payload, 'utf8'));
    }

    return new Promise((resolve) => {
      let settled = false;
      const done = (result) => {
        if (settled) return;
        settled = true;
        resolve(result);
      };

      const req = http.request(
        {
          host: target.host,
          port: target.port,
          method: upperMethod,
          path: fullPath,
          headers,
        },
        (res) => {
          let raw = '';
          res.setEncoding('utf8');
          res.on('data', (chunk) => {
            raw += chunk;
          });
          res.on('error', (err) => {
            done({
              ok: false,
              status: 502,
              body: { ok: false, error: 'node_io_error', message: err.message },
            });
          });
          res.on('end', () => {
            const status = res.statusCode || 502;
            let parsed;
            try {
              parsed = raw.trim() ? JSON.parse(raw) : {};
            } catch {
              done({
                ok: false,
                status: status >= 400 ? status : 502,
                body: { ok: false, error: 'invalid_node_json' },
              });
              return;
            }
            if (status === 401 || status === 403) {
              done({
                ok: false,
                status,
                body: parsed && typeof parsed === 'object'
                  ? { ok: false, ...parsed }
                  : { ok: false, error: status === 401 ? 'unauthorized' : 'forbidden' },
              });
              return;
            }
            const ok = status >= 200 && status < 300 && parsed?.ok !== false;
            done({
              ok,
              status,
              body: parsed,
            });
          });
        },
      );

      req.setTimeout(timeoutMs, () => {
        req.destroy();
        done({
          ok: false,
          status: 504,
          body: { ok: false, error: 'node_timeout', message: 'Local PeerPact node timed out' },
        });
      });

      req.on('error', (err) => {
        done({
          ok: false,
          status: 502,
          body: { ok: false, error: 'node_unreachable', message: err.message },
        });
      });

      req.end(payload ?? undefined);
    });
  }

  function hasValidTokenPresent() {
    return getAuthHeaders() !== null;
  }

  return {
    /**
     * Fetch the consolidated control-deck state from `GET /v1/deck`.
     *
     * @param {string} [projectId]
     */
    fetchDeck(projectId) {
      const pid = nonEmptyString(projectId);
      const query = pid ? `?project_id=${encodeURIComponent(pid)}` : '';
      return requestJson('GET', `/v1/deck${query}`);
    },

    /**
     * Pause (`blocked`) an accepted/active task.
     *
     * @param {{ task_id?: string, project_id?: string, reason?: string, current_state?: string }} [params]
     */
    pauseTask(params = {}) {
      if (!hasValidTokenPresent()) return Promise.resolve(buildMissingTokenResult());
      const taskId = nonEmptyString(params?.task_id);
      if (!taskId) {
        return Promise.resolve({
          ok: false,
          status: 400,
          body: { ok: false, error: 'invalid_request', message: 'task_id is required' },
        });
      }
      if (nonEmptyString(params?.current_state) === 'proposed') {
        return Promise.resolve({
          ok: false,
          status: 409,
          body: {
            ok: false,
            error: 'invalid_task_transition',
            message: 'Cannot pause a task in proposed state',
          },
        });
      }
      const body = { task_id: taskId, state: 'blocked' };
      const projectId = nonEmptyString(params?.project_id);
      const reason = nonEmptyString(params?.reason);
      if (projectId) body.project_id = projectId;
      if (reason) body.reason = reason;
      return requestJson('POST', '/v1/tools/peerpact_task_update', body);
    },

    /**
     * Resume (`active`) a blocked task.
     *
     * @param {{ task_id?: string, project_id?: string }} [params]
     */
    resumeTask(params = {}) {
      if (!hasValidTokenPresent()) return Promise.resolve(buildMissingTokenResult());
      const taskId = nonEmptyString(params?.task_id);
      if (!taskId) {
        return Promise.resolve({
          ok: false,
          status: 400,
          body: { ok: false, error: 'invalid_request', message: 'task_id is required' },
        });
      }
      const body = { task_id: taskId, state: 'active' };
      const projectId = nonEmptyString(params?.project_id);
      if (projectId) body.project_id = projectId;
      return requestJson('POST', '/v1/tools/peerpact_task_update', body);
    },

    /**
     * Engage or release the local kill switch.
     *
     * @param {{ engage?: boolean, reason?: string }} [params]
     */
    setKillSwitch(params = {}) {
      if (!hasValidTokenPresent()) return Promise.resolve(buildMissingTokenResult());
      const engage = typeof params?.engage === 'boolean' ? params.engage : true;
      const body = { engage };
      const reason = nonEmptyString(params?.reason);
      if (reason) body.reason = reason;
      return requestJson('POST', '/v1/tools/peerpact_kill_switch', body);
    },

    /**
     * Post a message to the project board.
     *
     * @param {{ project_id?: string, channel?: string, text?: string, to?: string }} [params]
     */
    postBoard(params = {}) {
      if (!hasValidTokenPresent()) return Promise.resolve(buildMissingTokenResult());
      const text = nonEmptyString(params?.text);
      if (!text) {
        return Promise.resolve({
          ok: false,
          status: 400,
          body: { ok: false, error: 'invalid_request', message: 'text is required' },
        });
      }
      const body = { text };
      const projectId = nonEmptyString(params?.project_id);
      const channel = nonEmptyString(params?.channel);
      const to = nonEmptyString(params?.to);
      if (projectId) body.project_id = projectId;
      if (channel) body.channel = channel;
      if (to) body.to = to;
      return requestJson('POST', '/v1/tools/peerpact_board_post', body);
    },

    /**
     * Start an autonomous workflow (`teamwork`, `swarm`, or `boost`).
     *
     * @param {{
     *   mode?: string,
     *   goal?: string,
     *   project_id?: string,
     *   peers?: string[],
     *   owned_paths?: string[],
     *   channel?: string,
     *   max_rounds?: number,
     *   turn_budget?: number,
     * }} [params]
     */
    runWorkflow(params = {}) {
      if (!hasValidTokenPresent()) return Promise.resolve(buildMissingTokenResult());
      const mode = nonEmptyString(params?.mode);
      const goal = nonEmptyString(params?.goal);
      if (!mode || !goal) {
        return Promise.resolve({
          ok: false,
          status: 400,
          body: { ok: false, error: 'invalid_request', message: 'mode and goal are required' },
        });
      }
      const body = { mode, goal };
      const projectId = nonEmptyString(params?.project_id);
      const channel = nonEmptyString(params?.channel);
      if (projectId) body.project_id = projectId;
      if (channel) body.channel = channel;
      if (Array.isArray(params?.peers)) {
        const peers = params.peers.map((p) => nonEmptyString(p)).filter(Boolean);
        if (peers.length > 0) body.peers = peers;
      }
      if (Array.isArray(params?.owned_paths)) {
        const paths = params.owned_paths.map((p) => nonEmptyString(p)).filter(Boolean);
        if (paths.length > 0) body.owned_paths = paths;
      }
      if (Number.isInteger(params?.max_rounds) && params.max_rounds > 0) {
        body.max_rounds = params.max_rounds;
      }
      if (Number.isInteger(params?.turn_budget) && params.turn_budget > 0) {
        body.turn_budget = params.turn_budget;
      }
      return requestJson('POST', '/v1/tools/peerpact_workflow_run', body);
    },
  };
}
