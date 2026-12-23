// Node-side loopback HTTP client for the PeerPact local daemon (127.0.0.1:8787).
// Reads `control.token` in Node via `control-token.mjs` and NEVER exposes it
// to browser HTML, JS, or API responses.
//
// Standalone fallback: if the sidecar is bundled without `plugin/scripts/`,
// the shared helper cannot be imported; an inline resolver with the exact same
// precedence (explicit token > PEERPACT_CONTROL_TOKEN > <data_dir>/control.token)
// takes over so member-tag edits and deck reads keep authenticating.

import http from 'node:http';
import { readFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

function fallbackDataDir(env) {
  const e = env && typeof env === 'object' ? env : process.env;
  for (const key of ['PEERPACT_DATA_DIR', 'PEERPACT_HOME']) {
    if (typeof e[key] === 'string' && e[key].trim() !== '') return e[key].trim();
  }
  const home = (typeof e.USERPROFILE === 'string' && e.USERPROFILE.trim() !== '' ? e.USERPROFILE.trim() : '')
    || (typeof e.HOME === 'string' && e.HOME.trim() !== '' ? e.HOME.trim() : '')
    || os.homedir();
  return path.join(home, '.peerpact');
}

function fallbackResolveControlToken(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env !== undefined ? opts.env : process.env;
  if (opts.token !== undefined) {
    return opts.token === null ? null : (String(opts.token).trim() || null);
  }
  if (env && env.PEERPACT_CONTROL_TOKEN !== undefined) {
    return env.PEERPACT_CONTROL_TOKEN === null ? null : (String(env.PEERPACT_CONTROL_TOKEN).trim() || null);
  }
  const dir = typeof opts.dataDir === 'string' && opts.dataDir.trim() !== ''
    ? opts.dataDir.trim()
    : fallbackDataDir(env);
  try {
    return readFileSync(path.join(dir, 'control.token'), 'utf8').trim() || null;
  } catch {
    return null;
  }
}

function fallbackControlAuthHeaders(options = {}) {
  const tok = fallbackResolveControlToken(options);
  return tok ? { Authorization: `Bearer ${tok}` } : {};
}

let shared = null;
try {
  shared = await import('../../../scripts/lib/control-token.mjs');
} catch {
  shared = null;
}
const resolveControlToken = shared?.resolveControlToken ?? fallbackResolveControlToken;
const controlAuthHeaders = shared?.controlAuthHeaders ?? fallbackControlAuthHeaders;

export const DEFAULT_MCP_PORT = 8787;
export const DEFAULT_TIMEOUT_MS = 5_000;
export const MAX_NODE_RESPONSE_BYTES = 4 * 1024 * 1024;
export const MAX_EVENT_LONG_POLL_TIMEOUT_S = 240;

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

/** Map only explicitly allowed PeerUI proxy paths; reject traversal and path normalization tricks. */
export function mapPeerUiProxyPath(value) {
  if (typeof value !== 'string' || !value.startsWith('/api/')) return null;
  const pathOnly = value.split(/[?#]/, 1)[0];
  const suffix = value.slice(pathOnly.length);
  if (suffix) {
    if (/(?:^|[?#&])(?:control\.token|token|authorization)(?:=|&|#|$)/i.test(suffix)) return null;
    try {
      const queryText = suffix.startsWith('?') ? suffix.slice(1).split('#', 1)[0] : '';
      for (const key of new URLSearchParams(queryText).keys()) {
        if (/^(?:control\.token|token|authorization)$/i.test(key)) return null;
      }
    } catch {
      return null;
    }
  }
  const exact = {
    '/api/provider/state': '/v1/provider/state',
    '/api/provider/observe-only': '/v1/provider/observe-only',
    '/api/handoff/v2/prepare': '/v1/handoff/v2/prepare',
    '/api/handoff/v2/receive': '/v1/handoff/v2/receive',
  }[pathOnly];
  if (exact) return `${exact}${suffix}`;
  const match = /^\/api\/(ops|mesh|sessions|harness)\/([A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*)$/.exec(pathOnly);
  if (!match) return null;
  return `/v1/${match[1]}/${match[2]}${suffix}`;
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

function boundAuthRequest(params, importing = false) {
  const reject = message => ({ok:false,status:400,body:{ok:false,error:'invalid_request',message},data:null,error:'invalid_request'});
  if (!params || typeof params !== 'object' || Array.isArray(params)) return reject('Invalid bound pairing request');
  const mode = params.bound_mode;
  if ((importing && mode !== 'reply') || (!importing && !['open','reply'].includes(mode))) return reject('Invalid bound pairing mode');
  const allowed = importing ? ['bound_mode','project_id','content','role']
    : ['bound_mode','project_id','format','ttl_secs','endpoint','relay_url','display_name',...(mode === 'reply' ? ['bound_opening','role'] : [])];
  if (Object.keys(params).some(k=>!allowed.includes(k))) return reject('Do not mix bound pairing with legacy or bulk parameters');
  const project = params.project_id;
  if (typeof project !== 'string' || !project || project !== project.trim() || Buffer.byteLength(project,'utf8') > 128 || /[\p{Cc}\p{Cf}]/u.test(project)) return reject('A valid explicit project is required');
  const validRole = ['observer','collaborator','owner'].includes(params.role);
  const card = importing ? params.content : params.bound_opening;
  if (mode === 'reply' && (!validRole || typeof card !== 'string' || !card.trim() || Buffer.byteLength(card,'utf8') > 32768)) return reject('A complete bounded card and explicit role are required');
  if (importing) return {body:{bound_mode:'reply',project_id:project,content:card,role:params.role}};
  if (params.format !== 'json' || (params.ttl_secs !== undefined && (!Number.isInteger(params.ttl_secs) || params.ttl_secs < 1 || params.ttl_secs > 600))) return reject('Bound pairing requires JSON and TTL 1–600 seconds');
  const body = {bound_mode:mode,format:'json',project_id:project};
  if (params.ttl_secs !== undefined) body.ttl_secs=params.ttl_secs;
  for (const field of ['endpoint','relay_url','display_name']) {
    if (params[field] !== undefined) {
      if (typeof params[field] !== 'string' || !params[field].trim()) return reject('Invalid bound route/display option');
      body[field]=params[field];
    }
  }
  if (mode === 'reply') { body.bound_opening=card; body.role=params.role; }
  return {body};
}

function nonEmptyString(value) {
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : '';
}

function redactSecretValues(value, secret) {
  if (!secret || value === null || value === undefined) return value;
  if (typeof value === 'string') return value.split(secret).join('[redacted]');
  if (Array.isArray(value)) return value.map((item) => redactSecretValues(item, secret));
  if (typeof value !== 'object') return value;
  const output = {};
  for (const [key, item] of Object.entries(value)) {
    Object.defineProperty(output, key, {
      value: redactSecretValues(item, secret),
      enumerable: true,
      configurable: true,
      writable: true,
    });
  }
  return output;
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

  function currentControlToken() {
    const resolved = resolveControlToken(tokenOptions);
    return typeof resolved === 'string' && resolved.trim() !== '' ? resolved.trim() : null;
  }

  function redactResponse(value) {
    return redactSecretValues(value, currentControlToken());
  }

  function getAuthHeaders() {
    const resolved = currentControlToken();
    if (!resolved) {
      return null;
    }
    const headers = controlAuthHeaders({ ...tokenOptions, token: resolved });
    const authVal = headers?.Authorization ?? headers?.authorization;
    if (typeof authVal !== 'string' || authVal.trim() === '') {
      return null;
    }
    return headers;
  }

  function requestJson(method, path, bodyObj = undefined, reqTimeoutMs = undefined, requestOptions = {}) {
    const authHeaders = getAuthHeaders();
    if (!authHeaders) {
      return Promise.resolve(buildMissingTokenResult());
    }

    const effectiveTimeoutMs = Number.isInteger(reqTimeoutMs) && reqTimeoutMs > 0
      ? reqTimeoutMs
      : timeoutMs;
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
          let receivedBytes = 0;
          res.setEncoding('utf8');
          res.on('data', (chunk) => {
            receivedBytes += Buffer.byteLength(chunk, 'utf8');
            if (receivedBytes > MAX_NODE_RESPONSE_BYTES) {
              req.destroy();
              done({
                ok: false,
                status: 502,
                data: null,
                error: 'response_too_large',
                body: { ok: false, error: 'response_too_large' },
              });
              return;
            }
            raw += chunk;
          });
          res.on('error', (err) => {
            done({
              ok: false,
              status: 502,
              body: redactResponse({ ok: false, error: 'node_io_error', message: err.message }),
            });
          });
          res.on('end', () => {
            const status = res.statusCode || 502;
            const success = status >= 200 && status < 300;
            if (success && !raw.trim()) {
              done({
                ok: false,
                status: 502,
                data: null,
                error: 'empty_response',
                body: { ok: false, error: 'empty_response' },
              });
              return;
            }
            let parsed;
            try {
              parsed = raw.trim() ? JSON.parse(raw) : {};
              if (success && (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))) {
                throw new TypeError('JSON response must be an object');
              }
            } catch {
              done({
                ok: false,
                status: success ? 502 : status,
                data: null,
                error: 'invalid_json',
                body: { ok: false, error: 'invalid_json' },
              });
              return;
            }
            if (success && Object.keys(parsed).length === 0) {
              done({
                ok: false,
                status: 502,
                data: null,
                error: 'empty_response',
                body: { ok: false, error: 'empty_response' },
              });
              return;
            }
            if (success && parsed.ok !== true && parsed.ok !== false && requestOptions?.allowBareEnvelope !== true) {
              done({
                ok: false,
                status: 502,
                data: null,
                error: 'invalid_json',
                body: { ok: false, error: 'invalid_json' },
              });
              return;
            }
            if (success && requestOptions?.allowBareEnvelope === true && parsed.ok !== true && parsed.ok !== false) {
              parsed = { ok: true, ...parsed };
            }
            if (status === 401 || status === 403) {
              const safeBody = parsed && typeof parsed === 'object'
                ? redactResponse({ ok: false, ...parsed })
                : { ok: false, error: status === 401 ? 'unauthorized' : 'forbidden' };
              done({
                ok: false,
                status,
                body: safeBody,
              });
              return;
            }
            const ok = success && parsed?.ok === true;
            const safeParsed = redactResponse(parsed);
            const data = ok
              ? (safeParsed && typeof safeParsed === 'object' && Object.hasOwn(safeParsed, 'data') ? safeParsed.data : safeParsed)
              : null;
            const error = ok ? null : (safeParsed?.error ?? null);
            done({
              ok,
              status,
              body: safeParsed,
              data,
              error,
            });
          });
        },
      );

      const signal = requestOptions?.signal;
      const onAbort = () => {
        try { req.destroy(); } catch { /* already destroyed */ }
        done({ ok: false, status: 499, aborted: true, body: { ok: false, error: 'aborted' } });
      };
      if (signal) {
        if (signal.aborted) {
          onAbort();
          return;
        }
        signal.addEventListener('abort', onAbort, { once: true });
        req.on('close', () => {
          try { signal.removeEventListener('abort', onAbort); } catch { /* ignore */ }
        });
      }

      req.setTimeout(effectiveTimeoutMs, () => {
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
          body: redactResponse({ ok: false, error: 'node_unreachable', message: err.message }),
        });
      });

      req.end(payload ?? undefined);
    });
  }

  function hasValidTokenPresent() {
    return getAuthHeaders() !== null;
  }

  return {
    /** Proxy the PeerUI namespace routes to the loopback daemon without changing query/body fields. */
    proxy(method, route, payload = undefined) {
      const safeRoute = mapPeerUiProxyPath(route);
      if (!safeRoute) return Promise.resolve({ ok: false, status: 404, body: { ok: false, error: 'not_found' } });
      const body = payload && typeof payload === 'object' && !Array.isArray(payload) ? payload : {};
      return requestJson(method, safeRoute, method.toUpperCase() === 'POST' ? body : undefined);
    },
    /** Read provider bridge state through the daemon-only route. */
    getProviderState() {
      return requestJson('GET', '/v1/provider/state');
    },
    /** Set observe-only explicitly; non-boolean values fail before network I/O. */
    setProviderObserveOnly(enabled) {
      if (typeof enabled !== 'boolean') {
        return Promise.resolve({ ok: false, status: 400, body: { ok: false, error: 'invalid_enabled' } });
      }
      return requestJson('POST', '/v1/provider/observe-only', { enabled });
    },
    /** Sign a handoff capsule using the daemon's local identity. */
    prepareHandoffV2(capsule) {
      if (!capsule || typeof capsule !== 'object' || Array.isArray(capsule)) {
        return Promise.resolve({ ok: false, status: 400, body: { ok: false, error: 'invalid_capsule' } });
      }
      return requestJson('POST', '/v1/handoff/v2/prepare', capsule);
    },
    /** Verify/receive a capsule; policy and capability flags remain fail-closed when omitted. */
    receiveHandoffV2(request) {
      if (!request || typeof request !== 'object' || Array.isArray(request)
        || !request.capsule || typeof request.capsule !== 'object' || Array.isArray(request.capsule)) {
        return Promise.resolve({ ok: false, status: 400, body: { ok: false, error: 'invalid_capsule' } });
      }
      const body = { capsule: request.capsule };
      for (const key of ['sender_public_identity', 'sender_public_key_hex']) {
        if (request[key] !== undefined) body[key] = request[key];
      }
      for (const key of ['policy_allowed', 'capability_supported']) {
        if (request[key] !== undefined) {
          if (typeof request[key] !== 'boolean') return Promise.resolve({ ok: false, status: 400, body: { ok: false, error: `invalid_${key}` } });
          body[key] = request[key];
        }
      }
      return requestJson('POST', '/v1/handoff/v2/receive', body);
    },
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
     * Fetch the swarm graph snapshot from `GET /v1/graph`.
     *
     * @param {{ project_id?: string, window_ms?: number | string, limit?: number | string }} [params]
     */
    fetchGraph(params = {}) {
      const query = new URLSearchParams();
      const pid = nonEmptyString(params?.project_id);
      if (pid) query.set('project_id', pid);
      const windowMs = Number(params?.window_ms);
      if (Number.isInteger(windowMs) && windowMs > 0) query.set('window_ms', String(windowMs));
      const limit = Number(params?.limit);
      if (Number.isInteger(limit) && limit > 0) query.set('limit', String(limit));
      const qs = query.toString();
      return requestJson('GET', `/v1/graph${qs ? `?${qs}` : ''}`);
    },

    /**
     * Fetch sync settings from `GET /v1/sync-settings`.
     *
     * @param {string} [projectId]
     */
    fetchSyncSettings(projectId) {
      const pid = nonEmptyString(projectId);
      const query = pid ? `?project_id=${encodeURIComponent(pid)}` : '';
      return requestJson('GET', `/v1/sync-settings${query}`);
    },

    /**
     * Update sync settings through `POST /v1/sync-settings`.
     *
     * @param {{ auto_handoff_on_stop?: boolean, project_id?: string }} [params]
     */
    updateSyncSettings(params = {}) {
      if (!hasValidTokenPresent()) return Promise.resolve(buildMissingTokenResult());
      if (typeof params?.auto_handoff_on_stop !== 'boolean') {
        return Promise.resolve({
          ok: false,
          status: 400,
          body: { ok: false, error: 'invalid_request', message: 'auto_handoff_on_stop must be a boolean' },
        });
      }
      const body = { auto_handoff_on_stop: params.auto_handoff_on_stop };
      const projectId = nonEmptyString(params?.project_id);
      if (projectId) body.project_id = projectId;
      return requestJson('POST', '/v1/sync-settings', body);
    },

    /**
     * Update member tags through `POST /v1/members/tags`.
     * Omitting `fingerprint` edits the local node (and syncs to peers); naming a
     * paired peer edits only the local coordinator annotations for that peer.
     *
     * @param {{
     *   project_id?: string,
     *   fingerprint?: string,
     *   tags?: string[],
     *   add?: string[],
     *   remove?: string[],
     *   sync?: boolean,
     * }} [params]
     */
    updateMemberTags(params = {}) {
      if (!hasValidTokenPresent()) return Promise.resolve(buildMissingTokenResult());
      const body = {};
      const projectId = nonEmptyString(params?.project_id);
      const fingerprint = nonEmptyString(params?.fingerprint);
      if (projectId) body.project_id = projectId;
      if (fingerprint) body.fingerprint = fingerprint;
      let mutations = 0;
      for (const key of ['tags', 'add', 'remove']) {
        if (Array.isArray(params?.[key])) {
          body[key] = params[key].map((t) => nonEmptyString(t)).filter(Boolean);
          mutations += 1;
        }
      }
      if (mutations === 0) {
        return Promise.resolve({
          ok: false,
          status: 400,
          body: {
            ok: false,
            error: 'invalid_request',
            message: 'one of tags, add, or remove is required',
          },
        });
      }
      if (typeof params?.sync === 'boolean') body.sync = params.sync;
      return requestJson('POST', '/v1/members/tags', body);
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
      if (params.thread_id !== undefined) {
        if (typeof params.thread_id !== 'string' || !/^conv-v1-[a-f0-9]{32}$/.test(params.thread_id) || !to) {
          return Promise.resolve({ok:false,status:400,body:{ok:false,error:'invalid_conversation_scope'}});
        }
        body.thread_id = params.thread_id;
        if (params.ref_seq !== undefined) {
          if (!Number.isSafeInteger(params.ref_seq) || params.ref_seq < 1) return Promise.resolve({ok:false,status:400,body:{ok:false,error:"invalid_conversation_reply"}});
          body.ref_seq = params.ref_seq;
        }
      }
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
     *   roles?: string[],
     *   groups?: string[],
     *   coordinator_role?: string,
     *   verify_gate?: boolean,
     *   sharded_prefix?: string,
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
      const coordinatorRole = nonEmptyString(params?.coordinator_role);
      const shardedPrefix = nonEmptyString(params?.sharded_prefix);
      if (projectId) body.project_id = projectId;
      if (channel) body.channel = channel;
      if (coordinatorRole) body.coordinator_role = coordinatorRole;
      if (shardedPrefix) body.sharded_prefix = shardedPrefix;
      if (typeof params?.verify_gate === 'boolean') body.verify_gate = params.verify_gate;
      for (const key of ['roles', 'groups']) {
        if (Array.isArray(params?.[key])) {
          body[key] = params[key].map((value) => nonEmptyString(value));
        }
      }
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

    hasValidToken() {
      return hasValidTokenPresent();
    },

    /**
     * Fetch current external tunnel status from `GET /v1/tunnel/status`.
     */
    tunnelStatus() {
      return requestJson('GET', '/v1/tunnel/status');
    },

    /** Fetch persisted node probe status from `GET /v1/probe/status`. */
    probeStatus(projectId) {
      const pid = nonEmptyString(projectId);
      const query = pid ? `?project_id=${encodeURIComponent(pid)}` : '';
      return requestJson('GET', `/v1/probe/status${query}`);
    },

    /**
     * Fetch connectivity diagnostics report from `GET /v1/connection/report`.
     *
     * @param {{ project_id?: string }} [params]
     */
    connectionReport(params = {}) {
      if (!hasValidTokenPresent()) return Promise.resolve(buildMissingTokenResult());
      const pid = nonEmptyString(params?.project_id);
      const query = pid ? `?project_id=${encodeURIComponent(pid)}` : '';
      return requestJson('GET', `/v1/connection/report${query}`);
    },

    /**
     * Trigger a peer reconnect via `POST /v1/peers/:fp/reconnect`.
     *
     * @param {{
     *   fp?: string,
     *   peer_fp?: string,
     *   project_id?: string,
     *   timeout_ms?: number
     * }} [params]
     */
    reconnectPeer(params = {}) {
      if (!hasValidTokenPresent()) return Promise.resolve(buildMissingTokenResult());
      const rawFp = nonEmptyString(params?.fp ?? params?.peer_fp).toLowerCase();
      if (!/^[0-9a-f]{8}$/.test(rawFp)) {
        return Promise.resolve({
          ok: false,
          status: 400,
          body: { ok: false, error: 'invalid_request', message: 'peer fingerprint must be 8 hex characters' },
          data: null,
          error: 'invalid_request',
        });
      }
      const body = {};
      if (Object.hasOwn(params ?? {}, 'project_id') && params.project_id !== undefined) {
        if (typeof params.project_id !== 'string' || !params.project_id.trim() || /[\p{Cc}]/u.test(params.project_id)) {
          return Promise.resolve({
            ok: false,
            status: 400,
            body: { ok: false, error: 'invalid_request', message: 'project_id must be a non-empty string' },
            data: null,
            error: 'invalid_request',
          });
        }
        body.project_id = params.project_id.trim();
      }
      let effectiveTimeoutMs = 5000;
      if (Object.hasOwn(params ?? {}, 'timeout_ms') && params.timeout_ms !== undefined) {
        if (typeof params.timeout_ms !== 'number' || !Number.isInteger(params.timeout_ms)
          || params.timeout_ms < 1 || params.timeout_ms > 60_000) {
          return Promise.resolve({
            ok: false,
            status: 400,
            body: { ok: false, error: 'invalid_request', message: 'timeout_ms must be an integer between 1 and 60000' },
            data: null,
            error: 'invalid_request',
          });
        }
        body.timeout_ms = params.timeout_ms;
        effectiveTimeoutMs = params.timeout_ms;
      }
      return requestJson(
        'POST',
        `/v1/peers/${encodeURIComponent(rawFp)}/reconnect`,
        body,
        Math.max(15_000, effectiveTimeoutMs + 5_000),
      );
    },

    /**
     * Update a peer's route via `POST /v1/peers/:fp/route`.
     *
     * `endpoint`/`relay_url`: absent = unchanged, null = clear, non-empty string = set.
     * Empty string or non-string/non-null values are rejected (no ambiguous clear).
     *
     * @param {{
     *   fp?: string,
     *   peer_fp?: string,
     *   endpoint?: string | null,
     *   relay_url?: string | null
     * }} [params]
     */
    updatePeerRoute(params = {}) {
      if (!hasValidTokenPresent()) return Promise.resolve(buildMissingTokenResult());
      const rawFp = nonEmptyString(params?.fp ?? params?.peer_fp).toLowerCase();
      if (!/^[0-9a-f]{8}$/.test(rawFp)) {
        return Promise.resolve({
          ok: false,
          status: 400,
          body: { ok: false, error: 'invalid_request', message: 'peer fingerprint must be 8 hex characters' },
          data: null,
          error: 'invalid_request',
        });
      }
      const body = {};
      for (const field of ['endpoint', 'relay_url']) {
        if (!Object.hasOwn(params ?? {}, field) || params[field] === undefined) continue;
        const val = params[field];
        if (val === null) {
          body[field] = null;
        } else if (typeof val === 'string' && val.trim() !== '') {
          body[field] = val.trim();
        } else {
          return Promise.resolve({
            ok: false,
            status: 400,
            body: {
              ok: false,
              error: 'invalid_request',
              message: `${field} must be a non-empty string or explicit null to clear`,
            },
            data: null,
            error: 'invalid_request',
          });
        }
      }
      if (Object.keys(body).length === 0) {
        return Promise.resolve({
          ok: false,
          status: 400,
          body: { ok: false, error: 'invalid_request', message: 'at least one of endpoint or relay_url is required' },
          data: null,
          error: 'invalid_request',
        });
      }
      return requestJson('POST', `/v1/peers/${encodeURIComponent(rawFp)}/route`, body);
    },

    /** Send a diagnostic probe through `POST /v1/probe`. */
    probe(params = {}) {
      if (!hasValidTokenPresent()) return Promise.resolve(buildMissingTokenResult());
      const to = nonEmptyString(params?.to);
      const timeoutMs = Number(params?.timeout_ms);
      const body = {};
      if (to) body.to = to;
      if (Number.isInteger(timeoutMs) && timeoutMs > 0) body.timeout_ms = timeoutMs;
      const projectId = nonEmptyString(params?.project_id);
      if (projectId) body.project_id = projectId;
      return requestJson('POST', '/v1/probe', body);
    },

    /**
     * Enable Cloudflare Tunnel via `POST /v1/tunnel/enable`.
     *
     * @param {{ mode?: 'quick' | 'named', token?: string, cf_token?: string, static_url?: string, auto_restart?: boolean }} [params]
     */
    tunnelEnable(params = {}) {
      if (!hasValidTokenPresent()) return Promise.resolve(buildMissingTokenResult());
      const rawMode = nonEmptyString(params?.mode);
      const mode = rawMode || 'quick';
      if (mode !== 'quick' && mode !== 'named') {
        return Promise.resolve({
          ok: false,
          status: 400,
          body: { ok: false, error: 'invalid_request', message: "mode must be 'quick' or 'named'" },
          data: null,
          error: 'invalid_request',
        });
      }
      const body = { mode };
      const token = nonEmptyString(params?.token) || nonEmptyString(params?.cf_token);
      const staticUrl = nonEmptyString(params?.static_url);
      if (token) body.token = token;
      if (staticUrl) body.static_url = staticUrl;
      if (typeof params?.auto_restart === 'boolean') body.auto_restart = params.auto_restart;
      return requestJson('POST', '/v1/tunnel/enable', body, 30_000);
    },

    /**
     * Disable active external tunnel via `POST /v1/tunnel/disable`.
     */
    tunnelDisable() {
      if (!hasValidTokenPresent()) return Promise.resolve(buildMissingTokenResult());
      return requestJson('POST', '/v1/tunnel/disable', {});
    },

    /**
     * Check local Tailscale installation/login/funnel status via `GET /v1/tunnel/tailscale-check`.
     */
    tailscaleCheck() {
      return requestJson('GET', '/v1/tunnel/tailscale-check', undefined, 12_000);
    },

    /**
     * Enable Tailscale Funnel/Serve via `POST /v1/tunnel/tailscale-enable`.
     *
     * @param {{ tailscale_mode?: 'funnel' | 'serve', auto_restart?: boolean }} [params]
     */
    tailscaleEnable(params = {}) {
      if (!hasValidTokenPresent()) return Promise.resolve(buildMissingTokenResult());
      const tailscaleMode = nonEmptyString(params?.tailscale_mode);
      if (tailscaleMode && tailscaleMode !== 'funnel' && tailscaleMode !== 'serve') {
        return Promise.resolve({
          ok: false,
          status: 400,
          body: { ok: false, error: 'invalid_request', message: "tailscale_mode must be 'funnel' or 'serve'" },
          data: null,
          error: 'invalid_request',
        });
      }
      const body = {};
      if (tailscaleMode) body.tailscale_mode = tailscaleMode;
      if (typeof params?.auto_restart === 'boolean') body.auto_restart = params.auto_restart;
      return requestJson('POST', '/v1/tunnel/tailscale-enable', body, 30_000);
    },

    /**
     * Get local node AI model/profile telemetry from `GET /v1/node/profile`.
     */
    getNodeProfile() {
      return requestJson('GET', '/v1/node/profile');
    },

    /**
     * Set local node AI model/profile telemetry via `POST /v1/node/profile`.
     *
     * @param {{ ai_model?: string, ai_provider?: string, adapter?: string }} [params]
     */
    setNodeProfile(params = {}) {
      if (!hasValidTokenPresent()) return Promise.resolve(buildMissingTokenResult());
      const aiModel = nonEmptyString(params?.ai_model);
      if (!aiModel) {
        return Promise.resolve({
          ok: false,
          status: 400,
          body: { ok: false, error: 'invalid_request', message: 'ai_model is required' },
          data: null,
          error: 'invalid_request',
        });
      }
      const body = { ai_model: aiModel };
      const aiProvider = nonEmptyString(params?.ai_provider);
      const adapter = nonEmptyString(params?.adapter);
      if (aiProvider) body.ai_provider = aiProvider;
      if (adapter) body.adapter = adapter;
      return requestJson('POST', '/v1/node/profile', body);
    },

    /**
     * Export signed peerpact-auth card via `POST /v1/auth/export`.
     *
     * @param {{
     *   format?: 'md' | 'txt' | 'json',
     *   ttl_secs?: number,
     *   endpoint?: string,
     *   relay_url?: string,
     *   display_name?: string,
     *   github_username?: string,
     *   project_id?: string,
     *   include_pair_code?: boolean,
     * }} [params]
     */
    authExport(params = {}) {
      if (!hasValidTokenPresent()) return Promise.resolve(buildMissingTokenResult());
      if (Object.hasOwn(params ?? {},'bound_mode')) {
        const parsed=boundAuthRequest(params);
        return parsed.ok === false ? Promise.resolve(parsed) : requestJson('POST','/v1/auth/export',parsed.body);
      }
      const format = nonEmptyString(params?.format);
      if (format && !['md', 'txt', 'json'].includes(format)) {
        return Promise.resolve({
          ok: false,
          status: 400,
          body: { ok: false, error: 'invalid_request', message: "format must be 'md', 'txt', or 'json'" },
          data: null,
          error: 'invalid_request',
        });
      }
      const body = {};
      if (format) body.format = format;
      const ttlSecs = Number(params?.ttl_secs);
      if (params?.ttl_secs !== undefined && (!Number.isFinite(ttlSecs) || ttlSecs <= 0)) {
        return Promise.resolve({
          ok: false,
          status: 400,
          body: { ok: false, error: 'invalid_request', message: 'ttl_secs must be a positive number' },
          data: null,
          error: 'invalid_request',
        });
      }
      if (Number.isFinite(ttlSecs) && ttlSecs > 0) body.ttl_secs = Math.floor(ttlSecs);
      for (const field of ['endpoint', 'relay_url', 'display_name', 'github_username', 'project_id']) {
        const val = nonEmptyString(params?.[field]);
        if (val) body[field] = val;
      }
      if (typeof params?.include_pair_code === 'boolean') {
        body.include_pair_code = params.include_pair_code;
      }
      return requestJson('POST', '/v1/auth/export', body);
    },

    /**
     * Import signed peerpact-auth card via `POST /v1/auth/import`.
     *
     * @param {{ content?: string, role?: 'observer' | 'collaborator' | 'owner', accept_pair?: boolean }} [params]
     */
    authImport(params = {}) {
      if (!hasValidTokenPresent()) return Promise.resolve(buildMissingTokenResult());
      if (Object.hasOwn(params ?? {},'bound_mode')) {
        const parsed=boundAuthRequest(params,true);
        return parsed.ok === false ? Promise.resolve(parsed) : requestJson('POST','/v1/auth/import',parsed.body);
      }
      const content = nonEmptyString(params?.content);
      if (!content) {
        return Promise.resolve({
          ok: false,
          status: 400,
          body: { ok: false, error: 'invalid_request', message: 'content is required' },
          data: null,
          error: 'invalid_request',
        });
      }
      const role = nonEmptyString(params?.role);
      if (role && !['observer', 'collaborator', 'owner'].includes(role)) {
        return Promise.resolve({
          ok: false,
          status: 400,
          body: { ok: false, error: 'invalid_request', message: "role must be 'observer', 'collaborator', or 'owner'" },
          data: null,
          error: 'invalid_request',
        });
      }
      const body = { content };
      const projectId = nonEmptyString(params?.project_id);
      if (projectId) body.project_id = projectId;
      if (role) body.role = role;
      if (typeof params?.accept_pair === 'boolean') body.accept_pair = params.accept_pair;
      return requestJson('POST', '/v1/auth/import', body);
    },

    /** The daemon selects the staged files and rechecks that work has drained. */
    applyPendingUpdate(params = {}) {
      if (!params || typeof params !== 'object' || Array.isArray(params)) {
        return Promise.resolve({ ok: false, status: 400, body: { ok: false, error: 'invalid_params' } });
      }
      if (['source_dir', 'sourceDir', 'target_dir', 'targetDir'].some((key) => params[key] != null)) {
        return Promise.resolve({ ok: false, status: 403, body: { ok: false, error: 'forbidden' } });
      }
      return requestJson('POST', '/v1/version/apply', params, 30_000);
    },

    /** Request a single-use browser launch URL, never a permanent credential. */
    createUiLaunchTicket() {
      return requestJson('POST', '/v1/ui/ticket', {});
    },

    /** Request a single-use, short-TTL `ui-events` WebSocket ticket from Node only. */
    createUiEventsTicket() {
      return requestJson('POST', '/v1/ui/events-ticket', {});
    },

    /**
     * Long-poll the local UI invalidation stream (`GET /v1/events/next?audience=ui`).
     *
     * Never exposes the control credential. Accepts both `{ok:true,...}` and raw
     * event payloads from the daemon.
     */
    fetchEventsNext(params = {}, requestOptions = {}) {
      const query = new URLSearchParams();
      query.set('audience', 'ui');
      const since = Number(params?.since);
      query.set('since', Number.isFinite(since) && since >= 0 ? String(Math.floor(since)) : '0');
      const rawTimeout = Number(params?.timeout);
      const timeoutSec = Number.isFinite(rawTimeout) && rawTimeout >= 1
        ? Math.min(Math.floor(rawTimeout), MAX_EVENT_LONG_POLL_TIMEOUT_S)
        : MAX_EVENT_LONG_POLL_TIMEOUT_S;
      query.set('timeout', String(timeoutSec));
      const epoch = Number(params?.projection_epoch);
      if (Number.isSafeInteger(epoch) && epoch > 0) query.set('projection_epoch', String(epoch));
      const pid = nonEmptyString(params?.project_id);
      if (pid) query.set('project_id', pid);
      const reqTimeoutMs = (timeoutSec + 10) * 1000;
      return requestJson('GET', `/v1/events/next?${query.toString()}`, undefined, reqTimeoutMs, { ...requestOptions, allowBareEnvelope: true });
    },

    /** Drain retained UI invalidations after `since` (`GET /v1/events/pending?audience=ui`). */
    fetchEventsPending(params = {}, requestOptions = {}) {
      const query = new URLSearchParams();
      query.set('audience', 'ui');
      const since = Number(params?.since);
      query.set('since', Number.isFinite(since) && since >= 0 ? String(Math.floor(since)) : '0');
      const limit = Number(params?.limit);
      if (Number.isFinite(limit) && limit >= 1) {
        query.set('limit', String(Math.min(Math.floor(limit), 128)));
      }
      const pid = nonEmptyString(params?.project_id);
      if (pid) query.set('project_id', pid);
      return requestJson('GET', `/v1/events/pending?${query.toString()}`, undefined, undefined, { ...requestOptions, allowBareEnvelope: true });
    },

    /** Fetch cached version & changelog info from `GET /v1/version`. */
    getVersion() {
      return requestJson('GET', '/v1/version');
    },

    /**
     * Force-refresh version check via `POST /v1/version/check`.
     */
    checkVersion() {
      if (!hasValidTokenPresent()) return Promise.resolve(buildMissingTokenResult());
      return requestJson('POST', '/v1/version/check', {}, 12_000);
    },
  };
}
