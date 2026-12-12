#!/usr/bin/env node
// Zero-dependency Node ESM newline-delimited JSON-RPC 2.0 stdio <-> Streamable
// HTTP MCP bridge (`http://127.0.0.1:8787/mcp`).
//
// Logs go strictly to stderr; stdout carries only newline-delimited JSON-RPC
// 2.0 messages so MCP stdio hosts never see non-JSON output.

import http from 'node:http';
import https from 'node:https';
import readline from 'node:readline';
import { isMainModule } from './lib/is-main.mjs';
import { controlAuthHeaders } from './lib/control-token.mjs';

export const DEFAULT_MCP_URL = 'http://127.0.0.1:8787/mcp';
export const DEFAULT_TIMEOUT_MS = 250_000;
export const MAX_RESPONSE_BYTES = 1024 * 1024;

/**
 * Resolve the target MCP HTTP URL from CLI args, environment, or default.
 *
 * @param {string[]} [argv] CLI args after script name.
 * @param {Record<string, string | undefined>} [env] Environment map.
 * @returns {string} Resolved URL.
 */
export function resolveMcpUrl(argv = [], env = process.env) {
  const args = Array.isArray(argv) ? argv : [];
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--url' && typeof args[i + 1] === 'string' && args[i + 1].trim() !== '') {
      return args[i + 1].trim();
    }
    if (args[i].startsWith('--url=')) {
      const value = args[i].slice('--url='.length).trim();
      if (value !== '') return value;
    }
  }
  if (env && typeof env.PEERPACT_MCP_URL === 'string' && env.PEERPACT_MCP_URL.trim() !== '') {
    return env.PEERPACT_MCP_URL.trim();
  }
  const host = env && typeof env.PEERPACT_HOST === 'string' && env.PEERPACT_HOST.trim() !== ''
    ? env.PEERPACT_HOST.trim()
    : '127.0.0.1';
  const portRaw = Number(env && env.PEERPACT_PORT_MCP);
  const port = Number.isInteger(portRaw) && portRaw > 0 && portRaw <= 65535 ? portRaw : 8787;
  return `http://${host}:${port}/mcp`;
}

/**
 * Parse bridge CLI arguments.
 *
 * @param {string[]} [argv] Arguments after script name.
 * @param {Record<string, string | undefined>} [env] Environment map.
 * @returns {{ url: string, timeoutMs: number, help: boolean }} Options.
 */
export function parseBridgeArgs(argv = [], env = process.env) {
  const args = Array.isArray(argv) ? argv : [];
  const url = resolveMcpUrl(args, env);
  let timeoutMs = DEFAULT_TIMEOUT_MS;
  const tIdx = args.indexOf('--timeout-ms');
  if (tIdx !== -1) {
    const parsed = Number(args[tIdx + 1]);
    if (Number.isInteger(parsed) && parsed > 0) timeoutMs = parsed;
  }
  return {
    url,
    timeoutMs,
    help: args.includes('--help') || args.includes('-h'),
  };
}

/**
 * Send one JSON-RPC request object to the Streamable HTTP MCP endpoint.
 *
 * @param {string} url Target `/mcp` URL.
 * @param {unknown} payload JSON-RPC payload.
 * @param {{ timeoutMs?: number }} [options] Request options.
 * @returns {Promise<{ status: number, body: string }>} HTTP status & text.
 */
export function postJsonRpc(url, payload, options = {}) {
  const timeoutMs = Number.isInteger(options.timeoutMs) && options.timeoutMs > 0
    ? options.timeoutMs
    : DEFAULT_TIMEOUT_MS;

  const maxBytes = MAX_RESPONSE_BYTES;

  return new Promise((resolve, reject) => {
    let settled = false;
    let deadline = null;
    let req = null;
    // Single completion path: settle once and clear the wall-clock timer.
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      if (deadline) clearTimeout(deadline);
      fn(value);
    };

    let target;
    try {
      target = new URL(url);
    } catch (err) {
      finish(reject, err);
      return;
    }

    const transport = target.protocol === 'https:' ? https : http;
    const body = JSON.stringify(payload);
    const port = target.port !== ''
      ? Number(target.port)
      : (target.protocol === 'https:' ? 443 : 80);

    req = transport.request(
      {
        host: target.hostname,
        port,
        method: 'POST',
        path: `${target.pathname}${target.search}`,
        headers: {
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          'content-length': String(Buffer.byteLength(body, 'utf8')),
          ...controlAuthHeaders({
            token: options.token,
            env: options.env ?? process.env,
            dataDir: options.dataDir,
            url: target.href,
            allowNonLoopback: options.allowNonLoopback,
          }),
        },
      },
      (res) => {
        let raw = '';
        let bytes = 0;
        res.setEncoding('utf8');
        res.on('data', (chunk) => {
          bytes += Buffer.byteLength(chunk, 'utf8');
          if (bytes > maxBytes) {
            finish(reject, new Error('response_too_large'));
            res.destroy();
            req.destroy();
            return;
          }
          raw += chunk;
        });
        res.on('error', (err) => finish(reject, err));
        res.on('end', () => finish(resolve, { status: res.statusCode ?? 0, body: raw }));
      },
    );

    deadline = setTimeout(() => {
      finish(reject, new Error(`timeout after ${timeoutMs}ms`));
      req.destroy();
    }, timeoutMs);
    req.on('error', (err) => finish(reject, err));
    req.write(body);
    req.end();
  });
}

function jsonRpcError(id, code, message, data) {
  const error = { code, message };
  if (data !== undefined) error.data = data;
  return { jsonrpc: '2.0', id: id ?? null, error };
}

function parseMaybeSseJson(raw) {
  const trimmed = raw.trim();
  if (trimmed === '') return null;
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    return JSON.parse(trimmed);
  }
  // Streamable HTTP servers may reply with `data: {...}` SSE lines.
  const dataLines = trimmed
    .split(/\r?\n/)
    .filter((line) => line.startsWith('data:'))
    .map((line) => line.slice(5).trim())
    .filter((line) => line !== '' && line !== '[DONE]');
  if (dataLines.length > 0) {
    return JSON.parse(dataLines[dataLines.length - 1]);
  }
  return JSON.parse(trimmed);
}

/**
 * Process a single newline-delimited JSON-RPC 2.0 line.
 *
 * Returns `null` for empty lines or JSON-RPC notifications (such as
 * `notifications/initialized`) which must not emit a response.
 *
 * @param {string} line Raw input line.
 * @param {{ url?: string, timeoutMs?: number, post?: Function }} [options] Bridge options.
 * @returns {Promise<object | null>} JSON-RPC response object or `null`.
 */
export async function handleJsonRpcLine(line, options = {}) {
  const trimmed = typeof line === 'string' ? line.trim() : '';
  if (trimmed === '') return null;

  let req;
  try {
    req = JSON.parse(trimmed);
  } catch (err) {
    return jsonRpcError(null, -32700, 'Parse error', {
      detail: err instanceof Error ? err.message : String(err),
    });
  }

  if (!req || typeof req !== 'object' || Array.isArray(req)) {
    return jsonRpcError(null, -32600, 'Invalid Request');
  }

  const hasId = Object.prototype.hasOwnProperty.call(req, 'id') && req.id !== undefined;
  const method = typeof req.method === 'string' ? req.method : '';

  // JSON-RPC 2.0 notifications carry no `id` and expect no reply.
  if (!hasId || method === 'notifications/initialized' || method.startsWith('notifications/')) {
    if (!hasId) return null;
  }

  const url = typeof options.url === 'string' && options.url !== '' ? options.url : DEFAULT_MCP_URL;
  const post = typeof options.post === 'function' ? options.post : postJsonRpc;

  try {
    const postOpts = { timeoutMs: options.timeoutMs };
    if (options.token !== undefined) postOpts.token = options.token;
    if (options.env !== undefined) postOpts.env = options.env;
    if (options.dataDir !== undefined) postOpts.dataDir = options.dataDir;
    if (options.allowNonLoopback !== undefined) postOpts.allowNonLoopback = options.allowNonLoopback;
    const res = await post(url, req, postOpts);
    if (res.status < 200 || res.status > 299) {
      return jsonRpcError(req.id, -32000, `PeerPact MCP endpoint returned HTTP ${res.status}`, {
        url,
        status: res.status,
      });
    }
    const parsed = parseMaybeSseJson(res.body);
    if (!parsed || typeof parsed !== 'object') {
      return jsonRpcError(req.id, -32000, 'PeerPact MCP endpoint returned empty response', { url });
    }
    return parsed;
  } catch (err) {
    return jsonRpcError(
      req.id,
      -32000,
      `PeerPact node unreachable: ${err instanceof Error ? err.message : String(err)}`,
      { url },
    );
  }
}

/**
 * Create a stdio JSON-RPC 2.0 bridge attached to `input` and `output` streams.
 *
 * @param {{ input?: NodeJS.ReadableStream, output?: NodeJS.WritableStream,
 *   error?: NodeJS.WritableStream, url?: string, timeoutMs?: number, post?: Function }} [options]
 * @returns {{ close: () => void, closed: Promise<void> }} Bridge controller.
 */
export function createStdioBridge(options = {}) {
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const error = options.error ?? process.stderr;
  const url = options.url ?? DEFAULT_MCP_URL;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const post = options.post ?? postJsonRpc;

  const lineOpts = { url, timeoutMs, post };
  if (options.token !== undefined) lineOpts.token = options.token;
  if (options.env !== undefined) lineOpts.env = options.env;
  if (options.dataDir !== undefined) lineOpts.dataDir = options.dataDir;

  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  let chain = Promise.resolve();

  rl.on('line', (line) => {
    chain = chain.then(async () => {
      try {
        const reply = await handleJsonRpcLine(line, lineOpts);
        if (reply !== null) {
          output.write(`${JSON.stringify(reply)}\n`);
        }
      } catch (err) {
        error.write(
          `${JSON.stringify({ event: 'mcp_stdio_bridge.error', detail: err instanceof Error ? err.message : String(err) })}\n`,
        );
      }
    });
  });

  const closed = new Promise((resolve) => {
    rl.once('close', () => {
      chain.finally(resolve);
    });
  });

  return {
    close: () => rl.close(),
    closed,
  };
}

async function main() {
  const opts = parseBridgeArgs(process.argv.slice(2));
  if (opts.help) {
    process.stderr.write(
      'usage: node mcp-stdio-bridge.mjs [--url http://127.0.0.1:8787/mcp] [--timeout-ms 250000]\n',
    );
    return;
  }
  const bridge = createStdioBridge({ url: opts.url, timeoutMs: opts.timeoutMs });
  await bridge.closed;
}

const invokedDirectly = isMainModule(import.meta.url);
if (invokedDirectly) {
  main().catch((err) => {
    process.stderr.write(
      `${JSON.stringify({ event: 'mcp_stdio_bridge.fatal', detail: err instanceof Error ? err.message : String(err) })}\n`,
    );
    process.exitCode = 1;
  });
}
