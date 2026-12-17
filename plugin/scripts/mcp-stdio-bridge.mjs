#!/usr/bin/env node
// Zero-dependency Node ESM newline-delimited JSON-RPC 2.0 stdio <-> Streamable
// HTTP MCP bridge (`http://127.0.0.1:8787/mcp`).
//
// Logs go strictly to stderr; stdout carries only newline-delimited JSON-RPC
// 2.0 messages so MCP stdio hosts never see non-JSON output.

import http from 'node:http';
import https from 'node:https';
import { spawn as spawnProcess } from 'node:child_process';
import { existsSync } from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { isMainModule } from './lib/is-main.mjs';
import { controlAuthHeaders } from './lib/control-token.mjs';

export const DEFAULT_MCP_URL = 'http://127.0.0.1:8787/mcp';
export const DEFAULT_TIMEOUT_MS = 250_000;
export const MAX_RESPONSE_BYTES = 1024 * 1024;
export const AUTO_START_TIMEOUT_MS = 4_000;
const AUTO_START_POLL_INTERVAL_MS = 100;

function diagnostic(error, event, detail) {
  if (!error || typeof error.write !== 'function') return;
  error.write(`${JSON.stringify({ event, detail: String(detail) })}\n`);
}

function connectionRefused(err) {
  return err?.code === 'ECONNREFUSED'
    || (err instanceof Error && err.message.includes('ECONNREFUSED'));
}

/** Resolve a node executable from PATH and the two standard install locations. */
export function resolvePeerPactNodeBinary(options = {}) {
  const env = options.env && typeof options.env === 'object' ? options.env : process.env;
  const platform = options.platform ?? process.platform;
  const executable = platform === 'win32' ? 'peerpact-node.exe' : 'peerpact-node';
  const delimiter = platform === 'win32' ? ';' : ':';
  const pathValue = env.PATH ?? env.Path ?? env.pAtH ?? '';
  const directories = typeof pathValue === 'string' ? pathValue.split(delimiter).filter(Boolean) : [];
  const homeDir = typeof options.homeDir === 'string' && options.homeDir.trim() !== ''
    ? options.homeDir.trim()
    : os.homedir();
  if (homeDir) directories.push(path.join(homeDir, '.cargo', 'bin'));
  if (typeof env.LOCALAPPDATA === 'string' && env.LOCALAPPDATA.trim() !== '') {
    directories.push(path.join(env.LOCALAPPDATA.trim(), 'PeerPact', 'bin'));
  }
  const seen = new Set();
  for (const directory of directories) {
    const candidate = path.join(directory, executable);
    if (seen.has(candidate)) continue;
    seen.add(candidate);
    if (existsSync(candidate)) return candidate;
  }
  return executable;
}

/** Poll only the TCP listener; the initialize JSON-RPC request itself retries once. */
export async function waitForMcpReady(url, options = {}) {
  const timeoutMs = Number.isInteger(options.timeoutMs) && options.timeoutMs > 0
    ? Math.min(options.timeoutMs, AUTO_START_TIMEOUT_MS)
    : AUTO_START_TIMEOUT_MS;
  let target;
  try {
    target = new URL(url);
  } catch {
    return false;
  }
  const host = target.hostname.replace(/^\[|\]$/g, '');
  const port = target.port !== '' ? Number(target.port) : (target.protocol === 'https:' ? 443 : 80);
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const remaining = deadline - Date.now();
    const listening = await new Promise((resolve) => {
      let settled = false;
      let timer = null;
      const socket = net.connect({ host, port });
      const finish = (ready) => {
        if (settled) return;
        settled = true;
        if (timer !== null) clearTimeout(timer);
        socket.destroy();
        resolve(ready);
      };
      socket.once('connect', () => finish(true));
      socket.once('error', () => finish(false));
      timer = setTimeout(() => finish(false), Math.min(250, remaining));
    });
    if (listening) return true;
    const delay = Math.min(AUTO_START_POLL_INTERVAL_MS, deadline - Date.now());
    if (delay <= 0) break;
    await new Promise((resolve) => setTimeout(resolve, delay));
  }
  return false;
}

async function launchDefaultNode(url, options, error) {
  const env = options.env && typeof options.env === 'object' ? options.env : process.env;
  const binary = resolvePeerPactNodeBinary({
    env,
    homeDir: options.homeDir,
    platform: options.platform,
  });
  const spawn = typeof options.spawn === 'function' ? options.spawn : spawnProcess;
  try {
    const child = spawn(binary, ['serve'], {
      shell: false,
      detached: true,
      stdio: 'ignore',
      windowsHide: true,
      env,
    });
    if (child && typeof child.once === 'function') {
      child.once('error', (err) => diagnostic(error, 'mcp_stdio_bridge.auto_start_error',
        err instanceof Error ? err.message : String(err)));
    }
    if (child && typeof child.unref === 'function') child.unref();
  } catch (err) {
    diagnostic(error, 'mcp_stdio_bridge.auto_start_error', err instanceof Error ? err.message : String(err));
    return false;
  }
  diagnostic(error, 'mcp_stdio_bridge.auto_start', `started ${binary}; waiting up to ${AUTO_START_TIMEOUT_MS}ms`);
  const wait = typeof options.waitForReady === 'function' ? options.waitForReady : waitForMcpReady;
  try {
    return await wait(url, { timeoutMs: AUTO_START_TIMEOUT_MS });
  } catch (err) {
    diagnostic(error, 'mcp_stdio_bridge.auto_start_error', err instanceof Error ? err.message : String(err));
    return false;
  }
}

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
 * Returns `null` for empty lines and after forwarding JSON-RPC notifications
 * (such as `notifications/initialized`), which never emit a stdio response.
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
  const isNotification = !hasId && method !== '';
  if (!hasId && !isNotification) return null;

  const url = typeof options.url === 'string' && options.url !== '' ? options.url : DEFAULT_MCP_URL;
  const post = typeof options.post === 'function' ? options.post : postJsonRpc;
  const error = options.error ?? process.stderr;
  const env = options.env && typeof options.env === 'object' ? options.env : process.env;

  try {
    const postOpts = { timeoutMs: options.timeoutMs };
    if (options.token !== undefined) postOpts.token = options.token;
    if (options.env !== undefined) postOpts.env = options.env;
    if (options.dataDir !== undefined) postOpts.dataDir = options.dataDir;
    if (options.allowNonLoopback !== undefined) postOpts.allowNonLoopback = options.allowNonLoopback;
    const execute = () => post(url, req, postOpts);
    let res;
    try {
      res = await execute();
    } catch (err) {
      const autoStart = hasId && method === 'initialize' && url === DEFAULT_MCP_URL
        && options.autoStart !== false
        && !(typeof env.PEERPACT_AUTO_START_NODE === 'string' && env.PEERPACT_AUTO_START_NODE.trim() === '0')
        && connectionRefused(err);
      if (!autoStart) throw err;
      const ready = await launchDefaultNode(url, options, error);
      if (!ready) throw err;
      res = await execute();
    }
    if (res.status < 200 || res.status > 299) {
      if (isNotification) {
        diagnostic(error, 'mcp_stdio_bridge.notification_error', `PeerPact MCP endpoint returned HTTP ${res.status}`);
        return null;
      }
      return jsonRpcError(req.id, -32000, `PeerPact MCP endpoint returned HTTP ${res.status}`, {
        url,
        status: res.status,
      });
    }
    const body = typeof res.body === 'string' ? res.body : '';
    if (isNotification && body.trim() === '' && [200, 202, 204].includes(res.status)) return null;
    const parsed = parseMaybeSseJson(body);
    if (!parsed || typeof parsed !== 'object') {
      if (isNotification) return null;
      return jsonRpcError(req.id, -32000, 'PeerPact MCP endpoint returned empty response', { url });
    }
    return isNotification ? null : parsed;
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    if (isNotification) {
      diagnostic(error, 'mcp_stdio_bridge.notification_error', `PeerPact node unreachable: ${detail}`);
      return null;
    }
    return jsonRpcError(
      req.id,
      -32000,
      `PeerPact node unreachable: ${detail}`,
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

  const lineOpts = {
    url, timeoutMs, post, error,
    autoStart: options.autoStart,
    spawn: options.spawn,
    waitForReady: options.waitForReady,
    homeDir: options.homeDir,
    platform: options.platform,
  };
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
