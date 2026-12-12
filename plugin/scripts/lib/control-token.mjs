// Shared control.token resolver for loopback HTTP requests to 127.0.0.1:8787.
//
// Precedence:
//   1. explicit `options.token` (including '' to opt out)
//   2. `env.PEERPACT_CONTROL_TOKEN` (including '' to opt out without disk I/O)
//   3. `<data_dir>/control.token` (utf8, trimmed)
//
// Never log or serialize the resolved token outside Authorization headers.

import { readFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { isIP } from 'node:net';

/**
 * Resolve the PeerPact data directory from environment variables.
 *
 * Precedence: `PEERPACT_DATA_DIR` > `PEERPACT_HOME` > `path.join(USERPROFILE || HOME || os.homedir(), '.peerpact')`.
 *
 * @param {Record<string, string | undefined>} [env] Environment map.
 * @returns {string} Resolved data directory path.
 */
export function resolveDataDir(env = process.env) {
  const e = env && typeof env === 'object' ? env : process.env;
  if (typeof e.PEERPACT_DATA_DIR === 'string' && e.PEERPACT_DATA_DIR.trim() !== '') {
    return e.PEERPACT_DATA_DIR.trim();
  }
  if (typeof e.PEERPACT_HOME === 'string' && e.PEERPACT_HOME.trim() !== '') {
    return e.PEERPACT_HOME.trim();
  }
  const home = (typeof e.USERPROFILE === 'string' && e.USERPROFILE.trim() !== '' ? e.USERPROFILE.trim() : '')
    || (typeof e.HOME === 'string' && e.HOME.trim() !== '' ? e.HOME.trim() : '')
    || os.homedir();
  return path.join(home, '.peerpact');
}

/**
 * Resolve the loopback control bearer token.
 *
 * Passing `token: ''` or `PEERPACT_CONTROL_TOKEN=""` explicitly opts out without
 * reading `<data_dir>/control.token` from disk.
 *
 * @param {{ token?: string | null, env?: Record<string, string | undefined>, dataDir?: string }} [options]
 * @returns {string | null} Trimmed token, or `null` when absent/opted-out/unreadable.
 */
export function resolveControlToken(options = {}) {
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
    : resolveDataDir(env);
  try {
    const raw = readFileSync(path.join(dir, 'control.token'), 'utf8').trim();
    return raw || null;
  } catch {
    return null;
  }
}

/**
 * True when `host` names this machine's loopback interface (`localhost`,
 * `127.0.0.0/8`, `::1`, or an IPv4-mapped loopback). Accepts a bare hostname,
 * a bracketed IPv6 literal, or `host:port`.
 *
 * @param {unknown} host Hostname or IP literal.
 * @returns {boolean} Whether the host is loopback.
 */
export function isLoopbackHost(host) {
  if (typeof host !== 'string') return false;
  let h = host.trim().toLowerCase();
  if (h === '') return false;
  if (h.startsWith('[')) {
    const end = h.indexOf(']');
    if (end === -1 || !/^(?::\d{1,5})?$/.test(h.slice(end + 1))) return false;
    h = h.slice(1, end);
  } else if ((h.match(/:/g) || []).length === 1) {
    const colon = h.indexOf(':');
    if (!/^\d{1,5}$/.test(h.slice(colon + 1))) return false;
    h = h.slice(0, colon);
  }
  if (h.endsWith('.')) h = h.slice(0, -1);
  if (h === 'localhost') return true;
  if (h === '::1' || h === '0:0:0:0:0:0:0:1') return true;
  const mapped = /^::ffff:(?:(\d{1,3}(?:\.\d{1,3}){3})|([0-9a-f]{1,4}):([0-9a-f]{1,4}))$/.exec(h);
  if (mapped) {
    if (mapped[1]) h = mapped[1];
    else return (parseInt(mapped[2], 16) >> 8) === 127;
  }
  if (isIP(h) !== 4) return false;
  return Number(h.split('.')[0]) === 127;
}

function destinationIsLoopback(options) {
  if (options.host !== undefined && !isLoopbackHost(options.host)) return false;
  if (options.url !== undefined) {
    try {
      const parsed = options.url instanceof URL ? options.url : new URL(String(options.url));
      if (!isLoopbackHost(parsed.hostname)) return false;
    } catch {
      return false;
    }
  }
  return true;
}

/**
 * Build Authorization header object for loopback node requests.
 *
 * When the caller supplies the destination (`host` and/or `url`) and it is not
 * loopback, the bearer token is withheld unless `allowNonLoopback === true`.
 * Callers that supply neither keep the legacy behaviour.
 *
 * @param {{ token?: string | null, env?: Record<string, string | undefined>, dataDir?: string,
 *   host?: string, url?: string | URL, allowNonLoopback?: boolean }} [options]
 * @returns {{ Authorization: string } | Record<string, never>} Header map.
 */
export function controlAuthHeaders(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  if (opts.allowNonLoopback !== true && !destinationIsLoopback(opts)) return {};
  const tok = resolveControlToken(opts);
  return tok ? { Authorization: `Bearer ${tok}` } : {};
}
