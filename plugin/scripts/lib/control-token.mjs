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
 * Build Authorization header object for loopback node requests.
 *
 * @param {{ token?: string | null, env?: Record<string, string | undefined>, dataDir?: string }} [options]
 * @returns {{ Authorization: string } | Record<string, never>} Header map.
 */
export function controlAuthHeaders(options = {}) {
  const tok = resolveControlToken(options);
  return tok ? { Authorization: `Bearer ${tok}` } : {};
}
