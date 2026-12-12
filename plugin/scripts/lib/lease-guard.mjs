// Pure helpers for the `PreToolUse` file-lease guard in `wait-event.mjs`.
//
// The node keys leases by canonical POSIX workspace-relative path
// (`peerpact_proto::canonical_lease_key`). The host reports file-edit tool calls
// with absolute paths, so the guard has to map one onto the other before it can
// compare anything.

import path from 'node:path';

/** File-edit tools the guard looks at. Anything else is ignored. */
export const GUARDED_TOOLS = Object.freeze([
  'write_to_file',
  'replace_file_content',
  'multi_replace_file_content',
]);

const TARGET_KEYS = ['TargetFile', 'target_file', 'AbsolutePath', 'file_path', 'path'];

/**
 * The file a guarded tool call intends to write.
 *
 * @param {unknown} toolCall `toolCall` object from the hook payload.
 * @returns {string | null} Raw target path, or `null` for unguarded/malformed calls.
 */
export function leaseTargetPath(toolCall) {
  if (!toolCall || typeof toolCall !== 'object') return null;
  const name = typeof toolCall.name === 'string' ? toolCall.name.trim() : '';
  if (!GUARDED_TOOLS.includes(name)) return null;
  const args = toolCall.args && typeof toolCall.args === 'object' ? toolCall.args : {};
  for (const key of TARGET_KEYS) {
    const value = args[key];
    if (typeof value === 'string' && value.trim() !== '') return value.trim();
  }
  return null;
}

function toPosix(value) {
  return value.replace(/\\/g, '/');
}

/**
 * Convert a tool target into a workspace-relative POSIX key.
 *
 * Absolute paths are made relative to the first root that contains them (roots
 * are the hook payload's `cwd` and `workspacePaths`); relative paths are
 * normalised in place. A path that escapes every root, or that normalises to
 * nothing, yields `null` so the guard stays out of the way.
 *
 * @param {string} target Raw path from the tool call.
 * @param {string[]} roots Candidate workspace roots.
 * @returns {string | null} Relative POSIX key.
 */
export function toLeaseKey(target, roots = []) {
  if (typeof target !== 'string' || target.trim() === '') return null;
  const raw = toPosix(target.trim());
  const isAbsolute = raw.startsWith('/') || /^[A-Za-z]:\//.test(raw);
  let relative = raw;

  if (isAbsolute) {
    relative = null;
    for (const root of roots) {
      if (typeof root !== 'string' || root.trim() === '') continue;
      const rootPosix = toPosix(root.trim()).replace(/\/+$/, '');
      if (rootPosix === '') continue;
      const lowerRaw = raw.toLowerCase();
      const lowerRoot = rootPosix.toLowerCase();
      if (lowerRaw.startsWith(`${lowerRoot}/`)) {
        relative = raw.slice(rootPosix.length + 1);
        break;
      }
    }
    if (relative === null) return null;
  }

  const normalized = path.posix.normalize(relative);
  if (normalized === '.' || normalized === '' || normalized.startsWith('../') || normalized === '..') {
    return null;
  }
  return normalized.replace(/^\.\//, '').replace(/\/+$/, '') || null;
}

/**
 * Find a peer-held lease covering `key`.
 *
 * A lease covers its exact path and, when it names a directory, everything under
 * it. Comparison is case-insensitive because peers include Windows machines.
 * Leases held by this node and already-expired leases never conflict.
 *
 * @param {unknown} leases `leases` array from `GET /v1/deck`.
 * @param {string} key Relative POSIX key of the file about to be written.
 * @param {{ selfFp?: string, now?: number, projectId?: string }} [options] Context.
 * @returns {Record<string, unknown> | null} The conflicting lease, if any.
 */
export function findLeaseConflict(leases, key, options = {}) {
  if (!Array.isArray(leases) || typeof key !== 'string' || key === '') return null;
  const selfFp = typeof options.selfFp === 'string' ? options.selfFp.trim().toLowerCase() : '';
  const lowerKey = key.toLowerCase();
  const now = Number.isFinite(options.now) ? options.now : null;

  for (const lease of leases) {
    if (!lease || typeof lease !== 'object') continue;
    const rel = typeof lease.rel_path === 'string' ? toPosix(lease.rel_path).replace(/\/+$/, '').toLowerCase() : '';
    const holder = typeof lease.holder_fp === 'string' ? lease.holder_fp.trim().toLowerCase() : '';
    if (rel === '' || holder === '') continue;
    if (selfFp !== '' && holder === selfFp) continue;
    if (options.projectId && typeof lease.project_id === 'string'
      && lease.project_id !== '' && lease.project_id !== options.projectId) continue;
    if (now !== null && Number.isFinite(lease.expires_at) && lease.expires_at <= now) continue;
    if (lowerKey === rel || lowerKey.startsWith(`${rel}/`)) return lease;
  }
  return null;
}

function cleanLabel(value, max) {
  const text = typeof value === 'string' ? value : '';
  // eslint-disable-next-line no-control-regex
  const stripped = text.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
  return stripped.length > max ? `${stripped.slice(0, max - 1)}…` : stripped;
}

/**
 * Build the strict `PreToolUse` hook result for a conflict.
 *
 * The peer's display name is peer-controlled, so it is flattened to one short
 * line before it goes anywhere near the agent.
 *
 * @param {Record<string, unknown>} lease Conflicting lease.
 * @param {string} key Relative key of the file.
 * @param {{ peers?: unknown, mode?: string }} [options] Peer list for names; `mode` is `ask` or `deny`.
 * @returns {{ decision: string, reason: string }} Hook result.
 */
export function leaseDecision(lease, key, options = {}) {
  const holder = typeof lease.holder_fp === 'string' ? lease.holder_fp : '';
  let name = '';
  if (Array.isArray(options.peers)) {
    const peer = options.peers.find((p) => p && typeof p === 'object'
      && typeof p.fingerprint === 'string' && p.fingerprint.toLowerCase() === holder.toLowerCase());
    if (peer) name = cleanLabel(peer.display_name ?? peer.name ?? peer.alias, 48);
  }
  const who = name !== '' ? `${name} (${cleanLabel(holder, 12)})` : cleanLabel(holder, 12) || 'another peer';
  const reasonText = cleanLabel(lease.reason, 80);
  const until = Number.isFinite(lease.expires_at)
    ? ` until ${new Date(lease.expires_at).toISOString()}`
    : '';
  const why = reasonText !== '' ? ` Reason: ${reasonText}.` : '';
  return {
    decision: options.mode === 'deny' ? 'deny' : 'ask',
    reason: `PeerPact: ${cleanLabel(key, 160)} is leased by ${who}${until}.${why} `
      + 'Ask on the board, wait for the lease to be released, or pick another path before editing.',
  };
}
