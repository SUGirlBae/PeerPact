// Pure helpers for the `PreToolUse` file-lease guard in `wait-event.mjs`.
//
// The node keys leases by canonical POSIX workspace-relative path
// (`peerpact_proto::canonical_lease_key`). The host reports file-edit tool calls
// with absolute paths, so the guard has to map one onto the other before it can
// compare anything.

import path from 'node:path';

/** File-edit tools the guard looks at. Anything else is ignored. */
export const GUARDED_TOOLS = Object.freeze([
  'write_file',
  'edit_file',
  'apply_edits',
  'mcp_agy-fast_fast_apply_edits',
  'write_to_file',
  'replace_file_content',
  'multi_replace_file_content',
]);

const TARGET_KEYS = Object.freeze([
  'TargetFile', 'target_file', 'AbsolutePath', 'file_path', 'Path', 'path', 'filePath',
]);

function resolveEditTarget(target, cwd) {
  if (typeof cwd !== 'string' || cwd.trim() === '') return target;
  const base = cwd.trim();
  const windows = base.includes('\\') || /^[A-Za-z]:[\\/]/.test(base) || /^[A-Za-z]:[\\/]/.test(target);
  const fsPath = windows ? path.win32 : path.posix;
  return fsPath.resolve(base, target);
}

/**
 * Every file a guarded tool call intends to write, in stable argument order.
 * Multi-edit entries are resolved against the tool's own `args.cwd` when given.
 *
 * @param {unknown} toolCall `toolCall` object from the hook payload.
 * @returns {string[]} Raw or edit-cwd-resolved target paths.
 */
export function leaseTargetPaths(toolCall) {
  if (!toolCall || typeof toolCall !== 'object') return [];
  const name = typeof toolCall.name === 'string' ? toolCall.name.trim() : '';
  if (!GUARDED_TOOLS.includes(name)) return [];
  const args = toolCall.args && typeof toolCall.args === 'object' && !Array.isArray(toolCall.args)
    ? toolCall.args
    : {};
  const targets = [];
  const add = (value, resolveAgainstCwd = false) => {
    if (typeof value !== 'string' || value.trim() === '') return;
    const raw = value.trim();
    const target = resolveAgainstCwd ? resolveEditTarget(raw, args.cwd) : raw;
    if (!targets.includes(target)) targets.push(target);
  };
  for (const key of TARGET_KEYS) add(args[key]);
  if (Array.isArray(args.edits)) {
    for (const edit of args.edits) {
      if (!edit || typeof edit !== 'object' || Array.isArray(edit)) continue;
      for (const key of TARGET_KEYS) add(edit[key], true);
    }
  }
  return targets;
}

/**
 * The first file a guarded tool call intends to write (legacy single-target API).
 *
 * @param {unknown} toolCall `toolCall` object from the hook payload.
 * @returns {string | null} Raw target path, or `null` for unguarded/malformed calls.
 */
export function leaseTargetPath(toolCall) {
  return leaseTargetPaths(toolCall)[0] ?? null;
}

function toPosix(value) {
  return value.replace(/\\/g, '/');
}

/**
 * Convert a tool target into a workspace-relative POSIX key.
 *
 * Absolute paths are made relative to the first containing workspace root.
 * Relative targets resolve against an absolute hook cwd when available.
 * Paths outside every root, or empty/escaping relative keys, yield `null`.
 *
 * @param {string} target Raw path from the tool call.
 * @param {string[]} roots Candidate workspace roots.
 * @param {{ cwd?: string }} [options] Hook working directory.
 * @returns {string | null} Relative POSIX key.
 */
export function toLeaseKey(target, roots = [], options = {}) {
  if (typeof target !== 'string' || target.trim() === '') return null;
  const isAbsolute = (value) => value.startsWith('/') || /^[A-Za-z]:\//.test(value);
  const normalize = (value) => {
    const drive = /^[A-Za-z]:/.exec(value)?.[0] ?? '';
    return drive + path.posix.normalize(value.slice(drive.length));
  };
  let raw = toPosix(target.trim());
  const cwd = typeof options.cwd === 'string' ? toPosix(options.cwd.trim()) : '';
  if (!isAbsolute(raw) && isAbsolute(cwd)) raw = `${cwd}/${raw}`;
  raw = normalize(raw);
  let relative = raw;

  if (isAbsolute(raw)) {
    relative = null;
    for (const root of roots) {
      if (typeof root !== 'string' || root.trim() === '') continue;
      const rootPosix = normalize(toPosix(root.trim()));
      if (!isAbsolute(rootPosix)) continue;
      const prefix = `${rootPosix.replace(/\/+$/, '')}/`;
      if (raw.toLowerCase().startsWith(prefix.toLowerCase())) {
        relative = raw.slice(prefix.length);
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
