// Per-conversation hook state for `wait-event.mjs`.
//
// Antigravity runs every hook as a fresh process, so anything that must survive
// between two hook invocations of one conversation lives in a small file:
//
//   - `seeded_at`: the conversation's event cursor was fast-forwarded once, so a
//     new conversation does not replay the node's whole event ring.
//   - `last_continued_seq`: the highest event seq a `Stop` hook already handed
//     back to the model, so a failed ack can never make it ask twice.
//
// The directory follows the hooks contract: `<artifactDirectoryPath>/scratch/`
// when the host supplies it, otherwise `$PEERPACT_HOOK_STATE_DIR`, otherwise a
// folder under the OS temp dir. Everything here fails soft: callers treat a
// `false`/`null` result as "no state available" and carry on.

import {
  closeSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/** A lock older than this is assumed to belong to a crashed hook and is taken over. */
export const LOCK_STALE_MS = 15_000;

/**
 * Accept only conversation ids that are safe as a file-name fragment and as a
 * node cursor key.
 *
 * @param {unknown} raw Candidate `conversationId` from the hook payload.
 * @returns {string | null} The trimmed id, or `null` when absent or unsafe.
 */
export function safeConversationId(raw) {
  if (typeof raw !== 'string') return null;
  const value = raw.trim();
  return /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(value) ? value : null;
}

/**
 * Pick the directory that holds hook state.
 *
 * @param {{ artifactDirectoryPath?: string, env?: Record<string, string | undefined>,
 *   override?: string }} [options] Inputs.
 * @returns {string} Directory path (not created here).
 */
export function resolveStateDir(options = {}) {
  if (typeof options.override === 'string' && options.override.trim() !== '') {
    return options.override.trim();
  }
  const env = options.env ?? process.env;
  if (env && typeof env.PEERPACT_HOOK_STATE_DIR === 'string' && env.PEERPACT_HOOK_STATE_DIR.trim() !== '') {
    return env.PEERPACT_HOOK_STATE_DIR.trim();
  }
  if (typeof options.artifactDirectoryPath === 'string' && options.artifactDirectoryPath.trim() !== '') {
    return path.join(options.artifactDirectoryPath.trim(), 'scratch');
  }
  return path.join(os.tmpdir(), 'peerpact-hooks');
}

function statePath(dir, conversationId) {
  return path.join(dir, `peerpact-hook-${conversationId}.json`);
}

function lockPath(dir, conversationId) {
  return path.join(dir, `peerpact-hook-${conversationId}.lock`);
}

/**
 * Read one conversation's state.
 *
 * @param {string} dir State directory.
 * @param {string} conversationId Safe conversation id.
 * @returns {{ ok: boolean, state: Record<string, unknown> | null }} `ok:false`
 *   means the directory is unusable; `state:null` with `ok:true` means "new".
 */
export function readConversationState(dir, conversationId) {
  try {
    const raw = readFileSync(statePath(dir, conversationId), 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return { ok: true, state: parsed };
    }
    return { ok: true, state: null };
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      // A missing file only counts as "new" if the directory itself is usable.
      try {
        mkdirSync(dir, { recursive: true });
        return { ok: true, state: null };
      } catch {
        return { ok: false, state: null };
      }
    }
    return { ok: false, state: null };
  }
}

/**
 * Atomically write one conversation's state.
 *
 * @param {string} dir State directory.
 * @param {string} conversationId Safe conversation id.
 * @param {Record<string, unknown>} state State to persist.
 * @returns {boolean} True when the write landed.
 */
export function writeConversationState(dir, conversationId, state) {
  try {
    mkdirSync(dir, { recursive: true });
    const target = statePath(dir, conversationId);
    const tmp = `${target}.tmp.${process.pid}`;
    writeFileSync(tmp, `${JSON.stringify({ ...state, updated_at: Date.now() })}\n`, 'utf8');
    renameSync(tmp, target);
    return true;
  } catch {
    return false;
  }
}

/**
 * Take the per-conversation lock with `O_EXCL`.
 *
 * Two `Stop` hooks for one conversation can overlap when the host retries; the
 * lock makes the second one back off instead of handing the same unread events
 * to the model twice.
 *
 * @param {string} dir State directory.
 * @param {string} conversationId Safe conversation id.
 * @param {{ staleMs?: number, now?: () => number }} [options] Overrides.
 * @returns {(() => void) | null} Release function, or `null` when held elsewhere.
 */
export function acquireConversationLock(dir, conversationId, options = {}) {
  const staleMs = Number.isInteger(options.staleMs) && options.staleMs > 0 ? options.staleMs : LOCK_STALE_MS;
  const now = typeof options.now === 'function' ? options.now : Date.now;
  const file = lockPath(dir, conversationId);
  try {
    mkdirSync(dir, { recursive: true });
  } catch {
    return null;
  }

  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const fd = openSync(file, 'wx');
      try {
        writeFileSync(fd, String(process.pid));
      } finally {
        closeSync(fd);
      }
      return () => {
        try {
          unlinkSync(file);
        } catch {
          // Already gone: nothing left to release.
        }
      };
    } catch (err) {
      if (!err || err.code !== 'EEXIST') return null;
      try {
        if (now() - statSync(file).mtimeMs > staleMs) {
          unlinkSync(file);
          continue;
        }
      } catch {
        // The holder released between our open and stat; retry once.
        continue;
      }
      return null;
    }
  }
  return null;
}
