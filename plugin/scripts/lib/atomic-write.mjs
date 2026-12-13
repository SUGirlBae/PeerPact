// Shared installer/state writes: exclusive sibling temp, atomic rename, cleanup.
import { closeSync, fsyncSync, lstatSync, openSync, readFileSync, renameSync, unlinkSync, writeSync } from 'node:fs';
import { randomUUID } from 'node:crypto';

/** Atomically replace a file without leaving a partial destination on failure. */
export function writeFileAtomic(filePath, data, options = {}) {
  const opts = typeof options === 'string' ? { encoding: options } : (options || {});
  let mode = opts.mode ?? 0o600;
  if (opts.preserveMode !== false && opts.mode === undefined) {
    try { mode = lstatSync(filePath).mode & 0o777; } catch (err) {
      if (err?.code !== 'ENOENT') throw err;
    }
  }
  const buffer = typeof data === 'string' ? Buffer.from(data, opts.encoding || 'utf8') : Buffer.from(data);
  const tempPath = `${filePath}.tmp.${process.pid}.${randomUUID()}`;
  let fd = null;
  let created = false;
  try {
    // A conflicting temp must never be opened or removed by this writer.
    fd = openSync(tempPath, 'wx', mode);
    created = true;
    let offset = 0;
    while (offset < buffer.length) {
      const written = writeSync(fd, buffer, offset, buffer.length - offset);
      if (written === 0) throw new Error('Atomic write made no progress');
      offset += written;
    }
    fsyncSync(fd);
    closeSync(fd);
    fd = null;
    renameSync(tempPath, filePath);
  } catch (err) {
    if (fd !== null) {
      try { closeSync(fd); } catch (cleanupErr) { err.cleanupError = cleanupErr; }
    }
    if (created) {
      try { unlinkSync(tempPath); } catch (cleanupErr) {
        if (cleanupErr?.code !== 'ENOENT') err.cleanupError = cleanupErr;
      }
    }
    throw err;
  }
}

/** Copy a regular file through the same atomic writer. */
export function copyFileAtomic(src, dst, options = {}) {
  writeFileAtomic(dst, readFileSync(src), { mode: options.mode ?? (lstatSync(src).mode & 0o777), preserveMode: false });
}
