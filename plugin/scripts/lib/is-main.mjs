import { realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export function isMainModule(metaUrl, argv1 = process.argv[1]) {
  if (typeof metaUrl !== 'string' || !metaUrl.trim() || typeof argv1 !== 'string' || !argv1.trim()) return false;
  let modulePath;
  try { modulePath = fileURLToPath(metaUrl); } catch { return false; }
  const canonical = (value) => {
    const resolved = path.resolve(value);
    let real;
    try { real = (realpathSync.native ?? realpathSync)(resolved); } catch { real = resolved; }
    return process.platform === 'win32' ? real.toLowerCase() : real;
  };
  return canonical(modulePath) === canonical(argv1);
}
