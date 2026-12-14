#!/usr/bin/env node
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { copyFileAtomic, writeFileAtomic } from './lib/atomic-write.mjs';

export const INSTALL_MARKER_NAME = '.peerpact-install.json';
export const MANAGED_SUBDIRS = ['scripts', 'adapters', 'rules', 'skills', 'sidecars'];
export const MANAGED_ROOT_FILES = ['plugin.json', 'hooks.json', 'mcp_config.json', 'icon.svg', 'LICENSE', 'NOTICE'];

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));

function statSafe(file) {
  try {
    return fs.lstatSync(file);
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
}

function hashFile(file) {
  return createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

function samePath(a, b) {
  const left = path.resolve(a);
  const right = path.resolve(b);
  return process.platform === 'win32' ? left.toLowerCase() === right.toLowerCase() : left === right;
}

function within(root, file) {
  const rel = path.relative(root, file);
  return rel === '' || (!rel.startsWith(`..${path.sep}`) && rel !== '..' && !path.isAbsolute(rel));
}

function canonical(file) {
  if (statSafe(file)) return fs.realpathSync(file);
  const parent = path.dirname(file);
  if (samePath(parent, file)) return file;
  return path.join(canonical(parent), path.basename(file));
}

function validateManifest(sourceDir) {
  const manifestPath = path.join(sourceDir, 'plugin.json');
  const info = statSafe(manifestPath);
  if (!info || !info.isFile() || info.isSymbolicLink()) {
    throw new Error(`Invalid plugin source: missing plugin.json in ${sourceDir}`);
  }
  let manifest;
  try {
    manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  } catch (error) {
    throw new Error(`Invalid plugin.json in ${sourceDir}: ${error.message}`);
  }
  if (
    !manifest
    || typeof manifest !== 'object'
    || JSON.stringify(Object.keys(manifest).sort()) !== JSON.stringify(['author', 'homepage', 'name', 'repository'])
    || manifest.name !== 'PeerPact'
  ) {
    throw new Error(`Invalid PeerPact source manifest in ${sourceDir}`);
  }
  return manifest;
}

/**
 * Resolve default managed Antigravity plugin target directory.
 *
 * @param {NodeJS.ProcessEnv} [env]
 * @returns {string}
 */
export function defaultPluginTargetDir(env = process.env) {
  const e = env && typeof env === 'object' ? env : process.env;
  const home = (typeof e.USERPROFILE === 'string' && e.USERPROFILE.trim() !== '' ? e.USERPROFILE.trim() : '')
    || (typeof e.HOME === 'string' && e.HOME.trim() !== '' ? e.HOME.trim() : '')
    || os.homedir();
  return path.join(home, '.gemini', 'config', 'plugins', 'peerpact');
}

/**
 * Resolve and validate the plugin source directory.
 * Precedence: explicit `sourceDir` -> `PEERPACT_PLUGIN_SOURCE_DIR` -> repo `plugin/` checkout.
 * Fails clearly if running from an installed copy with no distinct valid source directory.
 *
 * @param {string} [sourceDir]
 * @param {{ targetDir?: string, env?: NodeJS.ProcessEnv, moduleDir?: string }} [options]
 * @returns {string}
 */
export function resolveSourceDir(sourceDir, options = {}) {
  const env = options?.env ?? process.env;
  const explicit = typeof sourceDir === 'string' && sourceDir.trim() !== '' ? sourceDir.trim() : '';
  const fromEnv = typeof env?.PEERPACT_PLUGIN_SOURCE_DIR === 'string' && env.PEERPACT_PLUGIN_SOURCE_DIR.trim() !== ''
    ? env.PEERPACT_PLUGIN_SOURCE_DIR.trim()
    : '';
  const fallback = path.resolve(options?.moduleDir || MODULE_DIR, '..');
  const candidateRaw = explicit || fromEnv || fallback;
  const usingFallback = !explicit && !fromEnv;

  const candidateStat = statSafe(candidateRaw);
  if (!candidateStat) {
    throw new Error(`Plugin source directory does not exist: ${candidateRaw}`);
  }
  const resolvedSource = fs.realpathSync(candidateRaw);
  if (!fs.statSync(resolvedSource).isDirectory()) {
    throw new Error(`Plugin source path is not a directory: ${resolvedSource}`);
  }

  validateManifest(resolvedSource);

  if (usingFallback && statSafe(path.join(resolvedSource, INSTALL_MARKER_NAME))) {
    throw new Error(
      'Running from an installed plugin copy without a distinct source directory. Pass sourceDir or set PEERPACT_PLUGIN_SOURCE_DIR.',
    );
  }

  if (typeof options?.targetDir === 'string' && options.targetDir.trim() !== '') {
    const resolvedTarget = path.join(canonical(path.dirname(path.resolve(options.targetDir))), path.basename(path.resolve(options.targetDir)));
    if (samePath(resolvedSource, resolvedTarget) || within(resolvedSource, resolvedTarget) || within(resolvedTarget, resolvedSource)) {
      throw new Error(
        usingFallback
          ? 'Running from an installed plugin copy matching targetDir without a distinct source directory. Pass sourceDir or set PEERPACT_PLUGIN_SOURCE_DIR.'
          : `Unsafe source-overlap target: source (${resolvedSource}) overlaps target (${resolvedTarget})`,
      );
    }
  }

  return resolvedSource;
}

/**
 * Validate ownership marker `.peerpact-install.json` using the exact installer schema.
 *
 * @param {string} targetDir
 * @returns {{ version: 1, name: 'peerpact', mode: 'copy', files: Record<string, string> } | null}
 */
export function readOwnershipMarker(targetDir) {
  const marker = path.join(targetDir, INSTALL_MARKER_NAME);
  const info = statSafe(marker);
  if (!info) return null;
  if (!info.isFile() || info.isSymbolicLink() || info.nlink !== 1) {
    throw new Error('Invalid ownership marker: missing regular file or unexpected link');
  }
  let record;
  try {
    record = JSON.parse(fs.readFileSync(marker, 'utf8'));
  } catch (error) {
    throw new Error(`Invalid ownership marker: ${error.message}`);
  }
  if (
    record?.version !== 1
    || record.name !== 'peerpact'
    || record.mode !== 'copy'
    || !record.files
    || typeof record.files !== 'object'
    || Array.isArray(record.files)
  ) {
    throw new Error('Invalid ownership marker schema');
  }
  for (const [rel, digest] of Object.entries(record.files)) {
    const parts = rel.split('/');
    if (
      !rel
      || rel === INSTALL_MARKER_NAME
      || parts.some((part) => !part || part === '.' || part === '..' || /[\\:]/.test(part))
      || typeof digest !== 'string'
      || !/^[a-f0-9]{64}$/.test(digest)
    ) {
      throw new Error('Invalid ownership marker path or hash');
    }
  }
  return record;
}

/**
 * Validate target directory safety and refuse symlinks, system roots, or source overlaps.
 *
 * @param {string} targetDir
 * @param {{ sourceDir?: string, env?: NodeJS.ProcessEnv }} [options]
 * @returns {string}
 */
export function validateUpdateTarget(targetDir, options = {}) {
  if (typeof targetDir !== 'string' || targetDir.trim() === '') {
    throw new Error('Target directory is required');
  }
  const rawTarget = path.resolve(targetDir);
  const targetInfo = statSafe(rawTarget);
  if (targetInfo && targetInfo.isSymbolicLink()) {
    throw new Error(
      `Refusing to update symlinked target directory (${rawTarget}). Reinstall in --mode copy or pass a non-symlink target.`,
    );
  }
  if (targetInfo && !targetInfo.isDirectory()) {
    throw new Error(`Conflicting target file: expected directory at ${rawTarget}`);
  }

  const resolved = path.join(canonical(path.dirname(rawTarget)), path.basename(rawTarget));
  const root = path.parse(resolved).root;
  const e = options?.env ?? process.env;
  const homeRaw = (typeof e.USERPROFILE === 'string' && e.USERPROFILE.trim() !== '' ? e.USERPROFILE.trim() : '')
    || (typeof e.HOME === 'string' && e.HOME.trim() !== '' ? e.HOME.trim() : '')
    || os.homedir();
  const home = canonical(homeRaw);
  const containers = ['.gemini', '.gemini/config', '.gemini/config/plugins'].map((rel) => path.resolve(home, rel));
  const systemDirs = process.platform === 'win32'
    ? ['Windows', 'Program Files', 'Program Files (x86)', 'ProgramData', '$Recycle.Bin', 'System Volume Information'].map((dir) => path.join(root, dir))
    : ['/bin', '/sbin', '/boot', '/dev', '/etc', '/lib', '/lib64', '/proc', '/sys', '/usr', '/var'];

  if (
    samePath(resolved, root)
    || within(resolved, home)
    || containers.some((dir) => samePath(dir, resolved))
    || systemDirs.some((dir) => within(dir, resolved))
  ) {
    throw new Error(`Unsafe root/system/home target: ${targetDir}`);
  }

  if (typeof options?.sourceDir === 'string' && options.sourceDir.trim() !== '') {
    const resolvedSource = fs.realpathSync(options.sourceDir);
    if (within(resolvedSource, resolved) || within(resolved, resolvedSource)) {
      throw new Error(`Unsafe source-overlap target: ${targetDir}`);
    }
  }

  if (
    process.platform === 'win32'
    && (/[. ]$/.test(path.basename(rawTarget)) || /[:*?"<>|]/.test(resolved.slice(root.length)))
  ) {
    throw new Error(`Unsafe target: ${targetDir}`);
  }

  return resolved;
}

export function inventorySource(sourceDir) {
  const files = Object.create(null);
  const directories = [];

  function visit(dir, relative = '') {
    for (const name of fs.readdirSync(dir).sort()) {
      const rel = relative ? `${relative}/${name}` : name;
      if (rel === INSTALL_MARKER_NAME) {
        throw new Error('Source contains reserved installer ownership marker');
      }
      const file = path.join(dir, name);
      const info = fs.lstatSync(file);
      if (info.isSymbolicLink()) throw new Error(`Unsafe source link: ${rel}`);
      if (info.isDirectory()) {
        directories.push(rel);
        visit(file, rel);
      } else if (info.isFile()) {
        files[rel] = hashFile(file);
      } else {
        throw new Error(`Unsupported source asset: ${rel}`);
      }
    }
  }

  visit(sourceDir);
  validateManifest(sourceDir);
  return { files, directories };
}

function safeAsset(targetDir, rel) {
  let current = targetDir;
  const parts = rel.split('/');
  for (let index = 0; index < parts.length; index += 1) {
    current = path.join(current, parts[index]);
    const info = statSafe(current);
    if (!info) return null;
    if (info.isSymbolicLink() || (info.isFile() && info.nlink !== 1)) {
      throw new Error(`Conflicting asset link: ${rel}`);
    }
    if (index < parts.length - 1 && !info.isDirectory()) {
      throw new Error(`Conflicting asset directory: ${rel}`);
    }
  }
  return statSafe(current);
}

function ensureSafeManagedTree(dir, relPrefix = '') {
  const info = statSafe(dir);
  if (!info) return;
  if (info.isSymbolicLink()) {
    throw new Error(`Conflicting symlink inside managed path: ${relPrefix || dir}`);
  }
  if (!info.isDirectory()) {
    if (info.isFile() && info.nlink !== 1) {
      throw new Error(`Conflicting hardlinked managed file: ${relPrefix || dir}`);
    }
    return;
  }
  for (const name of fs.readdirSync(dir)) {
    const childRel = relPrefix ? `${relPrefix}/${name}` : name;
    ensureSafeManagedTree(path.join(dir, name), childRel);
  }
}

function pruneEmptyParentDirs(targetDir, relFile) {
  let dir = path.dirname(relFile);
  while (dir && dir !== '.') {
    const full = path.join(targetDir, dir);
    if (samePath(full, targetDir)) break;
    const info = statSafe(full);
    if (info && info.isDirectory() && !info.isSymbolicLink() && fs.readdirSync(full).length === 0) {
      fs.rmdirSync(full);
    } else {
      break;
    }
    dir = path.dirname(dir);
  }
}

function collectFilesRecursiveRel(dir, relPrefix = '') {
  const info = statSafe(dir);
  if (!info || info.isSymbolicLink()) return [];
  if (info.isFile()) return relPrefix ? [relPrefix] : [];
  if (!info.isDirectory()) return [];
  const out = [];
  for (const name of fs.readdirSync(dir).sort()) {
    const rel = relPrefix ? `${relPrefix}/${name}` : name;
    out.push(...collectFilesRecursiveRel(path.join(dir, name), rel));
  }
  return out;
}

/**
 * Apply or preview a PeerPact plugin update (`incremental` or `clean`).
 *
 * @param {{
 *   mode?: 'incremental' | 'clean',
 *   dryRun?: boolean,
 *   targetDir?: string,
 *   sourceDir?: string,
 *   env?: NodeJS.ProcessEnv,
 * }} [options]
 */
export function applyPluginUpdate(options = {}) {
  const mode = options?.mode ?? 'incremental';
  if (mode !== 'incremental' && mode !== 'clean') {
    throw new Error(`Invalid update mode '${mode}': expected 'incremental' or 'clean'`);
  }
  const dryRun = Boolean(options?.dryRun);
  const env = options?.env ?? process.env;
  const rawTargetDir = typeof options?.targetDir === 'string' && options.targetDir.trim() !== ''
    ? path.resolve(options.targetDir.trim())
    : defaultPluginTargetDir(env);

  const resolvedSource = resolveSourceDir(options?.sourceDir, {
    targetDir: rawTargetDir,
    env,
  });
  const resolvedTarget = validateUpdateTarget(rawTargetDir, {
    sourceDir: resolvedSource,
    env,
  });

  const targetInfo = statSafe(resolvedTarget);
  const existingEntries = targetInfo ? fs.readdirSync(resolvedTarget) : [];
  const markerRecord = targetInfo ? readOwnershipMarker(resolvedTarget) : null;

  if (targetInfo && existingEntries.length > 0 && !markerRecord) {
    const baseLower = path.basename(resolvedTarget).toLowerCase();
    if (baseLower !== 'peerpact') {
      throw new Error(
        `Refusing ${mode} update on unrecognized non-empty directory without ${INSTALL_MARKER_NAME}: ${resolvedTarget}`,
      );
    }
  }

  const assets = inventorySource(resolvedSource);

  if (mode === 'incremental') {
    for (const rel of assets.directories) {
      const info = safeAsset(resolvedTarget, rel);
      if (info && !info.isDirectory()) {
        throw new Error(`Conflicting directory: ${rel}`);
      }
    }
    const filesUpdated = [];
    const filesUnchanged = [];
    for (const [rel, digest] of Object.entries(assets.files)) {
      const info = safeAsset(resolvedTarget, rel);
      if (info && !info.isFile()) {
        throw new Error(`Conflicting file asset: ${rel}`);
      }
      if (info && markerRecord && !Object.hasOwn(markerRecord.files, rel)) {
        throw new Error(`Unowned file conflict: ${rel}`);
      }
      const dest = path.join(resolvedTarget, rel);
      if (!info || hashFile(dest) !== digest) {
        filesUpdated.push(rel);
      } else {
        filesUnchanged.push(rel);
      }
    }

    const retainedOwned = Object.create(null);
    if (markerRecord) {
      for (const [rel, digest] of Object.entries(markerRecord.files)) {
        if (!Object.hasOwn(assets.files, rel)) {
          const info = safeAsset(resolvedTarget, rel);
          if (info && info.isFile()) {
            retainedOwned[rel] = digest;
          }
        }
      }
    }
    const nextOwned = { ...retainedOwned, ...assets.files };
    const nextMarkerContent = `${JSON.stringify({ version: 1, name: 'peerpact', mode: 'copy', files: nextOwned }, null, 2)}\n`;

    if (!dryRun) {
      fs.mkdirSync(resolvedTarget, { recursive: true });
      for (const rel of assets.directories) {
        fs.mkdirSync(path.join(resolvedTarget, rel), { recursive: true });
      }
      for (const rel of filesUpdated) {
        copyFileAtomic(path.join(resolvedSource, rel), path.join(resolvedTarget, rel));
      }
      const markerPath = path.join(resolvedTarget, INSTALL_MARKER_NAME);
      if (!statSafe(markerPath) || fs.readFileSync(markerPath, 'utf8') !== nextMarkerContent) {
        writeFileAtomic(markerPath, nextMarkerContent, { encoding: 'utf8' });
      }
    }

    const restartRequired = !dryRun && filesUpdated.some(
      (rel) => rel.startsWith('sidecars/') || rel.startsWith('scripts/') || rel === 'hooks.json' || rel === 'mcp_config.json',
    );

    return {
      ok: true,
      mode: 'incremental',
      dry_run: dryRun,
      source_dir: resolvedSource,
      target_dir: resolvedTarget,
      files_updated: filesUpdated,
      files_unchanged: filesUnchanged,
      files_removed: [],
      total_files: Object.keys(assets.files).length,
      restart_required: restartRequired,
    };
  }

  // mode === 'clean'
  const removalFileSet = new Set();
  const dirsToRemove = [];

  if (targetInfo) {
    if (markerRecord) {
      for (const rel of Object.keys(markerRecord.files)) {
        const info = safeAsset(resolvedTarget, rel);
        if (info && info.isFile()) {
          removalFileSet.add(rel);
        }
      }
    }
    for (const subdir of MANAGED_SUBDIRS) {
      const fullSubdir = path.join(resolvedTarget, subdir);
      const info = statSafe(fullSubdir);
      if (info) {
        ensureSafeManagedTree(fullSubdir, subdir);
        for (const rel of collectFilesRecursiveRel(fullSubdir, subdir)) {
          removalFileSet.add(rel);
        }
        dirsToRemove.push(fullSubdir);
      }
    }
    for (const rootFile of MANAGED_ROOT_FILES) {
      const info = safeAsset(resolvedTarget, rootFile);
      if (info && info.isFile()) {
        removalFileSet.add(rootFile);
      } else if (info && !info.isFile()) {
        throw new Error(`Conflicting managed root path: ${rootFile}`);
      }
    }
  }

  const filesRemoved = Array.from(removalFileSet).sort();
  const filesUpdated = Object.keys(assets.files).sort();

  if (!dryRun) {
    if (targetInfo) {
      if (markerRecord) {
        for (const rel of Object.keys(markerRecord.files)) {
          const full = path.join(resolvedTarget, rel);
          if (statSafe(full)?.isFile()) {
            fs.unlinkSync(full);
            pruneEmptyParentDirs(resolvedTarget, rel);
          }
        }
      }
      for (const fullSubdir of dirsToRemove) {
        if (statSafe(fullSubdir)) {
          fs.rmSync(fullSubdir, { recursive: true, force: true });
        }
      }
      for (const rootFile of MANAGED_ROOT_FILES) {
        const full = path.join(resolvedTarget, rootFile);
        if (statSafe(full)?.isFile()) {
          fs.unlinkSync(full);
        }
      }
      const oldMarker = path.join(resolvedTarget, INSTALL_MARKER_NAME);
      if (statSafe(oldMarker)) {
        fs.unlinkSync(oldMarker);
      }
    }

    fs.mkdirSync(resolvedTarget, { recursive: true });
    for (const rel of assets.directories) {
      fs.mkdirSync(path.join(resolvedTarget, rel), { recursive: true });
    }
    for (const rel of filesUpdated) {
      copyFileAtomic(path.join(resolvedSource, rel), path.join(resolvedTarget, rel));
    }
    const markerContent = `${JSON.stringify({ version: 1, name: 'peerpact', mode: 'copy', files: assets.files }, null, 2)}\n`;
    writeFileAtomic(path.join(resolvedTarget, INSTALL_MARKER_NAME), markerContent, { encoding: 'utf8' });
  }

  const restartRequired = !dryRun && (
    filesRemoved.some((rel) => rel.startsWith('sidecars/') || rel.startsWith('scripts/') || rel === 'hooks.json' || rel === 'mcp_config.json')
    || filesUpdated.some((rel) => rel.startsWith('sidecars/') || rel.startsWith('scripts/') || rel === 'hooks.json' || rel === 'mcp_config.json')
  );

  return {
    ok: true,
    mode: 'clean',
    dry_run: dryRun,
    source_dir: resolvedSource,
    target_dir: resolvedTarget,
    files_updated: filesUpdated,
    files_unchanged: [],
    files_removed: filesRemoved,
    total_files: filesUpdated.length,
    restart_required: restartRequired,
  };
}
