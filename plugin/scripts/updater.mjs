#!/usr/bin/env node
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import { copyFileAtomic, writeFileAtomic } from './lib/atomic-write.mjs';

export const INSTALL_MARKER_NAME = '.peerpact-install.json';
export const MANAGED_SUBDIRS = ['scripts', 'adapters', 'rules', 'skills', 'sidecars'];
export const MANAGED_ROOT_FILES = ['plugin.json', 'hooks.json', 'mcp_config.json', 'icon.svg', 'LICENSE', 'NOTICE'];
export const DEFAULT_UPDATE_MANIFEST_URL = 'https://api.github.com/repos/SUGirlBae/PeerPact/releases/latest';
export const DEFAULT_RELEASES_LIST_URL = 'https://api.github.com/repos/SUGirlBae/PeerPact/releases?per_page=10';
export const DEFAULT_MAIN_TARBALL_URL = 'https://codeload.github.com/SUGirlBae/PeerPact/tar.gz/refs/heads/main';
const DEFAULT_REMOTE_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_ARCHIVE_BYTES = 64 * 1024 * 1024;
const KNOWN_PEERPACT_LEGACY_TESTS = new Set([
  'adapters.test.mjs',
  'coldstart-daemon.test.mjs',
  'hook-lifecycle.test.mjs',
  'hook-state.test.mjs',
  'install-antigravity.test.mjs',
  'installers-atomic.test.mjs',
  'peer-content.test.mjs',
  'peer-ui.test.mjs',
  'plugin-hardening.test.mjs',
  'updater.test.mjs',
  'v02-harness-chat-reload.test.mjs',
  'wait-event.test.mjs',
]);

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

function validateMarkerlessPeerPactTarget(targetDir, mode) {
  const refuse = () => new Error(
    `Refusing ${mode} update on unrecognized non-empty directory without ${INSTALL_MARKER_NAME} or a valid legacy PeerPact plugin.json: ${targetDir}`,
  );
  if (path.basename(targetDir).toLowerCase() !== 'peerpact') throw refuse();
  const manifestPath = path.join(targetDir, 'plugin.json');
  const info = statSafe(manifestPath);
  if (!info || !info.isFile() || info.isSymbolicLink() || info.nlink !== 1) throw refuse();
  let manifest;
  try {
    manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  } catch {
    throw refuse();
  }
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest) || manifest.name !== 'PeerPact') {
    throw refuse();
  }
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

function staleScriptTestsForIncremental(targetDir, assets, markerRecord) {
  const candidates = new Set();
  if (markerRecord) {
    for (const rel of Object.keys(markerRecord.files)) {
      if (/^scripts\/[^/]+\.test\.mjs$/.test(rel) && !Object.hasOwn(assets.files, rel)) {
        candidates.add(rel);
      }
    }
  }

  const scriptsDir = path.join(targetDir, 'scripts');
  const scriptsInfo = statSafe(scriptsDir);
  if (scriptsInfo?.isDirectory() && !scriptsInfo.isSymbolicLink()) {
    for (const name of fs.readdirSync(scriptsDir)) {
      const rel = `scripts/${name}`;
      if (KNOWN_PEERPACT_LEGACY_TESTS.has(name) && !Object.hasOwn(assets.files, rel)) {
        candidates.add(rel);
      }
    }
  }

  const filesRemoved = [];
  for (const rel of [...candidates].sort()) {
    const info = safeAsset(targetDir, rel);
    if (info?.isFile()) filesRemoved.push(rel);
  }
  return filesRemoved;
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
    validateMarkerlessPeerPactTarget(resolvedTarget, mode);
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

    const filesRemoved = staleScriptTestsForIncremental(resolvedTarget, assets, markerRecord);
    const staleTests = new Set(filesRemoved);
    const retainedOwned = Object.create(null);
    if (markerRecord) {
      for (const [rel, digest] of Object.entries(markerRecord.files)) {
        if (!Object.hasOwn(assets.files, rel) && !staleTests.has(rel)) {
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
      for (const rel of filesRemoved) {
        fs.unlinkSync(path.join(resolvedTarget, rel));
        pruneEmptyParentDirs(resolvedTarget, rel);
      }
      const markerPath = path.join(resolvedTarget, INSTALL_MARKER_NAME);
      if (!statSafe(markerPath) || fs.readFileSync(markerPath, 'utf8') !== nextMarkerContent) {
        writeFileAtomic(markerPath, nextMarkerContent, { encoding: 'utf8' });
      }
    }

    const restartRequired = !dryRun && (
      filesRemoved.length > 0 || filesUpdated.some(
        (rel) => rel.startsWith('sidecars/') || rel.startsWith('scripts/') || rel === 'hooks.json' || rel === 'mcp_config.json',
      )
    );

    return {
      ok: true,
      mode: 'incremental',
      dry_run: dryRun,
      source_dir: resolvedSource,
      target_dir: resolvedTarget,
      files_updated: filesUpdated,
      files_unchanged: filesUnchanged,
      files_removed: filesRemoved,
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

function readTarString(buf, start, end) {
  const slice = buf.subarray(start, end);
  const zero = slice.indexOf(0);
  return (zero === -1 ? slice : slice.subarray(0, zero)).toString('utf8');
}

function readTarSize(buf) {
  const slice = buf.subarray(124, 136);
  if ((slice[0] & 0x80) !== 0) {
    let value = 0;
    for (let i = 1; i < slice.length; i += 1) {
      value = value * 256 + slice[i];
    }
    return value;
  }
  const raw = readTarString(buf, 124, 136).trim();
  if (!raw) return 0;
  if (!/^[0-7]+$/.test(raw)) {
    throw new Error(`Invalid tar entry size: ${raw}`);
  }
  return Number.parseInt(raw, 8);
}

function parsePaxRecords(data) {
  const out = Object.create(null);
  let offset = 0;
  while (offset < data.length) {
    const spaceIdx = data.indexOf(0x20, offset);
    if (spaceIdx === -1) break;
    const lenStr = data.subarray(offset, spaceIdx).toString('utf8');
    const recLen = Number.parseInt(lenStr, 10);
    if (!Number.isFinite(recLen) || recLen <= 0 || offset + recLen > data.length) break;
    const line = data.subarray(spaceIdx + 1, offset + recLen).toString('utf8').replace(/\n$/, '');
    const eqIdx = line.indexOf('=');
    if (eqIdx > 0) {
      out[line.slice(0, eqIdx)] = line.slice(eqIdx + 1);
    }
    offset += recLen;
  }
  return out;
}

function normalizeSafeTarPath(rawPath) {
  let cleaned = String(rawPath || '').replace(/^\.\//, '').replace(/\/+$/, '');
  if (!cleaned) return '';
  if (cleaned.includes('\0') || cleaned.includes('\\') || cleaned.includes(':') || cleaned.startsWith('/')) {
    throw new Error(`Unsafe archive path: ${rawPath}`);
  }
  const parts = cleaned.split('/');
  for (const part of parts) {
    if (!part || part === '.' || part === '..' || /[. ]$/.test(part) || /[*?"<>|]/.test(part)) {
      throw new Error(`Unsafe archive path segment: ${rawPath}`);
    }
  }
  return cleaned;
}

function extractPluginFromTarGz(gzBuffer, stagingRoot, { requireRootPlugin, maxArchiveBytes = DEFAULT_MAX_ARCHIVE_BYTES }) {
  const tar = gunzipSync(gzBuffer, { maxOutputLength: maxArchiveBytes });
  const sourceDir = path.join(stagingRoot, 'plugin');
  fs.mkdirSync(sourceDir, { recursive: true });

  let offset = 0;
  let paxAttrs = null;
  let gnuLongName = null;
  let totalExtracted = 0;
  let sawPluginEntry = false;

  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    offset += 512;
    if (header.every((b) => b === 0)) break;

    const rawType = header[156];
    const typeflag = rawType === 0 ? '0' : String.fromCharCode(rawType);
    let size = readTarSize(header);
    if (paxAttrs?.size !== undefined) {
      const parsedPaxSize = Number(paxAttrs.size);
      if (Number.isFinite(parsedPaxSize) && parsedPaxSize >= 0) size = parsedPaxSize;
    }
    const paddedSize = Math.ceil(size / 512) * 512;
    if (size < 0 || offset + paddedSize > tar.length) {
      throw new Error('Truncated or invalid tar archive entry');
    }

    const payload = tar.subarray(offset, offset + size);
    offset += paddedSize;

    if (typeflag === 'g') {
      continue;
    }
    if (typeflag === 'x') {
      paxAttrs = parsePaxRecords(payload);
      continue;
    }
    if (typeflag === 'L') {
      const zero = payload.indexOf(0);
      gnuLongName = (zero === -1 ? payload : payload.subarray(0, zero)).toString('utf8');
      continue;
    }
    if (typeflag === 'K') {
      throw new Error('Unsafe archive entry: long symlink target');
    }

    const headerName = readTarString(header, 0, 100);
    const headerPrefix = readTarString(header, 345, 500);
    const combinedHeaderPath = headerPrefix ? `${headerPrefix}/${headerName}` : headerName;
    const rawEntryPath = paxAttrs?.path ?? gnuLongName ?? combinedHeaderPath;
    paxAttrs = null;
    gnuLongName = null;

    if (!rawEntryPath || rawEntryPath === '.' || rawEntryPath === './') {
      continue;
    }

    const entryPath = normalizeSafeTarPath(rawEntryPath);
    if (!entryPath) continue;

    let relPath = null;
    if (requireRootPlugin) {
      if (entryPath === 'plugin') {
        relPath = '';
      } else if (entryPath.startsWith('plugin/')) {
        relPath = entryPath.slice('plugin/'.length);
      } else {
        throw new Error(`Unexpected archive entry outside plugin/: ${entryPath}`);
      }
    } else {
      const parts = entryPath.split('/');
      if (parts.length >= 2 && parts[1] === 'plugin') {
        relPath = parts.slice(2).join('/');
      } else {
        continue;
      }
    }

    sawPluginEntry = true;
    if (typeflag === '1' || typeflag === '2') {
      throw new Error(`Unsafe archive link entry: ${entryPath}`);
    }
    if (typeflag !== '0' && typeflag !== '5') {
      throw new Error(`Unsupported archive entry type (${typeflag}): ${entryPath}`);
    }
    if (relPath === INSTALL_MARKER_NAME) {
      throw new Error('Remote archive contains reserved installer ownership marker');
    }
    if (!relPath) {
      continue;
    }

    const destPath = path.join(sourceDir, ...relPath.split('/'));
    if (!within(sourceDir, destPath)) {
      throw new Error(`Archive path escapes staging root: ${entryPath}`);
    }

    if (typeflag === '5') {
      fs.mkdirSync(destPath, { recursive: true });
    } else {
      totalExtracted += size;
      if (totalExtracted > maxArchiveBytes) {
        throw new Error('Remote plugin archive exceeds maximum allowed size');
      }
      fs.mkdirSync(path.dirname(destPath), { recursive: true });
      fs.writeFileSync(destPath, payload);
    }
  }

  if (!sawPluginEntry) {
    throw new Error('Remote archive did not contain a plugin/ directory');
  }

  validateManifest(sourceDir);
  inventorySource(sourceDir);
  return sourceDir;
}

function verifySha256Sums(buffer, sumsText, assetName) {
  let expected = null;
  for (const rawLine of String(sumsText || '').split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    const fields = trimmed.split(/\s+/);
    if (fields.length === 2 && (fields[1] === assetName || fields[1] === `*${assetName}`)) {
      if (expected !== null) {
        throw new Error(`Duplicate SHA-256 entry for ${assetName}`);
      }
      expected = fields[0].toLowerCase();
    }
  }
  if (!expected || !/^[0-9a-f]{64}$/.test(expected)) {
    throw new Error(`Missing or invalid SHA-256 entry for ${assetName}`);
  }
  const actual = createHash('sha256').update(buffer).digest('hex').toLowerCase();
  if (actual !== expected) {
    throw new Error(`SHA-256 checksum mismatch for ${assetName}`);
  }
}

function isReleaseEligible(release, currentVersion) {
  if (!release || typeof release !== 'object' || Array.isArray(release)) return false;
  if (release.draft === true) return false;
  const allowPrerelease = typeof currentVersion === 'string' && currentVersion.includes('-');
  if (release.prerelease === true && !allowPrerelease) return false;
  return typeof release.tag_name === 'string' && release.tag_name.trim() !== '';
}

function findReleaseAssetUrl(release, name) {
  const assets = Array.isArray(release?.assets) ? release.assets : [];
  const match = assets.find((asset) => asset?.name === name && typeof asset.browser_download_url === 'string');
  if (!match) return null;
  try {
    const parsed = new URL(match.browser_download_url);
    const isLoopbackHttp = parsed.protocol === 'http:' && (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost');
    if (parsed.protocol !== 'https:' && !isLoopbackHttp) return null;
    return parsed.href;
  } catch {
    return null;
  }
}

/**
 * Resolve and stage a remote plugin source into an isolated temporary directory.
 * Queries latest non-draft/non-prerelease GitHub Release (`releases/latest` -> `releases?per_page=10`)
 * and verifies `SHA256SUMS`, falling back to `codeload` `main` tarball on HTTP 404.
 *
 * @param {{
 *   env?: NodeJS.ProcessEnv,
 *   fetchImpl?: typeof fetch,
 *   manifestUrl?: string,
 *   releasesListUrl?: string,
 *   mainTarballUrl?: string,
 *   currentVersion?: string,
 *   timeoutMs?: number,
 *   maxArchiveBytes?: number,
 * }} [options]
 * @returns {Promise<{ sourceDir: string, version: string, sourceKind: 'github' | 'github-main', cleanup: () => void }>}
 */
export async function resolveRemotePluginSource(options = {}) {
  const env = options?.env ?? process.env;
  if (env?.PEERPACT_UPDATE_OFFLINE === '1' || env?.PEERPACT_UPDATE_OFFLINE === 'true') {
    throw new Error('Outbound plugin update staging is disabled (PEERPACT_UPDATE_OFFLINE=1).');
  }
  const fetchImpl = options?.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    throw new Error('Fetch implementation is unavailable for remote plugin update staging.');
  }

  const timeoutMs = Number.isFinite(options?.timeoutMs) && options.timeoutMs > 0
    ? options.timeoutMs
    : DEFAULT_REMOTE_TIMEOUT_MS;
  const maxArchiveBytes = Number.isFinite(options?.maxArchiveBytes) && options.maxArchiveBytes > 0
    ? options.maxArchiveBytes
    : DEFAULT_MAX_ARCHIVE_BYTES;

  const envManifest = typeof env?.PEERPACT_UPDATE_MANIFEST_URL === 'string' && env.PEERPACT_UPDATE_MANIFEST_URL.trim() !== ''
    ? env.PEERPACT_UPDATE_MANIFEST_URL.trim()
    : '';
  const manifestUrl = (typeof options?.manifestUrl === 'string' && options.manifestUrl.trim() !== '' ? options.manifestUrl.trim() : '')
    || envManifest
    || DEFAULT_UPDATE_MANIFEST_URL;

  let releasesListUrl = typeof options?.releasesListUrl === 'string' && options.releasesListUrl.trim() !== ''
    ? options.releasesListUrl.trim()
    : null;
  if (!releasesListUrl) {
    if (manifestUrl === DEFAULT_UPDATE_MANIFEST_URL) {
      releasesListUrl = DEFAULT_RELEASES_LIST_URL;
    } else if (manifestUrl.endsWith('/releases/latest')) {
      releasesListUrl = `${manifestUrl.slice(0, -'/releases/latest'.length)}/releases?per_page=10`;
    }
  }
  const mainTarballUrl = typeof options?.mainTarballUrl === 'string' && options.mainTarballUrl.trim() !== ''
    ? options.mainTarballUrl.trim()
    : DEFAULT_MAIN_TARBALL_URL;

  const currentVersion = typeof options?.currentVersion === 'string' ? options.currentVersion.trim() : '';
  const headers = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'PeerPact-Updater',
  };
  const requestInit = () => (typeof AbortSignal?.timeout === 'function'
    ? { headers, signal: AbortSignal.timeout(timeoutMs) }
    : { headers });

  let selectedRelease = null;
  let actual404 = false;
  let http200NoEligible = false;
  const manifestResp = await fetchImpl(manifestUrl, requestInit());
  if (manifestResp.status === 200) {
    const candidate = await manifestResp.json();
    if (isReleaseEligible(candidate, currentVersion)) {
      selectedRelease = candidate;
    } else {
      http200NoEligible = true;
    }
  } else if (manifestResp.status === 404) {
    actual404 = true;
  } else {
    throw new Error(`Remote release manifest returned HTTP ${manifestResp.status}`);
  }

  if (!selectedRelease && releasesListUrl) {
    const listResp = await fetchImpl(releasesListUrl, requestInit());
    if (listResp.status === 200) {
      const releases = await listResp.json();
      if (Array.isArray(releases)) {
        selectedRelease = releases.find((item) => isReleaseEligible(item, currentVersion)) ?? null;
      }
      if (!selectedRelease) http200NoEligible = true;
    } else if (listResp.status === 404) {
      actual404 = true;
    } else {
      throw new Error(`Remote releases list returned HTTP ${listResp.status}`);
    }
  }

  if (!selectedRelease && http200NoEligible) {
    throw new Error('Remote release feed returned HTTP 200 with no eligible release; refusing codeload main fallback');
  }
  if (!selectedRelease && !actual404) {
    throw new Error('No eligible release or actual HTTP 404 response was found; refusing codeload main fallback');
  }

  const stagingRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-remote-plugin-'));
  let cleaned = false;
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    fs.rmSync(stagingRoot, { recursive: true, force: true });
  };

  try {
    if (selectedRelease) {
      const version = selectedRelease.tag_name.trim();
      const pluginUrl = findReleaseAssetUrl(selectedRelease, 'peerpact-plugin.tar.gz');
      const sumsUrl = findReleaseAssetUrl(selectedRelease, 'SHA256SUMS');
      if (!pluginUrl || !sumsUrl) {
        throw new Error(`Release ${version} is missing peerpact-plugin.tar.gz or SHA256SUMS`);
      }
      const [sumsResp, pluginResp] = await Promise.all([
        fetchImpl(sumsUrl, requestInit()),
        fetchImpl(pluginUrl, requestInit()),
      ]);
      if (!sumsResp.ok) {
        throw new Error(`Failed to download SHA256SUMS (HTTP ${sumsResp.status})`);
      }
      if (!pluginResp.ok) {
        throw new Error(`Failed to download peerpact-plugin.tar.gz (HTTP ${pluginResp.status})`);
      }
      const [sumsText, pluginArrayBuf] = await Promise.all([
        sumsResp.text(),
        pluginResp.arrayBuffer(),
      ]);
      const pluginBuffer = Buffer.from(pluginArrayBuf);
      verifySha256Sums(pluginBuffer, sumsText, 'peerpact-plugin.tar.gz');
      const sourceDir = extractPluginFromTarGz(pluginBuffer, stagingRoot, {
        requireRootPlugin: true,
        maxArchiveBytes,
      });
      return { sourceDir, version, sourceKind: 'github', cleanup };
    }

    const mainResp = await fetchImpl(mainTarballUrl, requestInit());
    if (!mainResp.ok) {
      throw new Error(`Failed to download main plugin archive (HTTP ${mainResp.status})`);
    }
    const mainBuffer = Buffer.from(await mainResp.arrayBuffer());
    const sourceDir = extractPluginFromTarGz(mainBuffer, stagingRoot, {
      requireRootPlugin: false,
      maxArchiveBytes,
    });
    return { sourceDir, version: 'main', sourceKind: 'github-main', cleanup };
  } catch (error) {
    cleanup();
    throw error;
  }
}
