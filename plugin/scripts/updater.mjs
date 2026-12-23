#!/usr/bin/env node
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import { copyFileAtomic, writeFileAtomic } from './lib/atomic-write.mjs';
import { readStreamWithByteCap, shouldRequireAttestation, verifyGhAttestation, verifyReleaseTrust, verifyExternalCatalog } from './lib/release-trust.mjs';
import { executeClusterTransaction } from './lib/cluster-transaction.mjs';
import { evaluateVersionTransition, loadReleaseState, parseSemver } from './lib/release-state.mjs';

export const INSTALL_MARKER_NAME = '.peerpact-install.json';
export const MANAGED_SUBDIRS = ['scripts', 'adapters', 'rules', 'skills', 'sidecars'];
export const MANAGED_ROOT_FILES = ['plugin.json', 'hooks.json', 'mcp_config.json', 'icon.svg', 'LICENSE', 'NOTICE'];
export const DEFAULT_UPDATE_MANIFEST_URL = 'https://api.github.com/repos/SUGirlBae/PeerPact/releases/latest';
export const DEFAULT_RELEASES_LIST_URL = 'https://api.github.com/repos/SUGirlBae/PeerPact/releases?per_page=10';
const DEFAULT_REMOTE_TIMEOUT_MS = 30_000;
export const MAX_ARCHIVE_COMPRESSED_BYTES = 64 * 1024 * 1024;
export const MAX_ARCHIVE_UNCOMPRESSED_BYTES = 128 * 1024 * 1024;
export const MAX_ARCHIVE_ENTRIES = 2000;
export const MAX_COMPRESSION_RATIO = 40;
const DEFAULT_MAX_ARCHIVE_BYTES = MAX_ARCHIVE_COMPRESSED_BYTES;
const DEFAULT_MAX_UNCOMPRESSED_BYTES = MAX_ARCHIVE_UNCOMPRESSED_BYTES;
const DEFAULT_MAX_ARCHIVE_ENTRIES = MAX_ARCHIVE_ENTRIES;
const DEFAULT_MAX_COMPRESSION_RATIO = MAX_COMPRESSION_RATIO;
const COMPRESSION_RATIO_MIN_COMPRESSED_BYTES = 1024 * 1024;
const COMPRESSION_RATIO_MIN_UNCOMPRESSED_BYTES = 16 * 1024 * 1024;
const DEFAULT_RELEASE_REPO = 'SUGirlBae/PeerPact';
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
export function defaultPluginTargetDir(env = process.env, platform = process.platform) {
  const e = env && typeof env === 'object' ? env : process.env;
  const p = platform === 'win32' ? path.win32 : path.posix;
  const home = (typeof e.USERPROFILE === 'string' && e.USERPROFILE.trim() !== '' ? e.USERPROFILE.trim() : '')
    || (typeof e.HOME === 'string' && e.HOME.trim() !== '' ? e.HOME.trim() : '')
    || os.homedir();
  return p.join(home, '.gemini', 'config', 'plugins', 'peerpact');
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

export function resolveDefaultInstallPaths(env = process.env, platform = process.platform) {
  const e = env && typeof env === 'object' ? env : process.env;
  const p = platform === 'win32' ? path.win32 : path.posix;
  const binOverride = typeof e.PEERPACT_BIN_DIR === 'string' && e.PEERPACT_BIN_DIR.trim() !== '' ? e.PEERPACT_BIN_DIR.trim() : null;
  let binDir = binOverride;
  if (!binDir) {
    if (platform === 'win32') {
      const localAppData = e.LOCALAPPDATA || p.join(e.USERPROFILE || os.homedir(), 'AppData', 'Local');
      binDir = p.join(localAppData, 'PeerPact', 'bin');
    } else {
      const home = e.HOME || e.USERPROFILE || os.homedir();
      binDir = p.join(home, '.local', 'bin');
    }
  }
  const resolvedBin = p.resolve(binDir);
  const exe = platform === 'win32' ? '.exe' : '';
  return {
    binDir: resolvedBin,
    stateDir: p.join(resolvedBin, '.peerpact-tx'),
    releaseStateFile: p.join(resolvedBin, '.peerpact-release.json'),
    binaryPaths: [p.join(resolvedBin, `peerpact-node${exe}`), p.join(resolvedBin, `peerpact-relay${exe}`)],
    pluginTarget: defaultPluginTargetDir(e, platform),
  };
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

function archiveError(code, message, cause) {
  const error = new Error(message, cause ? { cause } : undefined);
  error.code = code;
  return error;
}

function normalizeSafeTarPath(rawPath) {
  const cleaned = String(rawPath || '').replace(/^\.\//, '').replace(/\/+$/, '');
  if (!cleaned) return '';
  if (cleaned.includes('\0') || cleaned.includes('\\') || cleaned.includes(':') || cleaned.startsWith('/')) {
    throw archiveError('unsafe_archive_path', `Unsafe archive path: ${rawPath}`);
  }
  const parts = cleaned.split('/');
  for (const part of parts) {
    if (!part || part === '.' || part === '..' || /[. ]$/.test(part) || /[*?"<>|]/.test(part)) {
      throw archiveError('unsafe_archive_path', `Unsafe archive path segment: ${rawPath}`);
    }
  }
  return cleaned;
}

function validateTarChecksum(header) {
  const raw = readTarString(header, 148, 156).trim();
  if (!/^[0-7]+$/.test(raw)) throw archiveError('invalid_tar_header', 'Invalid tar header checksum');
  const expected = Number.parseInt(raw, 8);
  let actual = 0;
  for (let index = 0; index < 512; index += 1) {
    actual += index >= 148 && index < 156 ? 32 : header[index];
  }
  if (actual !== expected) throw archiveError('invalid_tar_header', 'Tar header checksum mismatch');
}

function extractPluginFromTarGz(gzBuffer, stagingRoot, {
  requireRootPlugin,
  maxArchiveBytes = DEFAULT_MAX_ARCHIVE_BYTES,
  maxArchiveEntries = DEFAULT_MAX_ARCHIVE_ENTRIES,
  maxUncompressedBytes = DEFAULT_MAX_UNCOMPRESSED_BYTES,
  maxCompressionRatio = DEFAULT_MAX_COMPRESSION_RATIO,
}) {
  if (!Number.isSafeInteger(maxArchiveEntries) || maxArchiveEntries <= 0) {
    throw archiveError('invalid_archive_entry_cap', 'Archive entry cap must be a positive integer');
  }
  if (!Number.isSafeInteger(maxUncompressedBytes) || maxUncompressedBytes <= 0) {
    throw archiveError('invalid_archive_size_cap', 'Uncompressed archive cap must be a positive integer');
  }
  if (gzBuffer.length > maxArchiveBytes) {
    throw archiveError('archive_size_exceeded', `Compressed archive ${gzBuffer.length} bytes exceeds ${maxArchiveBytes}`);
  }
  let tar;
  try {
    tar = gunzipSync(gzBuffer, { maxOutputLength: maxUncompressedBytes });
  } catch (error) {
    const code = /maxOutputLength|output length|buffer/i.test(error?.message || '') ? 'archive_size_exceeded' : 'invalid_archive';
    throw archiveError(code, `Cannot decompress plugin archive: ${error.message}`, error);
  }
  if (tar.length > maxUncompressedBytes) {
    throw archiveError('archive_size_exceeded', `Uncompressed archive ${tar.length} bytes exceeds ${maxUncompressedBytes}`);
  }
  if (maxCompressionRatio > 0
    && (gzBuffer.length >= COMPRESSION_RATIO_MIN_COMPRESSED_BYTES || tar.length > COMPRESSION_RATIO_MIN_UNCOMPRESSED_BYTES)
    && tar.length / Math.max(1, gzBuffer.length) > maxCompressionRatio) {
    throw archiveError('archive_size_exceeded', `Archive compression ratio exceeds ${maxCompressionRatio}x`);
  }

  // Pass 1 validates every path, type, count, size, and destination before any staging write.
  const entries = [];
  const files = new Set();
  const directories = new Set();
  let offset = 0;
  let paxAttrs = null;
  let gnuLongName = null;
  let totalExtracted = 0;
  let sawPluginEntry = false;
  let entryCount = 0;

  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    offset += 512;
    if (header.every((byte) => byte === 0)) break;
    validateTarChecksum(header);

    const rawType = header[156];
    const typeflag = rawType === 0 ? '0' : String.fromCharCode(rawType);
    let size = readTarSize(header);
    if (paxAttrs?.size !== undefined) {
      const parsedPaxSize = Number(paxAttrs.size);
      if (!Number.isSafeInteger(parsedPaxSize) || parsedPaxSize < 0) {
        throw archiveError('invalid_archive', 'Invalid PAX entry size');
      }
      size = parsedPaxSize;
    }
    const paddedSize = Math.ceil(size / 512) * 512;
    if (!Number.isSafeInteger(size) || size < 0 || offset + paddedSize > tar.length) {
      throw archiveError('invalid_archive', 'Truncated or invalid tar archive entry');
    }
    const payload = tar.subarray(offset, offset + size);
    offset += paddedSize;

    if (typeflag === 'g') continue;
    if (typeflag === 'x') {
      paxAttrs = parsePaxRecords(payload);
      continue;
    }
    if (typeflag === 'L') {
      const zero = payload.indexOf(0);
      gnuLongName = (zero === -1 ? payload : payload.subarray(0, zero)).toString('utf8');
      continue;
    }
    if (typeflag === 'K' || typeflag === '1' || typeflag === '2') {
      throw archiveError('unsafe_archive_link', 'Archive links are forbidden');
    }

    entryCount += 1;
    if (entryCount > maxArchiveEntries) {
      throw archiveError('archive_entry_count_exceeded', `Archive exceeds ${maxArchiveEntries} entries`);
    }
    const headerName = readTarString(header, 0, 100);
    const headerPrefix = readTarString(header, 345, 500);
    const combinedHeaderPath = headerPrefix ? `${headerPrefix}/${headerName}` : headerName;
    const rawEntryPath = paxAttrs?.path ?? gnuLongName ?? combinedHeaderPath;
    paxAttrs = null;
    gnuLongName = null;
    if (!rawEntryPath || rawEntryPath === '.' || rawEntryPath === './') continue;

    const entryPath = normalizeSafeTarPath(rawEntryPath);
    if (!entryPath) continue;
    let relPath;
    if (requireRootPlugin) {
      if (entryPath === 'plugin') relPath = '';
      else if (entryPath.startsWith('plugin/')) relPath = entryPath.slice('plugin/'.length);
      else throw archiveError('unsafe_archive_path', `Unexpected archive entry outside plugin/: ${entryPath}`);
    } else {
      const parts = entryPath.split('/');
      if (parts.length < 2 || parts[1] !== 'plugin') continue;
      relPath = parts.slice(2).join('/');
    }

    sawPluginEntry = true;
    if (typeflag !== '0' && typeflag !== '5') {
      throw archiveError('unsafe_archive_entry', `Unsupported archive entry type (${typeflag}): ${entryPath}`);
    }
    if (relPath === INSTALL_MARKER_NAME) throw archiveError('unsafe_archive_path', 'Remote archive contains reserved installer ownership marker');
    if (!relPath) {
      directories.add('plugin');
      continue;
    }
    const destPath = path.join(stagingRoot, 'plugin', ...relPath.split('/'));
    if (!within(path.join(stagingRoot, 'plugin'), destPath)) {
      throw archiveError('unsafe_archive_path', `Archive path escapes staging root: ${entryPath}`);
    }
    const parentRel = relPath.split('/').slice(0, -1).join('/');
    if (parentRel && files.has(parentRel)) throw archiveError('unsafe_archive_path', `Archive file/directory conflict: ${relPath}`);
    if (typeflag === '5') {
      if (files.has(relPath)) throw archiveError('unsafe_archive_path', `Archive file/directory conflict: ${relPath}`);
      directories.add(relPath);
      entries.push({ type: 'directory', destPath });
    } else {
      if (files.has(relPath) || directories.has(relPath)) throw archiveError('duplicate_archive_entry', `Duplicate or conflicting archive entry: ${relPath}`);
      totalExtracted += size;
      if (totalExtracted > maxUncompressedBytes) throw archiveError('archive_size_exceeded', 'Remote plugin archive exceeds maximum allowed uncompressed size');
      files.add(relPath);
      entries.push({ type: 'file', destPath, payload });
    }
  }

  if (!sawPluginEntry) throw archiveError('invalid_archive', 'Remote archive did not contain a plugin/ directory');
  for (const file of files) {
    const parts = file.split('/');
    for (let index = 1; index < parts.length; index += 1) {
      const parent = parts.slice(0, index).join('/');
      if (files.has(parent)) throw archiveError('unsafe_archive_path', `Archive file/directory conflict: ${file}`);
    }
  }

  // Pass 2 is reached only after the complete archive passes all hostile-input checks.
  const sourceDir = path.join(stagingRoot, 'plugin');
  fs.mkdirSync(sourceDir, { recursive: true });
  for (const entry of entries) {
    if (entry.type === 'directory') fs.mkdirSync(entry.destPath, { recursive: true });
    else {
      fs.mkdirSync(path.dirname(entry.destPath), { recursive: true });
      fs.writeFileSync(entry.destPath, entry.payload, { flag: 'wx' });
    }
  }
  validateManifest(sourceDir);
  inventorySource(sourceDir);
  return sourceDir;
}

function isReleaseEligible(release, channel = 'stable') {
  if (!release || typeof release !== 'object' || Array.isArray(release)) return false;
  if (release.draft === true) return false;
  const allowPrerelease = channel === 'beta';
  if (release.prerelease === true && !allowPrerelease) return false;
  return typeof release.tag_name === 'string' && release.tag_name.trim() !== '';
}

function loopbackHttpAllowed(options, env) {
  return options?.allowLoopbackHttp === true || env?.PEERPACT_ALLOW_LOOPBACK_TEST_HTTP === '1';
}

function validateRemoteUrl(rawUrl, options, env) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch (error) {
    throw archiveError('invalid_release_url', `Invalid release URL: ${rawUrl}`, error);
  }
  const loopback = parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost';
  if (parsed.protocol === 'https:') return parsed.href;
  if (parsed.protocol === 'http:' && loopback && loopbackHttpAllowed(options, env)) return parsed.href;
  throw archiveError('insecure_release_url', `Release URLs require HTTPS (loopback HTTP requires explicit test opt-in): ${rawUrl}`);
}

function isLoopbackHttpUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'http:' && (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost');
  } catch {
    return false;
  }
}

function findReleaseAssetUrl(release, name, options, env) {
  const assets = Array.isArray(release?.assets) ? release.assets : [];
  const matches = assets.filter((asset) => asset?.name === name && typeof asset.browser_download_url === 'string');
  if (matches.length !== 1) return null;
  return validateRemoteUrl(matches[0].browser_download_url, options, env);
}

function noEligibleRelease() {
  return archiveError('no_eligible_release', 'No eligible signed release was found; codeload fallback is disabled');
}

function apiBaseFromManifest(manifestUrl, repo) {
  const parsed = new URL(manifestUrl);
  if (parsed.pathname.includes('/releases/latest')) {
    const prefix = parsed.pathname.slice(0, parsed.pathname.indexOf('/releases/latest'));
    if (prefix.endsWith(`/repos/${repo}`) || prefix.includes('/repos/')) {
      return `${parsed.origin}${prefix}`;
    }
  }
  return `https://api.github.com/repos/${repo}`;
}

async function resolveTagCommit(fetchImpl, { manifestUrl, repo, tag, requestInit, timeoutMs }) {
  const apiBase = apiBaseFromManifest(manifestUrl, repo);
  const encodedTag = encodeURIComponent(tag);
  const first = await fetchImpl(`${apiBase}/git/ref/tags/${encodedTag}`, requestInit());
  if (!first.ok) {
    throw archiveError('release_commit_unresolved', `Cannot resolve immutable tag ref for ${tag} (HTTP ${first.status})`);
  }
  let record = await first.json();
  if (!record || record.ref !== `refs/tags/${tag}` || !record.object || typeof record.object !== 'object') {
    throw archiveError('release_commit_unresolved', `Tag ref response does not match refs/tags/${tag}`);
  }
  let current = record.object;
  for (let depth = 0; depth < 4; depth += 1) {
    if (!current || typeof current !== 'object' || typeof current.sha !== 'string') {
      throw archiveError('release_commit_unresolved', `Tag ${tag} object is malformed`);
    }
    if (current.type === 'commit') {
      const sha = current.sha.toLowerCase();
      if (!/^[a-f0-9]{40}$/.test(sha)) {
        throw archiveError('release_commit_unresolved', `Tag ${tag} commit is not a full 40-hex SHA`);
      }
      return sha;
    }
    if (current.type === 'tag') {
      const tagSha = current.sha.toLowerCase();
      if (!/^[a-f0-9]{40}$/.test(tagSha)) {
        throw archiveError('release_commit_unresolved', `Annotated tag ${tag} has invalid object SHA`);
      }
      const tagResp = await fetchImpl(`${apiBase}/git/tags/${tagSha}`, requestInit());
      if (!tagResp.ok) {
        throw archiveError('release_commit_unresolved', `Cannot dereference annotated tag ${tag} (HTTP ${tagResp.status})`);
      }
      record = await tagResp.json();
      current = record?.object;
      continue;
    }
    throw archiveError('release_commit_unresolved', `Tag ${tag} does not resolve to a commit (got ${current.type})`);
  }
  throw archiveError('release_commit_unresolved', `Annotated tag ${tag} dereference depth exceeded`);
}

function externalConfig(options = {}) {
  const env = options.env ?? process.env;
  const raw = env.PEERPACT_EXTERNAL_UPDATE_MANIFEST_URL;
  const repo = env.PEERPACT_EXTERNAL_RELEASE_ID;
  const keyFile = env.PEERPACT_EXTERNAL_RELEASE_PUBKEY_FILE;
  if (!raw || !repo || !keyFile) throw archiveError('external_source_unconfigured', 'External source requires a locally configured HTTPS catalog, release identity and public key file');
  let url;
  try { url = new URL(raw); } catch { throw archiveError('invalid_external_url', 'Invalid external manifest URL'); }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || !url.pathname.endsWith('/manifest.json')) {
    throw archiveError('invalid_external_url', 'External catalog requires a credential-free HTTPS /manifest.json URL');
  }
  const key = fs.readFileSync(keyFile, 'utf8');
  if (!key.trim() || key.includes('PRIVATE KEY')) throw archiveError('invalid_external_public_key', 'External authority requires only a public key');
  return { url, repo, key };
}

export function resolveExternalPluginPaths(options = {}) {
  const env = options.env ?? process.env;
  const defaults = resolveDefaultInstallPaths(env);
  const stateDir = options.stateDir ?? path.join(defaults.binDir,'.peerpact-external-plugin-tx');
  const releaseStateFile = options.releaseStateFile ?? path.join(stateDir,'release-state.json');
  return {stateDir,releaseStateFile,baselineReleaseStateFile:defaults.releaseStateFile};
}

function externalReleaseState(options = {}) {
  const paths = resolveExternalPluginPaths(options);
  return loadReleaseState(fs.existsSync(paths.releaseStateFile) ? paths.releaseStateFile : paths.baselineReleaseStateFile);
}

async function externalFetch(fetchImpl, url, timeoutMs) {
  const r = await fetchImpl(url.href, { redirect: 'error', signal: AbortSignal.timeout(timeoutMs), headers: { 'User-Agent': 'PeerPact-External-Updater' } });
  if (!r.ok || r.redirected || (r.url && r.url !== url.href)) throw archiveError('external_fetch_failed', 'External source request failed or redirected');
  return r;
}

/** Metadata only, no install. Caller must explicitly invoke Check. */
export async function checkExternalPluginRelease(options = {}) {
  const env = options.env ?? process.env;
  if (env.PEERPACT_UPDATE_SOURCE !== 'external') throw archiveError('external_source_not_enabled', 'External update authority is not enabled');
  if (['1','true'].includes(env.PEERPACT_UPDATE_OFFLINE)) throw archiveError('update_offline', 'External updates are disabled');
  const config = externalConfig(options);
  const state = externalReleaseState(options);
  const channel = options.channel ?? state.channel;
  // A trusted installed version is mandatory for anti-rollback.
  if (!state.installedVersion) throw archiveError('external_baseline_required', 'External plugin updates require an established installation version in local release state');
  const timeoutMs = options.timeoutMs ?? DEFAULT_REMOTE_TIMEOUT_MS;
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const raw = JSON.parse((await readStreamWithByteCap(await externalFetch(fetchImpl, config.url, timeoutMs), {maxBytes: 64 * 1024, timeoutMs})).toString('utf8'));
  const catalog = verifyExternalCatalog(raw, { repo: config.repo, publicKeyPem: config.key, manifestUrl: config.url.href });
  const transition = evaluateVersionTransition({ channel, currentVersion: state.installedVersion, nextVersion: catalog.tag });
  if (!transition.ok) throw archiveError(transition.code, 'External release transition rejected');
  if (transition.kind === 'same' && (state.installedTag !== catalog.tag || state.installedCommit !== catalog.commit)) {
    throw archiveError('external_release_replay', 'External release reuses an installed version with a different tag or commit');
  }
  return { catalog, config, channel, currentVersion: state.installedVersion, hasUpdate: transition.kind === 'upgrade', timeoutMs };
}

async function resolveExternalPluginSource(options = {}) {
  const checked = await checkExternalPluginRelease(options);
  const {catalog, config, timeoutMs} = checked;
  if (!checked.hasUpdate) throw archiveError('external_release_replay', 'External plugin release must be strictly newer');
  if (options.expectedCatalogDigest !== catalog.catalogDigest) throw archiveError('external_catalog_changed', 'Check the external catalog again before applying');
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const base = new URL(`${catalog.tag}/`, config.url);
  const assetUrl = name => new URL(name, base);
  const [sums, sig, asset] = await Promise.all([
    ['SHA256SUMS', 1024*1024], ['SHA256SUMS.sig', 64*1024], ['peerpact-plugin.tar.gz', DEFAULT_MAX_ARCHIVE_BYTES],
  ].map(async ([name,maxBytes]) => readStreamWithByteCap(await externalFetch(fetchImpl, assetUrl(name), timeoutMs), {maxBytes, timeoutMs})));
  const trust = verifyReleaseTrust({sumsText:sums.toString('utf8'), sigText:sig.toString('utf8'), asset, assetName:'peerpact-plugin.tar.gz', repo:config.repo, tag:catalog.tag, publicKeyPem:config.key, env:{}});
  if (trust.sha256sumsSha256 !== catalog.sha256sumsSha256) throw archiveError('external_sums_mismatch', 'Release checksums do not match the signed external catalog');
  if (Date.now() >= catalog.expiresAtMs) throw archiveError('external_catalog_expired', 'External catalog expired during download');
  const stagingRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-external-plugin-'));
  const cleanup = () => fs.rmSync(stagingRoot, {recursive:true,force:true});
  try {
    const sourceDir = extractPluginFromTarGz(asset, stagingRoot, {requireRootPlugin:true,maxArchiveBytes:DEFAULT_MAX_ARCHIVE_BYTES,maxArchiveEntries:DEFAULT_MAX_ARCHIVE_ENTRIES,maxUncompressedBytes:DEFAULT_MAX_UNCOMPRESSED_BYTES,maxCompressionRatio:DEFAULT_MAX_COMPRESSION_RATIO});
    return {sourceDir,version:catalog.tag,sourceKind:'external',cleanup,expiresAtMs:catalog.expiresAtMs,release:{tag:catalog.tag,version:parseSemver(catalog.tag).version,commit:catalog.commit,digest:trust.assetDigest,attestationRef:null},sha256sumsSha256:trust.sha256sumsSha256};
  } catch (e) { cleanup(); throw e; }
}

/**
 * Resolve and stage a remote plugin source into an isolated temporary directory.
 * Queries eligible GitHub Releases (`releases/latest` -> `releases?per_page=10`), verifies
 * `SHA256SUMS.sig` and the asset digest, then securely stages `plugin/`. There is no unsigned fallback.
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
 * @returns {Promise<{ sourceDir: string, version: string, sourceKind: 'github', cleanup: () => void }>}
 */
export async function resolveRemotePluginSource(options = {}) {
  const env = options?.env ?? process.env;
  if (env.PEERPACT_UPDATE_SOURCE === 'external') return resolveExternalPluginSource(options);
  if (env?.PEERPACT_UPDATE_OFFLINE === '1' || env?.PEERPACT_UPDATE_OFFLINE === 'true') {
    throw new Error('Outbound plugin update staging is disabled (PEERPACT_UPDATE_OFFLINE=1).');
  }
  const fetchImpl = options?.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== 'function') throw new Error('Fetch implementation is unavailable for remote plugin update staging.');
  const channel = options.channel ?? 'stable';
  if (channel !== 'stable' && channel !== 'beta') throw archiveError('invalid_release_channel', `Invalid release channel: ${channel}`);
  const timeoutMs = Number.isFinite(options?.timeoutMs) && options.timeoutMs > 0 ? options.timeoutMs : DEFAULT_REMOTE_TIMEOUT_MS;
  const maxArchiveBytes = Number.isFinite(options?.maxArchiveBytes) && options.maxArchiveBytes > 0 ? options.maxArchiveBytes : DEFAULT_MAX_ARCHIVE_BYTES;
  const maxArchiveEntries = Number.isFinite(options?.maxArchiveEntries) && options.maxArchiveEntries > 0
    ? Math.floor(options.maxArchiveEntries)
    : DEFAULT_MAX_ARCHIVE_ENTRIES;
  const maxUncompressedBytes = Number.isFinite(options?.maxUncompressedBytes) && options.maxUncompressedBytes > 0
    ? options.maxUncompressedBytes
    : DEFAULT_MAX_UNCOMPRESSED_BYTES;
  const maxCompressionRatio = Number.isFinite(options?.maxCompressionRatio) && options.maxCompressionRatio > 0
    ? options.maxCompressionRatio
    : DEFAULT_MAX_COMPRESSION_RATIO;
  const repo = options.repo ?? env?.PEERPACT_RELEASE_REPO ?? DEFAULT_RELEASE_REPO;
  const envManifest = typeof env?.PEERPACT_UPDATE_MANIFEST_URL === 'string' ? env.PEERPACT_UPDATE_MANIFEST_URL.trim() : '';
  const manifestUrl = validateRemoteUrl(
    (typeof options?.manifestUrl === 'string' ? options.manifestUrl.trim() : '') || envManifest || DEFAULT_UPDATE_MANIFEST_URL,
    options,
    env,
  );
  let releasesListUrl = typeof options?.releasesListUrl === 'string' ? options.releasesListUrl.trim() : '';
  if (!releasesListUrl) {
    if (manifestUrl === DEFAULT_UPDATE_MANIFEST_URL) releasesListUrl = DEFAULT_RELEASES_LIST_URL;
    else if (manifestUrl.endsWith('/releases/latest')) releasesListUrl = `${manifestUrl.slice(0, -'/releases/latest'.length)}/releases?per_page=10`;
  }
  if (releasesListUrl) releasesListUrl = validateRemoteUrl(releasesListUrl, options, env);

  const currentVersion = typeof options?.currentVersion === 'string' ? options.currentVersion.trim() : '';
  const headers = { Accept: 'application/vnd.github+json', 'User-Agent': 'PeerPact-Updater' };
  const requestInit = (signal = undefined) => {
    const abortSignal = signal ?? (typeof AbortSignal?.timeout === 'function' ? AbortSignal.timeout(timeoutMs) : undefined);
    return { headers, ...(abortSignal ? { signal: abortSignal } : {}) };
  };

  let selectedRelease = null;
  const manifestResp = await fetchImpl(manifestUrl, requestInit());
  if (manifestResp.status === 200) {
    const candidate = await manifestResp.json();
    if (candidate?.prerelease === true && channel === 'stable' && candidate?.draft !== true && candidate?.tag_name) {
      throw archiveError('prerelease_disallowed_on_stable', 'Stable channel refuses prerelease tags');
    }
    if (isReleaseEligible(candidate, channel)) selectedRelease = candidate;
  } else if (manifestResp.status !== 404) {
    throw new Error(`Remote release manifest returned HTTP ${manifestResp.status}`);
  }

  if (!selectedRelease && releasesListUrl) {
    const listResp = await fetchImpl(releasesListUrl, requestInit());
    if (listResp.status === 200) {
      const releases = await listResp.json();
      if (Array.isArray(releases)) selectedRelease = releases.find((item) => isReleaseEligible(item, channel)) ?? null;
    } else if (listResp.status !== 404) {
      throw new Error(`Remote releases list returned HTTP ${listResp.status}`);
    }
  }
  if (!selectedRelease) throw noEligibleRelease();

  const version = selectedRelease.tag_name.trim();
  const parsedVersion = parseSemver(version);
  const transition = evaluateVersionTransition({
    channel,
    currentVersion,
    nextVersion: parsedVersion.version,
    allowDowngrade: options.allowDowngrade === true,
  });
  if (!transition.ok) throw archiveError(transition.code, `Release transition rejected: ${transition.code}`);
  const pluginUrl = findReleaseAssetUrl(selectedRelease, 'peerpact-plugin.tar.gz', options, env);
  const sumsUrl = findReleaseAssetUrl(selectedRelease, 'SHA256SUMS', options, env);
  const sigUrl = findReleaseAssetUrl(selectedRelease, 'SHA256SUMS.sig', options, env);
  if (!pluginUrl || !sumsUrl || !sigUrl) {
    throw new Error(`Release ${version} is missing peerpact-plugin.tar.gz, SHA256SUMS, or SHA256SUMS.sig`);
  }
  const loopbackHttp = isLoopbackHttpUrl(manifestUrl) && isLoopbackHttpUrl(pluginUrl)
    && isLoopbackHttpUrl(sumsUrl) && isLoopbackHttpUrl(sigUrl);
  const requireAttestation = shouldRequireAttestation(options, loopbackHttp);
  const releaseCommit = requireAttestation
    ? (options.commit ?? await resolveTagCommit(fetchImpl, {
      manifestUrl,
      repo,
      tag: version,
      requestInit,
      timeoutMs,
    }))
    : (options.commit ?? selectedRelease.target_commitish ?? selectedRelease.commit ?? null);

  const stagingRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-remote-plugin-'));
  let cleaned = false;
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    fs.rmSync(stagingRoot, { recursive: true, force: true });
  };
  try {
    const downloadAbort = new AbortController();
    const downloadSignal = typeof AbortSignal?.any === 'function'
      ? AbortSignal.any([downloadAbort.signal, AbortSignal.timeout(timeoutMs)])
      : downloadAbort.signal;
    let sumsResp;
    let sigResp;
    let pluginResp;
    let sumsBuffer;
    let sigBuffer;
    let pluginBuffer;
    try {
      [sumsResp, sigResp, pluginResp] = await Promise.all([
        fetchImpl(sumsUrl, requestInit(downloadSignal)),
        fetchImpl(sigUrl, requestInit(downloadSignal)),
        fetchImpl(pluginUrl, requestInit(downloadSignal)),
      ]);
      if (!sumsResp.ok) throw new Error(`Failed to download SHA256SUMS (HTTP ${sumsResp.status})`);
      if (!sigResp.ok) throw new Error(`Failed to download SHA256SUMS.sig (HTTP ${sigResp.status})`);
      if (!pluginResp.ok) throw new Error(`Failed to download peerpact-plugin.tar.gz (HTTP ${pluginResp.status})`);
      const metadataCap = Math.min(maxArchiveBytes, 1024 * 1024);
      [sumsBuffer, sigBuffer, pluginBuffer] = await Promise.all([
        readStreamWithByteCap(sumsResp, { maxBytes: metadataCap, timeoutMs, signal: downloadAbort.signal }),
        readStreamWithByteCap(sigResp, { maxBytes: metadataCap, timeoutMs, signal: downloadAbort.signal }),
        readStreamWithByteCap(pluginResp, { maxBytes: maxArchiveBytes, timeoutMs, signal: downloadAbort.signal }),
      ]);
    } catch (error) {
      downloadAbort.abort(error);
      throw error;
    }
    const sumsText = sumsBuffer.toString('utf8');
    const sigText = sigBuffer.toString('utf8');
    const trust = verifyReleaseTrust({
      sumsText,
      sigText,
      asset: pluginBuffer,
      assetName: 'peerpact-plugin.tar.gz',
      repo,
      tag: version,
      publicKeyPem: options.publicKeyPem,
      env,
    });
    // Signature, repository, tag, signed sums digest, and asset digest all pass before extraction.
    let attestation = null;
    if (requireAttestation) {
      const attestationFile = path.join(stagingRoot, 'peerpact-plugin.tar.gz');
      fs.writeFileSync(attestationFile, pluginBuffer, { flag: 'wx', mode: 0o600 });
      attestation = verifyGhAttestation({
        assetPath: attestationFile,
        repo,
        expectedTag: version,
        expectedCommit: releaseCommit,
        requireCommit: true,
        expectedDigest: trust.assetDigest,
        expectedWorkflow: options.expectedWorkflow ?? `${repo}/.github/workflows/release.yml`,
        requireAttestation: true,
        runner: options.attestationRunner,
        ghPath: options.ghPath,
        timeoutMs,
      });
    }
    const sourceDir = extractPluginFromTarGz(pluginBuffer, stagingRoot, {
      requireRootPlugin: true,
      maxArchiveBytes,
      maxArchiveEntries,
      maxUncompressedBytes,
      maxCompressionRatio,
    });
    return {
      sourceDir,
      version,
      sourceKind: 'github',
      cleanup,
      release: {
        tag: version,
        version: parsedVersion.version,
        commit: releaseCommit,
        digest: trust.assetDigest,
        attestationRef: attestation,
      },
      sha256sumsSha256: trust.sha256sumsSha256,
    };
  } catch (error) {
    cleanup();
    throw error;
  }
}

export async function applyRemotePluginUpdate(options = {}) {
  const env = options.env ?? process.env;
  const defaults = resolveDefaultInstallPaths(env);
  if (typeof options.targetDir !== 'string' || options.targetDir.trim() === '') {
    throw archiveError('invalid_update_target', 'targetDir is required for a transactional remote update');
  }
  const targetDir = path.resolve(options.targetDir);
  const external = env.PEERPACT_UPDATE_SOURCE === 'external';
  const externalPaths = external ? resolveExternalPluginPaths(options) : null;
  const stateDir = path.resolve(externalPaths?.stateDir ?? options.stateDir ?? defaults.stateDir);
  const releaseStateFile = external ? path.resolve(externalPaths.releaseStateFile) : options.releaseStateFile
    ? path.resolve(options.releaseStateFile)
    : options.stateDir
      ? path.resolve(stateDir, 'release-state.json')
      : defaults.releaseStateFile;
  const priorState = external ? externalReleaseState({...options,releaseStateFile}) : loadReleaseState(releaseStateFile);
  const channel = options.channel ?? priorState.channel;
  const allowDowngrade = external ? false : options.allowDowngrade ?? priorState.allowDowngrade;
  const staged = await resolveRemotePluginSource({
    ...options,
    releaseStateFile,
    channel,
    allowDowngrade,
    currentVersion: options.currentVersion ?? priorState.installedVersion,
  });
  let updateResult = null;
  try {
    const binaryPaths = (external ? [] : options.binaryPaths ?? defaults.binaryPaths).map((file) => path.resolve(file));
    const transaction = await executeClusterTransaction({
      stateDir,
      releaseStateFile,
      pluginDir: targetDir,
      binaryPaths,
      allowedPluginRoots: options.allowedPluginRoots,
      allowedBinaryRoots: options.allowedBinaryRoots,
      release: staged.release,
      channel,
      allowDowngrade,
      attestationRef: staged.release.attestationRef,
      applyBinary: external ? undefined : options.applyBinary,
      rollbackBinary: external ? undefined : options.rollbackBinary,
      requireNewerRelease: external,
      verifyCandidate: external ? () => { if (Date.now() >= staged.expiresAtMs) throw archiveError('external_catalog_expired', 'External catalog expired before transaction'); } : undefined,
      rollbackPlugin: options.rollbackPlugin,
      applyPlugin: async () => {
        updateResult = applyPluginUpdate({
          mode: options.mode ?? 'incremental',
          dryRun: false,
          targetDir,
          sourceDir: staged.sourceDir,
          env: options.env ?? process.env,
        });
      },
      verifyHealth: options.verifyHealth,
    });
    return { ...transaction, update: updateResult, version: staged.version, sourceKind: staged.sourceKind };
  } finally {
    staged.cleanup();
  }
}

function parseVerifyReleaseArgs(argv) {
  const values = Object.create(null);
  for (let index = 0; index < argv.length; index += 2) {
    const flag = argv[index];
    const value = argv[index + 1];
    if (!flag?.startsWith('--') || value === undefined) throw archiveError('invalid_cli_args', 'verify-release requires --flag value pairs');
    values[flag.slice(2)] = value;
  }
  for (const required of ['sums', 'sig', 'asset', 'asset-name', 'repo', 'tag']) {
    if (!values[required]) throw archiveError('invalid_cli_args', `Missing --${required}`);
  }
  return values;
}

async function runUpdaterCli(argv) {
  try {
    if (argv[0] !== 'verify-release') throw archiveError('invalid_cli_args', 'Usage: updater.mjs verify-release --sums FILE --sig FILE --asset FILE --asset-name NAME --repo OWNER/REPO --tag TAG [--pubkey-file FILE]');
    const args = parseVerifyReleaseArgs(argv.slice(1));
    const env = { ...process.env };
    if (args['pubkey-file']) env.PEERPACT_RELEASE_PUBKEY_FILE = path.resolve(args['pubkey-file']);
    const result = verifyReleaseTrust({
      sumsText: fs.readFileSync(path.resolve(args.sums), 'utf8'),
      sigText: fs.readFileSync(path.resolve(args.sig), 'utf8'),
      asset: fs.readFileSync(path.resolve(args.asset)),
      assetName: args['asset-name'],
      repo: args.repo,
      tag: args.tag,
      env,
    });
    process.stdout.write(`${JSON.stringify(result)}\n`);
  } catch (error) {
    process.stdout.write(`${JSON.stringify({ ok: false, error: { code: error?.code ?? 'release_verification_failed', message: error?.message ?? String(error) } })}\n`);
    process.exitCode = 1;
  }
}

if (process.argv[1] && samePath(fileURLToPath(import.meta.url), path.resolve(process.argv[1]))) {
  await runUpdaterCli(process.argv.slice(2));
}
