#!/usr/bin/env node
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { copyFileAtomic, writeFileAtomic } from './lib/atomic-write.mjs';

const markerName = '.peerpact-install.json';
const source = fs.realpathSync(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..'));
const hash = (file) => createHash('sha256').update(fs.readFileSync(file)).digest('hex');

function stat(file) {
  try { return fs.lstatSync(file); } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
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
  if (stat(file)) return fs.realpathSync(file);
  return path.join(canonical(path.dirname(file)), path.basename(file));
}

function parseArgs(args) {
  const options = { apply: false, check: false, mode: 'symlink', explicitMode: false, updateMode: null, target: path.join(os.homedir(), '.gemini', 'config', 'plugins', 'peerpact') };
  let dryRun = false;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === '--apply') options.apply = true;
    else if (arg === '--check') options.check = true;
    else if (arg === '--dry-run') dryRun = true;
    else if (arg === '--mode' || arg === '--target' || arg === '--update-mode') {
      const value = args[++index];
      if (!value || value.startsWith('--')) throw new Error(`Missing ${arg} argument`);
      if (arg === '--mode') { options.mode = value; options.explicitMode = true; }
      else if (arg === '--update-mode') options.updateMode = value;
      else options.target = value;
    } else throw new Error(`Unknown argument: ${arg}`);
  }
  if (!['symlink', 'copy'].includes(options.mode)) throw new Error('Invalid mode: expected symlink or copy');
  if (options.updateMode !== null) {
    if (!['incremental', 'clean'].includes(options.updateMode)) throw new Error('Invalid update mode: expected incremental or clean');
    if (options.explicitMode && options.mode !== 'copy') throw new Error('--update-mode requires --mode copy');
    if (!options.explicitMode) options.mode = 'copy';
  }
  if (dryRun && options.apply) throw new Error('--apply and --dry-run cannot be combined');
  options.target = path.resolve(options.target);
  return options;
}

function validateTarget(target) {
  // Resolve parent aliases, but leave the final link for ownership validation.
  const resolved = path.join(canonical(path.dirname(target)), path.basename(target));
  const root = path.parse(resolved).root;
  const home = canonical(os.homedir());
  const containers = ['.gemini', '.gemini/config', '.gemini/config/plugins'].map((rel) => path.resolve(home, rel));
  const systemDirs = process.platform === 'win32'
    ? ['Windows', 'Program Files', 'Program Files (x86)', 'ProgramData', '$Recycle.Bin', 'System Volume Information'].map((dir) => path.join(root, dir))
    : ['/bin', '/sbin', '/boot', '/dev', '/etc', '/lib', '/lib64', '/proc', '/sys', '/usr', '/var'];
  // macOS resolves /etc to /private/etc before protected-target validation.
  if (process.platform === 'darwin') systemDirs.push('/private/etc');
  if (samePath(resolved, root) || within(resolved, home) || containers.some((dir) => samePath(dir, resolved)) || systemDirs.some((dir) => within(dir, resolved))) {
    throw new Error(`Unsafe root/system/home target: ${target}`);
  }
  if (within(source, resolved) || within(resolved, source)) throw new Error(`Unsafe source-overlap target: ${target}`);
  if (process.platform === 'win32' && (/[. ]$/.test(path.basename(target)) || /[:*?"<>|]/.test(resolved.slice(root.length)))) throw new Error(`Unsafe target: ${target}`);
  return resolved;
}

function inventory() {
  const files = Object.create(null);
  const directories = [];
  function visit(dir, relative = '') {
    for (const name of fs.readdirSync(dir).sort()) {
      const rel = relative ? `${relative}/${name}` : name;
      if (rel === markerName) throw new Error('Source contains reserved installer ownership marker');
      const file = path.join(dir, name);
      const info = fs.lstatSync(file);
      if (info.isSymbolicLink()) throw new Error(`Unsafe source link: ${rel}`);
      if (info.isDirectory()) { directories.push(rel); visit(file, rel); }
      else if (info.isFile()) files[rel] = hash(file);
      else throw new Error(`Unsupported source asset: ${rel}`);
    }
  }
  visit(source);
  const manifest = JSON.parse(fs.readFileSync(path.join(source, 'plugin.json'), 'utf8'));
  if (JSON.stringify(Object.keys(manifest).sort()) !== JSON.stringify(['author', 'homepage', 'name', 'repository']) || manifest.name !== 'PeerPact') {
    throw new Error('Invalid PeerPact source manifest');
  }
  return { files, directories };
}

function ownership(target) {
  const marker = path.join(target, markerName);
  const info = stat(marker);
  if (!info || !info.isFile() || info.isSymbolicLink() || info.nlink !== 1) throw new Error('Unowned conflicting non-empty directory: missing or linked ownership marker');
  let record;
  try { record = JSON.parse(fs.readFileSync(marker, 'utf8')); } catch (error) {
    throw new Error(`Invalid ownership marker: ${error.message}`);
  }
  if (record?.version !== 1 || record.name !== 'peerpact' || record.mode !== 'copy' || !record.files || typeof record.files !== 'object' || Array.isArray(record.files)) {
    throw new Error('Invalid ownership marker');
  }
  for (const [rel, digest] of Object.entries(record.files)) {
    const parts = rel.split('/');
    if (!rel || rel === markerName || parts.some((part) => !part || part === '.' || part === '..' || /[\\:]/.test(part)) || typeof digest !== 'string' || !/^[a-f0-9]{64}$/.test(digest)) {
      throw new Error('Invalid ownership marker path or hash');
    }
  }
  return record;
}

function safeAsset(target, rel) {
  let current = target;
  const parts = rel.split('/');
  for (let index = 0; index < parts.length; index += 1) {
    current = path.join(current, parts[index]);
    const info = stat(current);
    if (!info) return null;
    if (info.isSymbolicLink() || (info.isFile() && info.nlink !== 1)) throw new Error(`Conflicting asset link: ${rel}`);
    if (index < parts.length - 1 && !info.isDirectory()) throw new Error(`Conflicting asset directory: ${rel}`);
  }
  return stat(current);
}

function isLegacyPeerPactCopy(target) {
  if (path.basename(target).toLowerCase() !== 'peerpact') return false;
  const manifestPath = path.join(target, 'plugin.json');
  const info = stat(manifestPath);
  if (!info || !info.isFile() || info.isSymbolicLink() || info.nlink !== 1) return false;
  try {
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    return Boolean(manifest && typeof manifest === 'object' && !Array.isArray(manifest) && manifest.name === 'PeerPact');
  } catch {
    return false;
  }
}

function inspect(target, { allowLegacyPeerPact = false } = {}) {
  const info = stat(target);
  if (!info) return { mode: null, empty: true, record: null };
  if (info.isSymbolicLink()) {
    let linked;
    try { linked = fs.realpathSync(target); } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      throw new Error('Drifted or dangling target link');
    }
    if (!samePath(linked, source)) throw new Error('Conflicting target link: source mismatch');
    return { mode: 'symlink', empty: false, record: null };
  }
  if (!info.isDirectory()) throw new Error('Conflicting target file: expected directory');
  if (fs.readdirSync(target).length === 0) return { mode: null, empty: true, record: null };
  if (allowLegacyPeerPact && !stat(path.join(target, markerName)) && isLegacyPeerPactCopy(target)) {
    return { mode: 'copy', empty: false, record: null };
  }
  return { mode: 'copy', empty: false, record: ownership(target) };
}

function check(target, state, assets, expectedMode) {
  if (!state.mode) throw new Error('Missing installed plugin target');
  if (expectedMode && expectedMode !== state.mode) throw new Error(`Installed mode mismatch: expected ${expectedMode}, found ${state.mode}`);
  if (state.mode === 'symlink') return;
  for (const rel of assets.directories) {
    if (!safeAsset(target, rel)?.isDirectory()) throw new Error(`Missing or drifted directory: ${rel}`);
  }
  for (const [rel, digest] of Object.entries(assets.files)) {
    const info = safeAsset(target, rel);
    if (!info?.isFile()) throw new Error(`Missing or drifted file: ${rel}`);
    if (hash(path.join(target, rel)) !== digest) throw new Error(`Drifted file mismatch: ${rel}`);
  }
}

function preflightCopy(target, state, assets) {
  const owned = state.record?.files ?? Object.create(null);
  for (const rel of assets.directories) {
    const info = safeAsset(target, rel);
    if (info && !info.isDirectory()) throw new Error(`Conflicting directory: ${rel}`);
  }
  // Validate all old managed files before writing anything, including removed assets.
  for (const [rel, digest] of Object.entries(owned)) {
    const info = safeAsset(target, rel);
    if (info && (!info.isFile() || hash(path.join(target, rel)) !== digest)) throw new Error(`Locally modified managed file conflict: ${rel}`);
  }
  for (const rel of Object.keys(assets.files)) {
    const info = safeAsset(target, rel);
    if (info && (!Object.hasOwn(owned, rel) || !info.isFile())) throw new Error(`Unowned file conflict: ${rel}`);
  }
}

function apply(target, state, assets, mode) {
  if (state.mode && state.mode !== mode) throw new Error(`Refusing mode conversion from ${state.mode} to ${mode}`);
  if (mode === 'symlink') {
    if (state.mode === 'symlink') return;
    fs.mkdirSync(path.dirname(target), { recursive: true });
    if (stat(target)) fs.rmdirSync(target); // Only an empty, validated directory reaches here.
    fs.symlinkSync(source, target, process.platform === 'win32' ? 'junction' : 'dir');
    return;
  }
  preflightCopy(target, state, assets);
  fs.mkdirSync(target, { recursive: true });
  for (const rel of assets.directories) fs.mkdirSync(path.join(target, rel), { recursive: true });
  for (const [rel, digest] of Object.entries(assets.files)) {
    const destination = path.join(target, rel);
    if (!stat(destination) || hash(destination) !== digest) copyFileAtomic(path.join(source, rel), destination);
  }
  // Retain hashes for removed assets: never delete user files or forget their ownership.
  const record = { version: 1, name: 'peerpact', mode: 'copy', files: { ...state.record?.files, ...assets.files } };
  const marker = path.join(target, markerName);
  const content = `${JSON.stringify(record, null, 2)}\n`;
  if (!stat(marker) || fs.readFileSync(marker, 'utf8') !== content) writeFileAtomic(marker, content, { encoding: 'utf8' });
}

try {
  const options = parseArgs(process.argv.slice(2));
  const target = validateTarget(options.target);
  const assets = inventory();
  let state = inspect(target, { allowLegacyPeerPact: Boolean(options.updateMode) && !options.check });
  const mode = options.check && !options.apply && !options.explicitMode ? state.mode ?? options.mode : options.mode;
  let updateResult = null;
  if (options.apply) {
    if (options.updateMode) {
      if (state.mode && state.mode !== 'copy') throw new Error(`Refusing mode conversion from ${state.mode} to copy`);
      const { applyPluginUpdate } = await import('./updater.mjs');
      updateResult = applyPluginUpdate({ mode: options.updateMode, dryRun: false, targetDir: target, sourceDir: source });
    } else {
      apply(target, state, assets, mode);
    }
    state = inspect(target);
    check(target, state, assets, mode);
  } else if (options.check) check(target, state, assets, options.explicitMode ? mode : null);
  else {
    if (state.mode && state.mode !== mode) throw new Error(`Refusing mode conversion from ${state.mode} to ${mode}`);
    if (options.updateMode) {
      const { applyPluginUpdate } = await import('./updater.mjs');
      updateResult = applyPluginUpdate({ mode: options.updateMode, dryRun: true, targetDir: target, sourceDir: source });
    } else if (mode === 'copy') preflightCopy(target, state, assets);
  }
  const output = { ok: true, action: options.apply ? 'apply' : options.check ? 'check' : 'dry-run', source, target, mode, files: Object.keys(assets.files) };
  if (options.updateMode) {
    output.updateMode = options.updateMode;
    output.filesUpdated = updateResult?.files_updated ?? [];
    output.filesRemoved = updateResult?.files_removed ?? [];
  }
  console.log(JSON.stringify(output, null, 2));
} catch (error) {
  console.error(JSON.stringify({ ok: false, error: error.message }));
  process.exitCode = 1;
}
