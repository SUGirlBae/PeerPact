import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { copyFileAtomic, writeFileAtomic } from './atomic-write.mjs';
import {
  evaluateVersionTransition,
  loadReleaseState,
  saveReleaseState,
} from './release-state.mjs';

const ACTIVE_PHASES = new Set(['prepared', 'committing', 'failed']);
const ALL_PHASES = new Set(['checked', 'verified', 'prepared', 'committing', 'ready', 'rolled_back', 'failed']);

function kernelBootIdentity() {
  try {
    const id = fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim();
    if (/^[a-f0-9-]{16,64}$/i.test(id)) return { bootId: id, bootEpochMs: null };
  } catch {
    // Windows and restricted procfs environments fall back to a tolerant epoch.
  }
  const epoch = Date.now() - os.uptime() * 1000;
  return { bootId: `epoch:${Math.round(epoch)}`, bootEpochMs: epoch };
}

const BOOT_IDENTITY = kernelBootIdentity();
const PROCESS_IDENTITY = Object.freeze({
  schemaVersion: 1,
  pid: process.pid,
  processStartMs: Math.round(Date.now() - process.uptime() * 1000),
  processStartToken: randomUUID(),
  bootId: BOOT_IDENTITY.bootId,
  bootEpochMs: BOOT_IDENTITY.bootEpochMs,
  bootTimeMs: BOOT_IDENTITY.bootEpochMs ?? (Date.now() - os.uptime() * 1000),
});

function coded(code, message, cause) {
  const error = new Error(message, cause ? { cause } : undefined);
  error.code = code;
  return error;
}

function exists(file) {
  try {
    return fs.lstatSync(file);
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
}

function validateManifest(pluginDir, { required = true } = {}) {
  const manifestFile = path.join(pluginDir, 'plugin.json');
  const info = exists(manifestFile);
  if (!info) {
    if (required) throw coded('invalid_plugin_manifest', `Missing plugin.json in ${pluginDir}`);
    return false;
  }
  if (!info.isFile() || info.isSymbolicLink()) {
    throw coded('invalid_plugin_manifest', `plugin.json must be a regular file: ${manifestFile}`);
  }
  let manifest;
  try {
    manifest = JSON.parse(fs.readFileSync(manifestFile, 'utf8'));
  } catch (error) {
    throw coded('invalid_plugin_manifest', `Cannot parse plugin.json: ${error.message}`, error);
  }
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)
    || JSON.stringify(Object.keys(manifest).sort()) !== JSON.stringify(['author', 'homepage', 'name', 'repository'])
    || manifest.name !== 'PeerPact') {
    throw coded('invalid_plugin_manifest', 'Transactional plugin.json must retain the exact four-key PeerPact schema');
  }
  return true;
}

function journalFile(stateDir) {
  return path.join(stateDir, 'transaction.json');
}

function lockFile(stateDir) {
  return path.join(stateDir, 'update.lock');
}

function stateFile(stateDir) {
  return path.join(stateDir, 'release-state.json');
}

function writeJournal(stateDir, journal, phase) {
  if (!ALL_PHASES.has(phase)) throw coded('invalid_transaction_phase', `Unknown transaction phase: ${phase}`);
  journal.phase = phase;
  journal.updatedAt = new Date().toISOString();
  journal.history.push({ phase, at: journal.updatedAt });
  writeFileAtomic(journalFile(stateDir), `${JSON.stringify(journal, null, 2)}\n`, { encoding: 'utf8' });
}

function updatePending(stateDir, txId, releaseStateFile = stateFile(stateDir)) {
  const state = loadReleaseState(releaseStateFile);
  state.pendingTransaction = txId;
  saveReleaseState(releaseStateFile, state, { touch: true });
}

function manifestFileSet(entries) {
  const manifest = { schemaVersion: 1, entries };
  return {
    ...manifest,
    sha256: createHash('sha256').update(JSON.stringify(manifest)).digest('hex'),
  };
}

function buildVerifiedGeneration({ release, channel, txId, verifiedAt, attestationRef, pluginDir, binaryPaths }) {
  const pluginFiles = walkRegularFiles(pluginDir).map((entry) => ({
    path: entry.rel,
    sha256: entry.sha256,
    size: entry.size,
  }));
  const binaryEntries = binaryPaths
    .filter((binaryPath) => exists(binaryPath))
    .map((binaryPath) => ({
      path: binaryPath,
      ...hashAndSize(binaryPath),
    }));
  return {
    tag: release.tag,
    version: release.version,
    commit: release.commit ?? null,
    digest: release.digest ?? null,
    channel,
    platform: process.platform,
    arch: process.arch,
    txId,
    verifiedAt,
    attestationRef: attestationRef ?? null,
    binaryManifest: manifestFileSet(binaryEntries),
    pluginManifest: manifestFileSet(pluginFiles),
  };
}

function restorePreviousReleaseState(stateDir, journal) {
  if (!journal.previousReleaseState) {
    updatePending(stateDir, null, journal.releaseStateFile);
    return;
  }
  saveReleaseState(journal.releaseStateFile ?? stateFile(stateDir), {
    ...journal.previousReleaseState,
    pendingTransaction: null,
  }, { touch: true });
}

function pidAlive(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return null;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    if (error?.code === 'ESRCH' || error?.code === 'EINVAL') return false;
    if (error?.code === 'EPERM') return true;
    throw error;
  }
}

export function bootIdentityMatches(record, current = PROCESS_IDENTITY) {
  if (!record || typeof record !== 'object' || !current || typeof current !== 'object') return false;
  if (record.bootId === current.bootId) return true;
  return Boolean(
    record.bootId?.startsWith('epoch:')
    && current.bootId?.startsWith('epoch:')
    && typeof record.bootEpochMs === 'number'
    && typeof current.bootEpochMs === 'number'
    && Math.abs(record.bootEpochMs - current.bootEpochMs) <= 60_000,
  );
}

function processRecordIsLive(record) {
  if (!record || typeof record !== 'object') return true;
  if (record.pid === process.pid) {
    return record.processStartToken === PROCESS_IDENTITY.processStartToken;
  }
  const alive = pidAlive(record.pid);
  if (alive !== true) return false;
  if (!bootIdentityMatches(record, PROCESS_IDENTITY)) return false;
  if (typeof record.processStartMs === 'number' && record.processStartMs < PROCESS_IDENTITY.bootTimeMs - 2000) return false;
  return true;
}

function lockRecord(txId) {
  return {
    schemaVersion: 1,
    pid: process.pid,
    txId,
    processStartMs: PROCESS_IDENTITY.processStartMs,
    processStartToken: PROCESS_IDENTITY.processStartToken,
    bootId: PROCESS_IDENTITY.bootId,
    bootEpochMs: PROCESS_IDENTITY.bootEpochMs,
  };
}

function parseLockRecord(text) {
  try {
    const record = JSON.parse(text);
    if (!record || typeof record !== 'object' || Array.isArray(record)) return null;
    return record;
  } catch {
    return null;
  }
}

export function acquireUpdateLock(stateDir, txId, options = {}) {
  const resolvedState = path.resolve(stateDir);
  fs.mkdirSync(resolvedState, { recursive: true });
  const file = lockFile(resolvedState);
  for (let attempt = 0; attempt < 4; attempt += 1) {
    try {
      const fd = fs.openSync(file, 'wx', 0o600);
      try {
        fs.writeFileSync(fd, `${JSON.stringify(lockRecord(txId))}\n`, 'utf8');
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      return { status: 'acquired', lockPath: file, txId };
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error;
      let rawBefore;
      try {
        rawBefore = fs.readFileSync(file, 'utf8');
      } catch (readError) {
        if (readError?.code === 'ENOENT') continue;
        throw readError;
      }
      const record = parseLockRecord(rawBefore);
      if (!record) {
        throw coded('update_locked', `Update lock is unreadable; refusing automatic removal: ${file}`);
      }
      if (processRecordIsLive(record)) {
        throw coded('update_locked', `Another updater holds ${file} (PID ${record.pid ?? 'unknown'})`);
      }
      if (typeof options.onStaleLockObserved === 'function') options.onStaleLockObserved({ lockPath: file, record });
      const quarantine = `${file}.stale.${process.pid}.${randomUUID()}`;
      let moved = false;
      try {
        fs.renameSync(file, quarantine);
        moved = true;
      } catch (renameError) {
        if (renameError?.code === 'ENOENT') continue;
        throw renameError;
      }
      let quarantinedRaw = null;
      try {
        quarantinedRaw = fs.readFileSync(quarantine, 'utf8');
      } catch {
        quarantinedRaw = null;
      }
      const quarantined = parseLockRecord(quarantinedRaw);
      const matchesStale = moved
        && quarantined
        && quarantinedRaw === rawBefore
        && quarantined.pid === record.pid
        && quarantined.txId === record.txId
        && !processRecordIsLive(quarantined);
      if (!matchesStale) {
        // A new live lock replaced the stale record before rename. Restore it atomically
        // without clobbering any lock currently at the canonical path.
        let restored = false;
        try {
          fs.linkSync(quarantine, file);
          restored = true;
        } catch (linkError) {
          if (linkError?.code !== 'EEXIST' && linkError?.code !== 'ENOENT') {
            try { fs.copyFileSync(quarantine, file, fs.constants.COPYFILE_EXCL); restored = true; } catch { /* canonical lock already exists */ }
          }
        }
        try { fs.unlinkSync(quarantine); } catch (unlinkError) { if (unlinkError?.code !== 'ENOENT') throw unlinkError; }
        if (restored) throw coded('update_locked', `Stale-lock takeover race lost for ${file}`);
        continue;
      }
      fs.unlinkSync(quarantine);
    }
  }
  throw coded('update_locked', `Could not acquire update lock: ${file}`);
}

export function releaseUpdateLock(stateDir, txId, options = {}) {
  const file = lockFile(path.resolve(stateDir));
  try {
    const record = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (record?.txId !== txId) return false;
    if (options.expectedToken && record.processStartToken !== options.expectedToken) return false;
    if (record.processStartToken !== PROCESS_IDENTITY.processStartToken) return false;
    fs.unlinkSync(file);
    return true;
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error;
    return false;
  }
}

function assertLockOwned(stateDir, txId) {
  const file = lockFile(stateDir);
  let record;
  try {
    record = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (error) {
    throw coded('update_locked', `Update lock ownership lost before mutation/commit: ${file}`, error);
  }
  if (record?.txId !== txId || record.processStartToken !== PROCESS_IDENTITY.processStartToken) {
    throw coded('update_locked', `Update lock ownership token changed for ${file}`);
  }
}

function acquireLock(stateDir, txId) {
  return acquireUpdateLock(stateDir, txId);
}

function releaseLock(stateDir, txId) {
  return releaseUpdateLock(stateDir, txId);
}

function readJournal(stateDir) {
  let journal;
  try {
    journal = JSON.parse(fs.readFileSync(journalFile(stateDir), 'utf8'));
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw coded('invalid_transaction_journal', `Cannot read transaction journal: ${error.message}`, error);
  }
  if (!journal || typeof journal !== 'object' || !ALL_PHASES.has(journal.phase)
    || typeof journal.txId !== 'string' || !/^[0-9a-fA-F-]+$/.test(journal.txId)
    || !Array.isArray(journal.history) || !Array.isArray(journal.binaries)) {
    throw coded('invalid_transaction_journal', 'Invalid transaction journal schema');
  }
  return journal;
}

function assertNoLinks(target, label) {
  const info = exists(target);
  if (info?.isSymbolicLink()) throw coded('unsafe_transaction_target', `${label} must not be a symbolic link: ${target}`);
  if (info && !info.isDirectory() && !info.isFile()) throw coded('unsafe_transaction_target', `${label} has unsupported file type: ${target}`);
}

function hashAndSize(file) {
  const data = fs.readFileSync(file);
  return { sha256: createHash('sha256').update(data).digest('hex'), size: data.length };
}

function walkRegularFiles(root, relPrefix = '') {
  const out = [];
  const info = fs.lstatSync(root);
  if (info.isSymbolicLink()) throw coded('snapshot_integrity_failed', `Snapshot contains a symbolic link: ${relPrefix || root}`);
  if (info.isFile()) {
    out.push({ rel: relPrefix, ...hashAndSize(root) });
    return out;
  }
  if (!info.isDirectory()) throw coded('snapshot_integrity_failed', `Snapshot contains unsupported entry: ${relPrefix || root}`);
  for (const name of fs.readdirSync(root).sort()) {
    const rel = relPrefix ? `${relPrefix}/${name}` : name;
    out.push(...walkRegularFiles(path.join(root, name), rel));
  }
  return out;
}

function buildSnapshotManifest(snapshotDir, pluginExisted, binaries) {
  const entries = [];
  if (pluginExisted) {
    const pluginSnap = path.join(snapshotDir, 'plugin');
    if (!exists(pluginSnap)) throw coded('snapshot_integrity_failed', 'Snapshot plugin directory is missing');
    for (const file of walkRegularFiles(pluginSnap)) {
      entries.push({ kind: 'plugin', path: `plugin/${file.rel}`, sha256: file.sha256, size: file.size });
    }
  }
  binaries.forEach((binary, index) => {
    if (!binary.existed) return;
    const info = fs.lstatSync(binary.snapshot);
    if (!info.isFile() || info.isSymbolicLink()) throw coded('snapshot_integrity_failed', `Snapshot binary is not a regular file: ${index}`);
    const digest = hashAndSize(binary.snapshot);
    entries.push({ kind: 'binary', path: `binaries/${index}`, sha256: digest.sha256, size: digest.size });
  });
  const manifest = { schemaVersion: 1, entries };
  return {
    snapshotManifest: manifest,
    snapshotManifestSha256: createHash('sha256').update(JSON.stringify(manifest)).digest('hex'),
  };
}

function detectSnapshotFormat(journal) {
  if (journal?.snapshotManifest && typeof journal.snapshotManifest === 'object' && !Array.isArray(journal.snapshotManifest)
    && Array.isArray(journal.snapshotManifest.entries)) {
    return 'entries';
  }
  if (journal?.snapshotManifest && typeof journal.snapshotManifest === 'object' && !Array.isArray(journal.snapshotManifest)) {
    return 'map';
  }
  throw coded('snapshot_integrity_failed', 'Snapshot manifest is missing or malformed');
}

function expectedBinarySnapshotPath(journal, binary, index, format) {
  if (format === 'map') {
    const base = path.basename(binary?.path ?? '');
    if (!base) return null;
    return path.resolve(journal.snapshotDir, 'binaries', base);
  }
  return path.resolve(journal.snapshotDir, 'binaries', String(index));
}

function verifySnapshotIntegrity(journal) {
  if (!journal.snapshotManifest || !journal.snapshotManifestSha256) {
    throw coded('snapshot_integrity_failed', 'Snapshot manifest is missing');
  }
  const actualManifestDigest = createHash('sha256').update(JSON.stringify(journal.snapshotManifest)).digest('hex');
  if (actualManifestDigest !== journal.snapshotManifestSha256) {
    throw coded('snapshot_integrity_failed', 'Snapshot manifest digest mismatch');
  }
  const format = detectSnapshotFormat(journal);
  const snapshotDir = path.resolve(journal.snapshotDir);
  const root = path.resolve(path.dirname(journalFile(journal.stateDir)), 'lkg');
  if (!inside(root, snapshotDir)) throw coded('uncontained_journal_path', 'Snapshot directory escapes LKG root');

  const walkAllSnapshot = (dir, relPrefix = '') => {
    const out = new Map();
    const visit = (current, rel) => {
      const info = fs.lstatSync(current);
      if (info.isSymbolicLink()) throw coded('snapshot_integrity_failed', `Snapshot contains a symbolic link: ${rel || current}`);
      if (info.isDirectory()) {
        for (const name of fs.readdirSync(current).sort()) visit(path.join(current, name), rel ? `${rel}/${name}` : name);
      } else if (info.isFile()) {
        out.set(rel, hashAndSize(current));
      } else {
        throw coded('snapshot_integrity_failed', `Snapshot contains unsupported entry: ${rel || current}`);
      }
    };
    visit(dir, relPrefix);
    return out;
  };

  if (format === 'map') {
    const manifest = journal.snapshotManifest;
    const actual = walkAllSnapshot(snapshotDir);
    const keys = Object.keys(manifest).sort();
    const actualKeys = [...actual.keys()].sort();
    if (JSON.stringify(keys) !== JSON.stringify(actualKeys)) {
      throw coded('snapshot_integrity_failed', 'Snapshot file set does not match manifest');
    }
    for (const key of keys) {
      if (!/^[a-zA-Z0-9._/-]+$/.test(key) || key.startsWith('/') || key.split('/').some((part) => !part || part === '.' || part === '..')) {
        throw coded('snapshot_integrity_failed', `Unsafe snapshot manifest path: ${key}`);
      }
      if (!/^[a-f0-9]{64}$/.test(manifest[key]) || actual.get(key)?.sha256 !== manifest[key]) {
        throw coded('snapshot_integrity_failed', `Snapshot hash mismatch: ${key}`);
      }
    }
    journal.binaries.forEach((binary, index) => {
      if (!binary.existed) return;
      const expectedPath = expectedBinarySnapshotPath(journal, binary, index, format);
      const actualPath = typeof binary.snapshot === 'string' ? path.resolve(binary.snapshot) : null;
      if (!actualPath || !lexicalEqual(actualPath, expectedPath) || !realContained(snapshotDir, actualPath)) {
        throw coded('uncontained_journal_path', `Journal binary snapshot path escapes canonical snapshot slot: ${binary?.snapshot}`);
      }
    });
    return;
  }

  const expected = new Map(journal.snapshotManifest.entries.map((entry) => [entry.path, entry]));
  const actual = new Set();

  if (journal.pluginExisted) {
    const pluginSnap = path.join(snapshotDir, 'plugin');
    if (!exists(pluginSnap) || fs.lstatSync(pluginSnap).isSymbolicLink()) {
      throw coded('snapshot_integrity_failed', 'Snapshot plugin directory is missing or linked');
    }
    for (const file of walkRegularFiles(pluginSnap)) {
      const rel = `plugin/${file.rel}`;
      actual.add(rel);
      const entry = expected.get(rel);
      if (!entry || entry.kind !== 'plugin' || entry.sha256 !== file.sha256 || entry.size !== file.size) {
        throw coded('snapshot_integrity_failed', `Snapshot plugin file does not match manifest: ${rel}`);
      }
    }
  }
  journal.binaries.forEach((binary, index) => {
    if (!binary.existed) return;
    const rel = `binaries/${index}`;
    const expectedSnapshot = expectedBinarySnapshotPath(journal, binary, index, format);
    const actualSnapshot = typeof binary.snapshot === 'string' ? path.resolve(binary.snapshot) : null;
    if (!actualSnapshot || !lexicalEqual(actualSnapshot, expectedSnapshot)) {
      throw coded('uncontained_journal_path', `Journal binary snapshot path escapes canonical snapshot slot: ${binary?.snapshot}`);
    }
    if (!realContained(snapshotDir, actualSnapshot)) {
      throw coded('uncontained_journal_path', `Journal binary snapshot path is not contained: ${binary?.snapshot}`);
    }
    actual.add(rel);
    const info = exists(actualSnapshot);
    if (!info || !info.isFile() || info.isSymbolicLink()) {
      throw coded('snapshot_integrity_failed', `Snapshot binary missing or linked: ${rel}`);
    }
    const digest = hashAndSize(actualSnapshot);
    const entry = expected.get(rel);
    if (!entry || entry.kind !== 'binary' || entry.sha256 !== digest.sha256 || entry.size !== digest.size) {
      throw coded('snapshot_integrity_failed', `Snapshot binary does not match manifest: ${rel}`);
    }
  });
  for (const entry of expected.values()) {
    if (!actual.has(entry.path)) throw coded('snapshot_integrity_failed', `Snapshot manifest file is missing: ${entry.path}`);
  }
  const actualAll = walkAllSnapshot(snapshotDir);
  for (const rel of actualAll.keys()) {
    if (!actual.has(rel)) throw coded('snapshot_integrity_failed', `Snapshot contains unexpected extra file: ${rel}`);
  }
}

function lexicalEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const left = path.resolve(a);
  const right = path.resolve(b);
  return process.platform === 'win32'
    ? left.toLowerCase() === right.toLowerCase()
    : left === right;
}

function lexicalInside(root, target) {
  const rel = path.relative(path.resolve(root), path.resolve(target));
  return rel === '' || (!rel.startsWith(`..${path.sep}`) && rel !== '..' && !path.isAbsolute(rel));
}

function realContained(root, target, { allowEqual = false } = {}) {
  const resolvedRoot = path.resolve(root);
  const resolvedTarget = path.resolve(target);
  if (!lexicalInside(resolvedRoot, resolvedTarget)) return false;
  if (!allowEqual && resolvedRoot === resolvedTarget) return false;
  const rootInfo = exists(resolvedRoot);
  if (!rootInfo || !rootInfo.isDirectory() || rootInfo.isSymbolicLink()) return false;
  const realRoot = fs.realpathSync(resolvedRoot);
  let cursor = resolvedTarget;
  while (true) {
    const info = exists(cursor);
    if (info) {
      if (info.isSymbolicLink()) return false;
      return lexicalInside(realRoot, fs.realpathSync(cursor), allowEqual);
    }
    const parent = path.dirname(cursor);
    if (parent === cursor) return false;
    cursor = parent;
    if (!lexicalInside(resolvedRoot, cursor)) return false;
  }
}

function inside(root, target) {
  const rel = path.relative(path.resolve(root), path.resolve(target));
  return rel === '' || (!rel.startsWith(`..${path.sep}`) && rel !== '..' && !path.isAbsolute(rel));
}

function assertAuthorizedRecoveryPaths(journal, options) {
  const expectedState = typeof journal.stateDir === 'string' && journal.stateDir
    ? path.resolve(journal.stateDir)
    : path.resolve(options.stateDir ?? journal.stateDir ?? '');
  if (typeof journal.stateDir === 'string' && options.stateDir
    && !lexicalEqual(path.resolve(options.stateDir), journal.stateDir)) {
    throw coded('uncontained_journal_path', 'Journal stateDir escapes authorized recovery stateDir');
  }
  const allowedPluginRoots = Array.isArray(options.allowedPluginRoots) ? [...options.allowedPluginRoots] : [];
  const installerStateLeaf = path.basename(expectedState);
  if (allowedPluginRoots.length === 0 && !options.pluginDir) {
    const stateLeaf = path.basename(expectedState);
    if (stateLeaf !== '.peerpact-tx') {
      throw coded('uncontained_journal_path', 'No authorized plugin root was supplied for recovery');
    }
    let homeDir = path.dirname(expectedState);
    if (path.basename(homeDir) === 'bin') homeDir = path.dirname(homeDir);
    const inferredPluginRoot = path.join(homeDir, '.gemini', 'config', 'plugins');
    const expectedPlugin = path.join(inferredPluginRoot, 'peerpact');
    if (!lexicalEqual(journal.pluginDir, expectedPlugin)) {
      throw coded('uncontained_journal_path', 'Installer journal pluginDir does not match the canonical PeerPact target');
    }
    allowedPluginRoots.push(inferredPluginRoot);
  }
  const authPlugin = options.pluginDir ? path.resolve(options.pluginDir) : null;
  const pluginOkay = (authPlugin && lexicalEqual(journal.pluginDir, authPlugin))
    || allowedPluginRoots.some((root) => realContained(root, journal.pluginDir));
  if (!journal.pluginDir || !pluginOkay) {
    throw coded('uncontained_journal_path', 'Journal plugin path is not authorized for recovery');
  }
  if (typeof journal.pluginDir !== 'string' || !path.isAbsolute(journal.pluginDir)) {
    throw coded('uncontained_journal_path', 'Journal plugin path is not absolute');
  }
  if (lexicalEqual(journal.pluginDir, journal.snapshotDir)) {
    throw coded('uncontained_journal_path', 'Journal plugin path overlaps its snapshot');
  }
  const pluginInfo = exists(journal.pluginDir);
  if (pluginInfo?.isSymbolicLink()) {
    throw coded('uncontained_journal_path', 'Journal plugin target is a symbolic link');
  }
  const allowedBins = (Array.isArray(options.binaryPaths) ? options.binaryPaths : []).map((item) => path.resolve(item));
  const allowedRoots = Array.isArray(options.allowedBinaryRoots) ? [...options.allowedBinaryRoots] : [];
  if (allowedBins.length === 0 && allowedRoots.length === 0 && installerStateLeaf === '.peerpact-tx') {
    const installerBinDir = path.dirname(expectedState);
    if (!journal.binaries.every((binary) => typeof binary?.path === 'string'
      && lexicalEqual(path.dirname(path.resolve(binary.path)), installerBinDir))) {
      throw coded('uncontained_journal_path', 'Installer journal binary paths do not match its authorized install directory');
    }
    allowedRoots.push(installerBinDir);
  }
  const allowedNames = new Set(['peerpact-node', 'peerpact-node.exe', 'peerpact-relay', 'peerpact-relay.exe']);
  for (const binary of journal.binaries) {
    const resolved = typeof binary?.path === 'string' && path.isAbsolute(binary.path) ? path.resolve(binary.path) : null;
    if (!resolved || !allowedNames.has(path.basename(resolved).toLowerCase())) {
      throw coded('uncontained_journal_path', `Journal binary path is not authorized: ${binary?.path}`);
    }
    const info = exists(resolved);
    if (info?.isSymbolicLink()) {
      throw coded('uncontained_journal_path', `Journal binary target is a symbolic link: ${resolved}`);
    }
    const direct = allowedBins.some((item) => lexicalEqual(item, resolved));
    const contained = allowedRoots.some((root) => realContained(root, resolved));
    if (!direct && !contained) {
      throw coded('uncontained_journal_path', `Journal binary path is not authorized: ${binary?.path}`);
    }
  }
  if (journal.releaseStateFile !== undefined) {
    const releaseFile = path.resolve(journal.releaseStateFile);
    const authorizedDirect = options.releaseStateFile && lexicalEqual(options.releaseStateFile, releaseFile);
    const containmentBase = options.stateDir ?? expectedState;
    const contained = containmentBase ? realContained(containmentBase, releaseFile) : false;
    const releaseRootsContain = allowedRoots.some((root) => realContained(root, releaseFile));
    const canonicalDefault = !options.releaseStateFile && installerStateLeaf === '.peerpact-tx'
      && lexicalEqual(path.join(path.dirname(expectedState), '.peerpact-release.json'), releaseFile);
    if (!authorizedDirect && !contained && !releaseRootsContain && !canonicalDefault) {
      throw coded('uncontained_journal_path', 'Journal release-state path is not authorized for recovery');
    }
  }
}

function makeSnapshot(stateDir, journal, pluginDir, binaryPaths) {
  const snapshotDir = path.join(stateDir, 'lkg', journal.txId);
  const expectedParent = path.join(stateDir, 'lkg');
  if (path.dirname(snapshotDir) !== expectedParent) throw coded('invalid_transaction_snapshot', 'Unsafe snapshot path');
  fs.mkdirSync(snapshotDir, { recursive: true });
  assertNoLinks(pluginDir, 'Plugin directory');
  const pluginInfo = exists(pluginDir);
  journal.pluginExisted = Boolean(pluginInfo);
  if (pluginInfo) {
    if (!pluginInfo.isDirectory()) throw coded('unsafe_transaction_target', `Plugin target is not a directory: ${pluginDir}`);
    fs.cpSync(pluginDir, path.join(snapshotDir, 'plugin'), { recursive: true, dereference: false, errorOnExist: true });
  }
  journal.binaries = binaryPaths.map((binaryPath, index) => {
    assertNoLinks(binaryPath, 'Binary');
    const info = exists(binaryPath);
    const record = { path: path.resolve(binaryPath), existed: Boolean(info), snapshot: path.join(snapshotDir, 'binaries', String(index)) };
    if (info) {
      if (!info.isFile()) throw coded('unsafe_transaction_target', `Binary target is not a regular file: ${binaryPath}`);
      fs.mkdirSync(path.dirname(record.snapshot), { recursive: true });
      copyFileAtomic(binaryPath, record.snapshot);
    }
    return record;
  });
  journal.snapshotDir = snapshotDir;
  const { snapshotManifest, snapshotManifestSha256 } = buildSnapshotManifest(snapshotDir, journal.pluginExisted, journal.binaries);
  journal.snapshotManifest = snapshotManifest;
  journal.snapshotManifestSha256 = snapshotManifestSha256;
}

function restoreSnapshot(stateDir, journal) {
  const errors = [];
  const snapshotDir = path.resolve(journal.snapshotDir);
  const lkgRoot = path.dirname(journalFile(stateDir));
  const expected = path.resolve(lkgRoot, 'lkg', journal.txId);
  if (!realContained(lkgRoot, snapshotDir) || !lexicalEqual(snapshotDir, expected) || !realContained(snapshotDir, expected, { allowEqual: true })) {
    throw coded('uncontained_journal_path', 'Journal snapshot path escapes its LKG directory');
  }

  try {
    if (journal.pluginExisted) {
      fs.rmSync(journal.pluginDir, { recursive: true, force: true });
      fs.mkdirSync(path.dirname(journal.pluginDir), { recursive: true });
      fs.cpSync(path.join(snapshotDir, 'plugin'), journal.pluginDir, { recursive: true, dereference: false });
    } else {
      fs.rmSync(journal.pluginDir, { recursive: true, force: true });
    }
  } catch (error) {
    errors.push(error);
  }

  const format = detectSnapshotFormat(journal);
  journal.binaries.forEach((binary, index) => {
    try {
      if (binary.existed) {
        const expectedSnapshot = expectedBinarySnapshotPath(journal, binary, index, format);
        const actualSnapshot = typeof binary.snapshot === 'string' ? path.resolve(binary.snapshot) : null;
        if (!actualSnapshot || !lexicalEqual(actualSnapshot, expectedSnapshot) || !realContained(snapshotDir, actualSnapshot)) {
          throw coded('uncontained_journal_path', `Refusing binary restore from escaped snapshot slot: ${binary?.snapshot}`);
        }
        fs.mkdirSync(path.dirname(binary.path), { recursive: true });
        copyFileAtomic(actualSnapshot, binary.path);
      } else if (exists(binary.path)) {
        fs.unlinkSync(binary.path);
      }
    } catch (error) {
      errors.push(error);
    }
  });
  if (format === 'map') {
    const stateSnap = path.join(snapshotDir, 'release-state.json');
    const releaseTarget = journal.releaseStateFile ? path.resolve(journal.releaseStateFile) : null;
    try {
      if (stateSnap && exists(stateSnap) && releaseTarget) {
        fs.mkdirSync(path.dirname(releaseTarget), { recursive: true });
        copyFileAtomic(stateSnap, releaseTarget);
      } else if (releaseTarget && exists(releaseTarget)) {
        fs.unlinkSync(releaseTarget);
      }
    } catch (error) {
      errors.push(error);
    }
  }
  return errors;
}

async function runHealthVerifier(options, context, { required = false } = {}) {
  if (typeof options.verifyHealth !== 'function') {
    if (required) throw coded('missing_health_verifier', 'A verifyHealth callback is required before any transaction mutation');
    return { ok: true };
  }
  let result;
  try {
    result = await options.verifyHealth(context);
  } catch (error) {
    const healthError = coded('health_check_failed', error?.message || 'Health verifier threw', error);
    healthError.healthResult = null;
    throw healthError;
  }
  if (!result || typeof result !== 'object' || Array.isArray(result) || result.ok !== true) {
    const healthError = coded('health_check_failed', result?.message || 'Health verification did not return { ok: true }');
    healthError.healthResult = result ?? null;
    throw healthError;
  }
  return result;
}

async function rollback(stateDir, journal, options) {
  const errors = restoreSnapshot(stateDir, journal);
  // Hooks run in the reverse order of application, and BOTH always run.
  for (const [name, hook] of [['rollbackPlugin', options.rollbackPlugin], ['rollbackBinary', options.rollbackBinary]]) {
    if (typeof hook !== 'function') continue;
    try {
      await hook({ txId: journal.txId, snapshotDir: journal.snapshotDir });
    } catch (error) {
      errors.push(coded('rollback_hook_failed', `${name} failed: ${error.message}`, error));
    }
  }
  if (errors.length === 0) {
    try {
      validateManifest(journal.pluginDir);
    } catch (error) {
      errors.push(error);
    }
  }
  if (errors.length === 0) {
    if (typeof options.verifyHealth !== 'function') {
      errors.push(coded('missing_health_verifier', 'Rollback requires a health verifier and manifest postcheck'));
    } else {
      try {
        await runHealthVerifier(options, {
          recovered: true,
          rollback: true,
          txId: journal.txId,
          pluginDir: journal.pluginDir,
          binaryPaths: journal.binaries.map((binary) => binary.path),
        }, { required: true });
      } catch (error) {
        errors.push(error);
      }
    }
  }
  journal.rollbackErrors = errors.map((error) => error.message);
  if (errors.length > 0) {
    journal.degraded = true;
    writeJournal(stateDir, journal, 'failed');
    return errors;
  }
  try {
    restorePreviousReleaseState(stateDir, journal);
  } catch (error) {
    errors.push(error);
    journal.rollbackErrors = errors.map((item) => item.message);
    journal.degraded = true;
    writeJournal(stateDir, journal, 'failed');
    return errors;
  }
  writeJournal(stateDir, journal, 'rolled_back');
  return [];
}

async function recoverUnlocked(stateDir, options) {
  const journal = readJournal(stateDir);
  if (!journal || journal.phase === 'ready' || journal.phase === 'rolled_back') {
    return journal ? { status: journal.phase, txId: journal.txId } : { status: 'none', txId: null };
  }
  journal.stateDir = stateDir;
  try {
    assertAuthorizedRecoveryPaths(journal, options);
  } catch (error) {
    journal.degraded = true;
    writeJournal(stateDir, journal, 'failed');
    throw error;
  }
  if (!ACTIVE_PHASES.has(journal.phase)) {
    // checked/verified have not mutated the cluster, so no snapshot restore is needed,
    // but pre-snapshot recovery still requires manifest+health proof before rolled_back.
    try {
      validateManifest(journal.pluginDir);
      if (typeof options.verifyHealth !== 'function') {
        throw coded('missing_health_verifier', 'Pre-snapshot recovery requires a health verifier');
      }
      await runHealthVerifier(options, {
        recovered: true,
        rollback: true,
        preSnapshot: true,
        txId: journal.txId,
        pluginDir: journal.pluginDir,
        binaryPaths: journal.binaries.map((binary) => binary.path),
      }, { required: true });
      restorePreviousReleaseState(stateDir, journal);
      writeJournal(stateDir, journal, 'rolled_back');
      return { status: 'rolled_back', txId: journal.txId };
    } catch (error) {
      journal.degraded = true;
      journal.rollbackErrors = [error?.message || String(error)];
      writeJournal(stateDir, journal, 'failed');
      throw error;
    }
  }
  if (!journal.snapshotDir) {
    journal.degraded = true;
    writeJournal(stateDir, journal, 'failed');
    throw coded('invalid_transaction_journal', 'Mutating transaction phase has no snapshot');
  }
  try {
    verifySnapshotIntegrity(journal);
  } catch (error) {
    journal.degraded = true;
    writeJournal(stateDir, journal, 'failed');
    throw error;
  }
  const errors = await rollback(stateDir, journal, options);
  if (errors.length > 0) throw new AggregateError(errors, 'Failed to recover incomplete transaction');
  return { status: 'rolled_back', txId: journal.txId };
}

export async function recoverIncompleteTransaction(options = {}) {
  const stateDir = path.resolve(options.stateDir ?? options.rootDir ?? '');
  if (!options.stateDir && !options.rootDir) throw coded('invalid_transaction_options', 'stateDir is required');
  const recoveryId = randomUUID();
  acquireLock(stateDir, recoveryId, options);
  try {
    return await recoverUnlocked(stateDir, options);
  } finally {
    releaseLock(stateDir, recoveryId);
  }
}

export async function executeClusterTransaction(options = {}) {
  const stateDir = path.resolve(options.stateDir ?? options.rootDir ?? '');
  if (!options.stateDir && !options.rootDir) throw coded('invalid_transaction_options', 'stateDir is required');
  const pluginDir = path.resolve(options.pluginDir ?? '');
  if (!options.pluginDir) throw coded('invalid_transaction_options', 'pluginDir is required');
  if (typeof options.verifyHealth !== 'function') throw coded('missing_health_verifier', 'A verifyHealth callback is required before any transaction mutation');
  const binaryPaths = (options.binaryPaths ?? []).map((file) => path.resolve(file));
  const releaseStateFile = path.resolve(options.releaseStateFile ?? stateFile(stateDir));
  let priorState = loadReleaseState(releaseStateFile);
  const txId = options.txId ?? randomUUID();
  if (!/^[0-9a-fA-F-]+$/.test(txId)) throw coded('invalid_transaction_options', 'txId must contain only hexadecimal characters and dashes');
  acquireLock(stateDir, txId, options);
  let journal = null;
  try {
    await recoverUnlocked(stateDir, options);
    priorState = loadReleaseState(releaseStateFile);
    if (options.release) {
      const transition = evaluateVersionTransition({
        channel: options.channel ?? priorState.channel,
        currentVersion: priorState.installedVersion,
        nextVersion: options.release.version ?? options.release.tag,
        allowDowngrade: options.allowDowngrade ?? priorState.allowDowngrade,
      });
      if (!transition.ok) throw coded(transition.code, `Release transition rejected: ${transition.code}`);
      if (options.requireNewerRelease && transition.kind === 'same') throw coded('external_release_replay', 'External release is already installed');
    }
    journal = {
      schemaVersion: 1,
      txId,
      phase: null,
      stateDir,
      pluginDir,
      binaries: binaryPaths.map((file) => ({ path: file, existed: false, snapshot: null })),
      snapshotDir: null,
      pluginExisted: false,
      history: [],
      releaseStateFile,
      previousReleaseState: priorState,
      allowedPluginRoots: Array.isArray(options.allowedPluginRoots) ? options.allowedPluginRoots : [path.dirname(pluginDir)],
      allowedBinaryRoots: Array.isArray(options.allowedBinaryRoots) ? options.allowedBinaryRoots : [...new Set(binaryPaths.map((file) => path.dirname(file)))],
      allowedBinaryPaths: binaryPaths,
      createdAt: new Date().toISOString(),
    };
    writeJournal(stateDir, journal, 'checked');
    updatePending(stateDir, txId, releaseStateFile);
    if (typeof options.verifyCandidate === 'function') await options.verifyCandidate({ txId });
    writeJournal(stateDir, journal, 'verified');
    makeSnapshot(stateDir, journal, pluginDir, binaryPaths);
    journal.allowedPluginRoots = Array.isArray(options.allowedPluginRoots) ? options.allowedPluginRoots : [path.dirname(pluginDir)];
    journal.allowedBinaryRoots = Array.isArray(options.allowedBinaryRoots) ? options.allowedBinaryRoots : [...new Set(binaryPaths.map((file) => path.dirname(file)))];
    journal.allowedBinaryPaths = binaryPaths;
    writeJournal(stateDir, journal, 'prepared');
    assertLockOwned(stateDir, txId);
    writeJournal(stateDir, journal, 'committing');

    try {
      assertLockOwned(stateDir, txId);
      if (typeof options.applyBinary === 'function') await options.applyBinary(binaryPaths, { txId, snapshotDir: journal.snapshotDir });
      assertLockOwned(stateDir, txId);
      if (typeof options.applyPlugin === 'function') await options.applyPlugin(pluginDir, { txId, snapshotDir: journal.snapshotDir });
      assertLockOwned(stateDir, txId);
      await runHealthVerifier(options, { txId, pluginDir, binaryPaths }, { required: true });
      validateManifest(pluginDir);
      assertLockOwned(stateDir, txId);
      if (options.release) {
        const current = loadReleaseState(releaseStateFile);
        const previous = current.lastKnownGood ?? null;
        const verifiedAt = typeof options.verifiedAt === 'string' ? options.verifiedAt : new Date().toISOString();
        const newlyVerified = buildVerifiedGeneration({
          release: options.release,
          channel: options.channel ?? current.channel,
          txId,
          verifiedAt,
          attestationRef: options.attestationRef ?? options.release.attestationRef ?? null,
          pluginDir,
          binaryPaths,
          snapshotManifest: journal.snapshotManifest,
        });
        saveReleaseState(releaseStateFile, {
          ...current,
          channel: options.channel ?? current.channel,
          allowDowngrade: options.allowDowngrade ?? current.allowDowngrade,
          installedTag: newlyVerified.tag,
          installedVersion: newlyVerified.version,
          installedCommit: newlyVerified.commit,
          installedDigest: newlyVerified.digest,
          verifiedAt: newlyVerified.verifiedAt,
          lastKnownGood: newlyVerified,
          previousGeneration: previous,
          pendingTransaction: null,
        }, { touch: true });
      } else {
        updatePending(stateDir, null, releaseStateFile);
      }
      writeJournal(stateDir, journal, 'ready');
      return { ok: true, status: 'ready', txId, snapshotDir: journal.snapshotDir };
    } catch (error) {
      journal.failure = { message: error.message, code: error.code ?? null };
      const rollbackErrors = await rollback(stateDir, journal, {
        ...options,
        pluginDir,
        binaryPaths,
        allowedPluginRoots: journal.allowedPluginRoots,
        allowedBinaryRoots: journal.allowedBinaryRoots,
      });
      if (rollbackErrors.length > 0) {
        throw new AggregateError([error, ...rollbackErrors], `Transaction and rollback failed: ${error.message}`, { cause: error });
      }
      throw error;
    }
  } finally {
    releaseLock(stateDir, txId);
  }
}

export const runClusterTransaction = executeClusterTransaction;
