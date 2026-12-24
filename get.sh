#!/bin/sh
# PeerPact public installer for Linux and macOS.
#   curl -fsSL https://raw.githubusercontent.com/SUGirlBae/PeerPact/main/get.sh | bash
# Release installs verify a detached Ed25519 signature before any archive is used.
set -eu

REPO="SUGirlBae/PeerPact"
VERSION="${PEERPACT_VERSION:-}"
BIN_DIR="${PEERPACT_BIN_DIR:-${HOME}/.local/bin}"
CLEAN="${PEERPACT_CLEAN:-0}"
SOURCE="${PEERPACT_SOURCE:-0}"
CHANNEL="${PEERPACT_CHANNEL:-stable}"
CHANNEL_EXPLICIT=0
[ -n "${PEERPACT_CHANNEL:-}" ] && CHANNEL_EXPLICIT=1
ALLOW_DOWNGRADE="${PEERPACT_ALLOW_DOWNGRADE:-0}"
PUBKEY_FILE="${PEERPACT_RELEASE_PUBKEY_FILE:-}"
API_BASE_URL="${PEERPACT_API_BASE_URL:-https://api.github.com}"
RELEASE_BASE_URL="${PEERPACT_RELEASE_BASE_URL:-https://github.com/${REPO}/releases/download}"
MAX_METADATA_BYTES=1048576
MAX_SUMS_BYTES=1048576
MAX_SIGNATURE_BYTES=65536
MAX_ASSET_BYTES=67108864
MAX_UNCOMPRESSED_BYTES=134217728
MAX_ARCHIVE_ENTRIES=2000
MAX_COMPRESSION_RATIO=40

say() { printf '%s\n' "$*"; }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
usage() {
    printf '%s\n' "Usage: get.sh [--clean] [--source] [--version TAG] [--bin-dir PATH] [--channel stable|beta] [--allow-downgrade] [--pubkey-file PATH]"
}
while [ "$#" -gt 0 ]; do
    case "$1" in
        --clean) CLEAN=1 ;;
        --source) SOURCE=1 ;;
        --allow-downgrade) ALLOW_DOWNGRADE=1 ;;
        --version|--bin-dir|--channel|--pubkey-file)
            [ "$#" -ge 2 ] && [ -n "$2" ] || die "$1 requires a value."
            case "$1" in
                --version) VERSION="$2" ;;
                --bin-dir) BIN_DIR="$2" ;;
                --channel) CHANNEL="$2"; CHANNEL_EXPLICIT=1 ;;
                --pubkey-file) PUBKEY_FILE="$2" ;;
            esac
            shift
            ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown option: $1" ;;
    esac
    shift
done
case "$BIN_DIR" in /*) ;; *) die "Use an absolute installation directory." ;; esac
case "$ALLOW_DOWNGRADE" in 0|1) ;; *) die "PEERPACT_ALLOW_DOWNGRADE must be 0 or 1." ;; esac
case "$SOURCE" in 0|1) ;; *) die "PEERPACT_SOURCE must be 0 or 1." ;; esac
command -v node >/dev/null 2>&1 || die "Node.js 22+ is required for the Antigravity plugin."
node -e 'process.exit(Number(process.versions.node.split(".")[0]) < 22 ? 1 : 0)' \
    || die "Node.js 22+ is required for the Antigravity plugin."

# Only explicitly requested loopback test endpoints may use plaintext HTTP.
ENDPOINT_MODE=$(node -e '
const allow = process.argv[3] === "1";
let allLoopbackHttp = true;
for (const raw of process.argv.slice(1, 3)) {
  const url = new URL(raw);
  if (url.username || url.password || url.search || url.hash) throw new Error("Invalid release base URL");
  if (url.protocol === "http:") {
    if (!(allow && ["127.0.0.1", "localhost"].includes(url.hostname))) throw new Error("Release endpoints require HTTPS");
  } else if (url.protocol === "https:") {
    allLoopbackHttp = false;
  } else {
    throw new Error("Release endpoints require HTTPS");
  }
}
process.stdout.write(allLoopbackHttp && allow ? "loopback" : "strict");
' "$API_BASE_URL" "$RELEASE_BASE_URL" "${PEERPACT_ALLOW_LOOPBACK_TEST_HTTP:-0}") \
    || die "Refusing a non-HTTPS or non-loopback release endpoint."
API_BASE_URL="${API_BASE_URL%/}"
RELEASE_BASE_URL="${RELEASE_BASE_URL%/}"
if [ "$ENDPOINT_MODE" = loopback ]; then
    if [ "${PEERPACT_REQUIRE_ATTESTATION:-0}" = 1 ]; then REQUIRE_ATTESTATION=1; else REQUIRE_ATTESTATION=0; fi
else
    if [ "${PEERPACT_ALLOW_LOOPBACK_TEST_HTTP:-0}" = 1 ]; then
        die "Refusing loopback test HTTP override for non-loopback or HTTPS release endpoints."
    fi
    REQUIRE_ATTESTATION=1
fi


case "$(uname -s)" in
    Linux) OS=linux ;;
    Darwin) OS=darwin ;;
    *) die "Unsupported operating system. Use get.ps1 on Windows." ;;
esac
case "$(uname -m)" in
    x86_64|amd64) ARCH=x86_64 ;;
    aarch64|arm64)
        if [ "$OS" = darwin ]; then ARCH=arm64; else ARCH=aarch64; fi
        ;;
    *) die "Unsupported architecture: $(uname -m)" ;;
esac
PLATFORM="${OS}-${ARCH}"
ASSET="peerpact-${PLATFORM}.tar.gz"
PLUGIN=peerpact-plugin.tar.gz
UPDATE_MODE=incremental
[ "$CLEAN" = 1 ] && UPDATE_MODE=clean
PLUGIN_TARGET="${HOME}/.gemini/config/plugins/peerpact"
STATE_FILE="${BIN_DIR}/.peerpact-release.json"
TX_STATE="${BIN_DIR}/.peerpact-tx"
NODE_BIN="${BIN_DIR}/peerpact-node"
RELAY_BIN="${BIN_DIR}/peerpact-relay"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/peerpact-install.XXXXXX")"
STAGING=
TRANSACTION_ACTIVE=0
COMMITTED=0
cleanup() {
    rm -rf "$WORK_DIR"
    if [ -n "$STAGING" ]; then rm -rf "$STAGING"; fi
}
finish() {
    STATUS=$?
    trap - EXIT INT TERM
    if [ "$TRANSACTION_ACTIVE" = 1 ] && [ "$COMMITTED" != 1 ]; then
        say "Install failed; restoring the previous binaries and plugin."
        if ! node "$WORK_DIR/peerpact-tx.mjs" rollback --state "$TX_STATE" --plugin "$PLUGIN_TARGET" --bin "$NODE_BIN" --bin "$RELAY_BIN" --statefile "$STATE_FILE" --tx "$TX_ID"; then
            printf 'Error: rollback failed; see the paths above.\n' >&2
            STATUS=1
        fi
    fi
    cleanup
    exit "$STATUS"
}
TX_ID=
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cat > "$WORK_DIR/peerpact-tx.mjs" <<'PEERPACT_TX'
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
const args = process.argv.slice(2);
const cmd = args[0];
const opts = { bin: [] };
for (let i = 1; i < args.length; i += 1) {
  const arg = args[i];
  if (arg === '--state') opts.state = args[++i];
  else if (arg === '--plugin') opts.plugin = args[++i];
  else if (arg === '--bin') opts.bin.push(args[++i]);
  else if (arg === '--statefile') opts.statefile = args[++i];
  else if (arg === '--tx') opts.tx = args[++i];
  else if (arg === '--tag') opts.tag = args[++i];
  else if (arg === '--channel') opts.channel = args[++i];
  else if (arg === '--digest') opts.digest = args[++i];
  else if (arg === '--commit') opts.commit = args[++i];
  else if (arg === '--owner-pid') opts.ownerPid = Number(args[++i]);
  else if (arg === '--owner-start-ms') opts.ownerStartMs = Number(args[++i]);
  else if (arg === '--platform') opts.platform = args[++i];
  else if (arg === '--arch') opts.arch = args[++i];
  else if (arg === '--attestation-ref') opts.attestationRef = args[++i];
  else if (arg === '--attestation-ref-file') opts.attestationRefFile = args[++i];
  else if (arg === '--resume-pending') opts.resumePending = args[++i];
  else throw new Error(`Unknown argument: ${arg}`);
}
const clean = (value) => (value === '-' || value === undefined || value === null ? '' : value);
opts.tag = clean(opts.tag);
opts.channel = clean(opts.channel) || 'stable';
opts.digest = clean(opts.digest);
opts.commit = clean(opts.commit);
opts.platform = clean(opts.platform);
opts.arch = clean(opts.arch);
opts.attestationRef = clean(opts.attestationRef);
opts.attestationRefFile = clean(opts.attestationRefFile);

function coded(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}
function digestBuffer(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}
function digestFile(file) {
  return digestBuffer(fs.readFileSync(file));
}
function lstat(file) {
  try { return fs.lstatSync(file); } catch (error) { if (error?.code === 'ENOENT') return null; throw error; }
}
function samePath(left, right) {
  const canonical = (value) => {
    let current = path.resolve(String(value ?? ''));
    const tail = [];
    for (;;) {
      try { return path.join(fs.realpathSync.native(current), ...tail.slice().reverse()); }
      catch { const parent = path.dirname(current); if (parent === current) return path.resolve(String(value ?? '')); tail.push(path.basename(current)); current = parent; }
    }
  };
  const a = canonical(left); const b = canonical(right);
  return process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;
}
function writeJsonAtomic(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  const fd = fs.openSync(tmp, 'wx', 0o600);
  try {
    fs.writeFileSync(fd, `${JSON.stringify(value, null, 2)}\n`, 'utf8');
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
  fs.renameSync(tmp, file);
}
function pidAlive(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return null;
  try { process.kill(pid, 0); return true; }
  catch (error) {
    if (error?.code === 'ESRCH' || error?.code === 'EINVAL') return false;
    if (error?.code === 'EPERM') return true;
    throw error;
  }
}
function ownStartMs() { return Date.now() - Math.round(process.uptime() * 1000); }
function processStartMsOf(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return null;
  try {
    if (process.platform === 'linux') {
      const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
      const close = stat.lastIndexOf(')');
      if (close === -1) return null;
      const rest = stat.slice(close + 2).trim().split(/\s+/);
      const ticks = Number(rest[19]);
      const statAll = fs.readFileSync('/proc/stat', 'utf8');
      const match = /^btime\s+(\d+)/m.exec(statAll);
      if (!match || !Number.isFinite(ticks)) return null;
      return Number(match[1]) * 1000 + ticks * 10;
    }
    if (process.platform === 'win32') {
      for (const exe of ['powershell.exe', 'pwsh']) {
        try {
          const out = execFileSync(exe, ['-NoProfile', '-NonInteractive', '-Command', `try { $p = Get-Process -Id ${pid} -ErrorAction Stop; [DateTimeOffset]::new($p.StartTime.ToUniversalTime()).ToUnixTimeMilliseconds() } catch { exit 3 }`], { encoding: 'utf8', timeout: 5000 }).trim();
          const value = Number(out);
          if (Number.isFinite(value) && value > 0) return value;
        } catch {}
      }
      return null;
    }
    const out = execFileSync('ps', ['-o', 'lstart=', '-p', String(pid)], { encoding: 'utf8', timeout: 5000 }).trim();
    const value = Date.parse(out);
    return Number.isFinite(value) ? value : null;
  } catch { return null; }
}
function bootIdentity() {
  if (process.platform === 'linux') {
    try {
      const id = fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim();
      if (/^[a-f0-9-]{16,64}$/i.test(id)) return { bootId: id, bootEpochMs: null };
    } catch {}
  }
  const epoch = Date.now() - os.uptime() * 1000;
  return { bootId: `epoch:${Math.round(epoch)}`, bootEpochMs: epoch };
}
const BOOT_ID = bootIdentity();
const SELF_START_MS = ownStartMs();
function recordIsLive(record) {
  if (!record || typeof record !== 'object') return false;
  if (Number.isSafeInteger(record.pid) && record.pid === process.pid) return typeof record.processStartToken === 'string' ? record.processStartToken === selfToken : true;
  const alive = pidAlive(record.pid);
  if (alive !== true) return false;
  if (typeof record.bootId === 'string' && record.bootId !== BOOT_ID.bootId) {
    const bothEpoch = typeof record.bootEpochMs === 'number' && typeof BOOT_ID.bootEpochMs === 'number';
    if (!bothEpoch || Math.abs(record.bootEpochMs - BOOT_ID.bootEpochMs) > 60000) return false;
  }
  if (Number.isSafeInteger(record.processStartMs) && record.processStartMs > 0) {
    const actual = processStartMsOf(record.pid);
    if (actual !== null && Math.abs(actual - record.processStartMs) > 5000) return false;
  }
  return true;
}
let selfToken = '';
function lockFile(stateDir) { return path.join(stateDir, 'update.lock'); }
function journalFile(stateDir) { return path.join(stateDir, 'transaction.json'); }
function acquireLock(stateDir, txId) {
  fs.mkdirSync(stateDir, { recursive: true });
  const file = lockFile(stateDir);
  const ownerPid = Number.isSafeInteger(opts.ownerPid) && opts.ownerPid > 0 ? opts.ownerPid : process.pid;
  const ownerStart = Number.isFinite(opts.ownerStartMs) && opts.ownerStartMs > 0 ? Math.round(opts.ownerStartMs) : Math.round(ownerPid === process.pid ? SELF_START_MS : (processStartMsOf(ownerPid) ?? SELF_START_MS));
  const lockToken = crypto.randomUUID();
  selfToken = lockToken;
  for (let attempt = 0; attempt < 6; attempt += 1) {
    try {
      const fd = fs.openSync(file, 'wx', 0o600);
      try {
        fs.writeFileSync(fd, `${JSON.stringify({ schemaVersion: 1, pid: ownerPid, processStartMs: ownerStart, processStartToken: lockToken, bootId: BOOT_ID.bootId, bootEpochMs: BOOT_ID.bootEpochMs, txId })}\n`, 'utf8');
        fs.fsyncSync(fd);
      } finally { fs.closeSync(fd); }
      return lockToken;
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error;
      let record;
      try { record = JSON.parse(fs.readFileSync(file, 'utf8')); }
      catch (parseError) { throw coded('transaction_locked', `Update lock is unreadable: ${file}`); }
      if (!record || typeof record !== 'object') throw coded('transaction_locked', `Update lock is unreadable: ${file}`);
      if (recordIsLive(record)) throw coded('transaction_locked', `Another installer holds ${file} (PID ${record?.pid})`);
      const quarantine = `${file}.quarantine-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
      try { fs.renameSync(file, quarantine); }
      catch (renameError) { if (renameError?.code === 'ENOENT') continue; throw coded('transaction_locked', `Could not quarantine stale lock ${file}: ${renameError.message}`); }
      let quarantined;
      try { quarantined = JSON.parse(fs.readFileSync(quarantine, 'utf8')); }
      catch (readError) {
        try { if (!fs.existsSync(file)) fs.renameSync(quarantine, file); } catch {}
        throw coded('transaction_locked', `Quarantined update lock is unreadable: ${file}`);
      }
      if (quarantined?.pid !== record.pid || quarantined?.txId !== record.txId || quarantined?.processStartMs !== record.processStartMs || quarantined?.processStartToken !== record.processStartToken) {
        try { if (!fs.existsSync(file)) fs.renameSync(quarantine, file); } catch {}
        throw coded('transaction_locked', `Update lock changed during stale takeover: ${file}`);
      }
      try { fs.unlinkSync(quarantine); } catch (unlinkError) { if (unlinkError?.code !== 'ENOENT') throw unlinkError; }
    }
  }
  throw coded('transaction_locked', `Could not acquire update lock: ${file}`);
}
function releaseLock(stateDir, txId, lockToken) {
  const file = lockFile(stateDir);
  try {
    const record = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (record?.txId !== txId) return;
    if (lockToken && record?.processStartToken !== lockToken) return;
    fs.unlinkSync(file);
  } catch (error) { if (error?.code !== 'ENOENT') throw error; }
}
function assertLockOwnership(stateDir, journal) {
  const file = lockFile(stateDir);
  let record;
  try { record = JSON.parse(fs.readFileSync(file, 'utf8')); }
  catch (error) { throw coded('transaction_locked', `Update lock is missing or unreadable: ${file}`); }
  if (!record || record.txId !== journal.txId || !journal.lockToken || record.processStartToken !== journal.lockToken) {
    throw coded('transaction_locked', `Update lock ownership mismatch for ${file}`);
  }
  if (record.pid !== undefined && pidAlive(record.pid) !== true) throw coded('transaction_locked', `Update lock holder is not alive: ${file}`);
}
function readJournal(stateDir) {
  let journal;
  try { journal = JSON.parse(fs.readFileSync(journalFile(stateDir), 'utf8')); }
  catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw coded('invalid_transaction_journal', `Cannot read transaction journal: ${error.message}`);
  }
  const phases = ['checked', 'verified', 'prepared', 'committing', 'ready', 'rolled_back', 'failed'];
  if (!journal || typeof journal !== 'object' || !phases.includes(journal.phase)
    || typeof journal.txId !== 'string' || !/^[0-9a-fA-F-]+$/.test(journal.txId)
    || !Array.isArray(journal.history) || !Array.isArray(journal.binaries)) {
    throw coded('invalid_transaction_journal', 'Invalid transaction journal schema');
  }
  return journal;
}
function assertTarget(target, label) {
  const info = lstat(target);
  if (info?.isSymbolicLink()) throw coded('unsafe_transaction_target', `${label} must not be a symbolic link: ${target}`);
  return info;
}
function walkFiles(root, prefix) {
  const out = {};
  function visit(dir, rel) {
    for (const name of fs.readdirSync(dir).sort()) {
      const full = path.join(dir, name);
      const info = fs.lstatSync(full);
      const nextRel = rel ? `${rel}/${name}` : name;
      if (info.isSymbolicLink()) throw coded('snapshot_integrity_failed', `Snapshot contains a symbolic link: ${nextRel}`);
      if (info.isDirectory()) visit(full, nextRel);
      else if (info.isFile()) out[`${prefix}/${nextRel}`] = digestFile(full);
      else throw coded('snapshot_integrity_failed', `Snapshot contains an unsupported file: ${nextRel}`);
    }
  }
  visit(root, '');
  return out;
}
function copyRegularAtomic(source, destination) {
  fs.mkdirSync(path.dirname(destination), { recursive: true });
  const tmp = `${destination}.peerpact-tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  fs.copyFileSync(source, tmp);
  try { fs.renameSync(tmp, destination); }
  catch (error) { try { fs.unlinkSync(tmp); } catch {} throw error; }
}
function validateJournalContainment(journal) {
  const expectedState = path.resolve(opts.state);
  if (!samePath(journal.stateDir ?? '', expectedState)) throw coded('uncontained_journal_path', 'Journal stateDir is outside authorized state directory');
  if (!samePath(journal.pluginDir ?? '', opts.plugin)) throw coded('uncontained_journal_path', 'Journal pluginDir is outside authorized plugin target');
  if (journal.releaseStateFile !== undefined && journal.releaseStateFile !== null && !samePath(journal.releaseStateFile, opts.statefile)) {
    throw coded('uncontained_journal_path', 'Journal releaseStateFile is outside authorized release state path');
  }
  const authorizedBins = opts.bin.map((item) => path.resolve(item));
  if (journal.binaries.length !== authorizedBins.length) throw coded('uncontained_journal_path', 'Journal binary set does not match authorized binaries');
  for (let i = 0; i < journal.binaries.length; i += 1) {
    if (!samePath(journal.binaries[i]?.path ?? '', authorizedBins[i])) throw coded('uncontained_journal_path', 'Journal binary path is outside authorized binary targets');
  }
  const expectedSnapshot = path.resolve(path.join(expectedState, 'lkg', journal.txId));
  if (!samePath(journal.snapshotDir ?? '', expectedSnapshot)) throw coded('uncontained_journal_path', 'Journal snapshotDir escapes LKG root');
}
function validateSnapshot(journal) {
  if (!journal.snapshotDir || !journal.snapshotManifest || typeof journal.snapshotManifest !== 'object' || Array.isArray(journal.snapshotManifest)) {
    throw coded('snapshot_integrity_failed', 'Transaction snapshot manifest is missing');
  }
  const manifest = journal.snapshotManifest;
  const manifestDigest = digestBuffer(Buffer.from(JSON.stringify(manifest), 'utf8'));
  if (journal.snapshotManifestSha256 !== manifestDigest) throw coded('snapshot_integrity_failed', 'Snapshot manifest SHA-256 mismatch');
  const snapshotRoot = path.resolve(journal.snapshotDir);
  // Snapshot manifest keys are rooted at snapshotDir directly (plugin/, binaries/, release-state.json).
  const actualRoot = {};
  function visitRoot(dir, rel) {
    for (const name of fs.readdirSync(dir).sort()) {
      const full = path.join(dir, name);
      const info = fs.lstatSync(full);
      const next = rel ? `${rel}/${name}` : name;
      if (info.isSymbolicLink()) throw coded('snapshot_integrity_failed', `Snapshot symlink rejected: ${next}`);
      if (info.isDirectory()) visitRoot(full, next);
      else if (info.isFile()) actualRoot[next] = digestFile(full);
      else throw coded('snapshot_integrity_failed', `Snapshot special file rejected: ${next}`);
    }
  }
  visitRoot(snapshotRoot, '');
  const expectedKeys = Object.keys(manifest).sort();
  const actualKeys = Object.keys(actualRoot).sort();
  if (JSON.stringify(expectedKeys) !== JSON.stringify(actualKeys)) throw coded('snapshot_integrity_failed', 'Snapshot file set does not match manifest');
  for (const key of expectedKeys) {
    if (!/^[a-zA-Z0-9._/-]+$/.test(key) || key.startsWith('/') || key.split('/').some((part) => !part || part === '.' || part === '..')) throw coded('snapshot_integrity_failed', `Unsafe snapshot manifest path: ${key}`);
    if (!/^[a-f0-9]{64}$/.test(manifest[key]) || actualRoot[key] !== manifest[key]) throw coded('snapshot_integrity_failed', `Snapshot hash mismatch: ${key}`);
  }
}
function restoreFromSnapshot(journal) {
  validateJournalContainment(journal);
  validateSnapshot(journal);
  const snapshotDir = path.resolve(journal.snapshotDir);
  const manifest = journal.snapshotManifest;
  if (journal.pluginExisted) {
    fs.rmSync(journal.pluginDir, { recursive: true, force: true });
    fs.mkdirSync(path.dirname(journal.pluginDir), { recursive: true });
    fs.cpSync(path.join(snapshotDir, 'plugin'), journal.pluginDir, { recursive: true, dereference: false });
  } else {
    fs.rmSync(journal.pluginDir, { recursive: true, force: true });
  }
  for (const binary of journal.binaries) {
    if (binary.existed) {
      const snapDir = path.resolve(snapshotDir, 'binaries');
      const expectedSnap = path.resolve(snapDir, path.basename(binary.path));
      const candidate = path.resolve(binary.snapshot ?? expectedSnap);
      if (!samePath(candidate, expectedSnap)) {
        throw coded('uncontained_journal_path', 'Journal binary snapshot pointer escapes or mismatches authorized snapshot path');
      }
      const rel = path.basename(expectedSnap);
      const key = `binaries/${rel}`;
      if (!manifest[key] || !/^[a-f0-9]{64}$/.test(manifest[key])) {
        throw coded('snapshot_integrity_failed', `Missing snapshot manifest entry for ${key}`);
      }
      if (lstat(expectedSnap)?.isSymbolicLink()) throw coded('snapshot_integrity_failed', 'Snapshot binary must not be a symbolic link');
      if (digestFile(expectedSnap) !== manifest[key]) throw coded('snapshot_integrity_failed', `Snapshot binary hash mismatch for ${key}`);
      copyRegularAtomic(expectedSnap, binary.path);
    } else if (lstat(binary.path)) {
      fs.unlinkSync(binary.path);
    }
  }
  const stateSnap = path.join(snapshotDir, 'release-state.json');
  if (journal.stateExisted) {
    if (!manifest['release-state.json'] || digestFile(stateSnap) !== manifest['release-state.json']) throw coded('snapshot_integrity_failed', 'Snapshot release-state hash mismatch');
    copyRegularAtomic(stateSnap, opts.statefile);
  } else if (lstat(opts.statefile)) fs.unlinkSync(opts.statefile);
}
function makeSnapshot(stateDir, txId) {
  const snapshotDir = path.join(stateDir, 'lkg', txId);
  fs.mkdirSync(snapshotDir, { recursive: true });
  const manifest = {};
  const pluginInfo = assertTarget(opts.plugin, 'Plugin directory');
  const pluginExisted = Boolean(pluginInfo);
  if (pluginInfo) {
    if (!pluginInfo.isDirectory()) throw coded('unsafe_transaction_target', `Plugin target is not a directory: ${opts.plugin}`);
    fs.cpSync(opts.plugin, path.join(snapshotDir, 'plugin'), { recursive: true, dereference: false, errorOnExist: true });
    Object.assign(manifest, walkFiles(path.join(snapshotDir, 'plugin'), 'plugin'));
  }
  const binaries = opts.bin.map((binaryPath) => {
    const info = assertTarget(binaryPath, 'Binary');
    const existed = Boolean(info);
    if (info && !info.isFile()) throw coded('unsafe_transaction_target', `Binary target is not a regular file: ${binaryPath}`);
    const snap = path.join(snapshotDir, 'binaries', path.basename(binaryPath));
    if (existed) {
      fs.mkdirSync(path.dirname(snap), { recursive: true });
      fs.copyFileSync(binaryPath, snap);
      manifest[`binaries/${path.basename(binaryPath)}`] = digestFile(snap);
    }
    return { path: path.resolve(binaryPath), existed, snapshot: snap };
  });
  const stateInfo = assertTarget(opts.statefile, 'Release state');
  const stateExisted = Boolean(stateInfo);
  if (stateInfo) {
    if (!stateInfo.isFile()) throw coded('unsafe_transaction_target', `Release state is not a file: ${opts.statefile}`);
    fs.copyFileSync(opts.statefile, path.join(snapshotDir, 'release-state.json'));
    manifest['release-state.json'] = digestFile(path.join(snapshotDir, 'release-state.json'));
  }
  return { snapshotDir, manifest, binaries, pluginExisted, stateExisted };
}
function readJournalOrThrow(stateDir) {
  const journal = readJournal(stateDir);
  if (!journal) throw coded('missing_transaction_journal', 'Transaction journal is missing');
  return journal;
}
function workingStateBase(stateFile) {
  try {
    const existing = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    if (existing && typeof existing === 'object' && existing.schemaVersion === 1) return existing;
  } catch {}
  return { schemaVersion: 1, channel: 'stable', installedTag: null, installedVersion: null, installedCommit: null, installedDigest: null, lastKnownGood: null, pendingTransaction: null, allowDowngrade: false, updatedAt: null };
}
function manifestFileSet(entries) {
  const manifest = { schemaVersion: 1, entries };
  return { ...manifest, sha256: digestBuffer(Buffer.from(JSON.stringify(manifest), 'utf8')) };
}
function manifestFor(root) {
  const entries = [];
  if (!root) return manifestFileSet(entries);
  function visit(dir, rel) {
    for (const name of fs.readdirSync(dir).sort()) {
      const full = path.join(dir, name);
      const info = fs.lstatSync(full);
      const next = rel ? `${rel}/${name}` : name;
      if (info.isSymbolicLink()) throw coded('unsafe_transaction_target', `Plugin manifest encountered symbolic link: ${next}`);
      if (info.isDirectory()) visit(full, next); else if (info.isFile()) entries.push({ path: next, sha256: digestFile(full), size: info.size });
    }
  }
  if (lstat(root)) visit(root, '');
  return manifestFileSet(entries);
}
function verifyRestoredHealth(journal) {
  const manifest = journal.snapshotManifest ?? {};
  for (const binary of journal.binaries) {
    if (!binary.existed) continue;
    const expected = manifest[`binaries/${path.basename(binary.path)}`];
    const info = lstat(binary.path);
    if (!info?.isFile() || info.isSymbolicLink() || !/^[a-f0-9]{64}$/.test(expected ?? '') || digestFile(binary.path) !== expected) throw coded('health_verifier_failed', `Restored binary does not match snapshot: ${binary.path}`);
  }
  if (journal.stateExisted) {
    const info = lstat(opts.statefile);
    if (!info?.isFile() || info.isSymbolicLink() || !/^[a-f0-9]{64}$/.test(manifest['release-state.json'] ?? '') || digestFile(opts.statefile) !== manifest['release-state.json']) throw coded('health_verifier_failed', 'Restored release state does not match snapshot');
  }
  if (!journal.pluginExisted) return;
  const pluginInfo = lstat(journal.pluginDir);
  if (!pluginInfo?.isDirectory() || pluginInfo.isSymbolicLink()) throw coded('health_verifier_failed', 'Restored plugin directory is missing or linked');
  const actualPlugin = walkFiles(journal.pluginDir, 'plugin');
  const expectedPlugin = Object.fromEntries(Object.entries(manifest).filter(([key]) => key.startsWith('plugin/')));
  if (JSON.stringify(Object.keys(actualPlugin).sort()) !== JSON.stringify(Object.keys(expectedPlugin).sort()) || Object.keys(expectedPlugin).some((key) => actualPlugin[key] !== expectedPlugin[key])) throw coded('health_verifier_failed', 'Restored plugin files do not match snapshot');
  const manifestPath = path.join(journal.pluginDir, 'plugin.json');
  const manifestInfo = lstat(manifestPath);
  if (!manifestInfo?.isFile() || manifestInfo.isSymbolicLink()) throw coded('health_verifier_failed', 'Restored plugin manifest is missing or linked');
  let parsed;
  try { parsed = JSON.parse(fs.readFileSync(manifestPath, 'utf8')); } catch { throw coded('health_verifier_failed', `Restored plugin manifest is unreadable: ${manifestPath}`); }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || JSON.stringify(Object.keys(parsed).sort()) !== JSON.stringify(['author', 'homepage', 'name', 'repository']) || parsed.name !== 'PeerPact') throw coded('health_verifier_failed', 'Restored plugin manifest is invalid');
  const installer = path.join(journal.pluginDir, 'scripts', 'install-antigravity.mjs');
  const installerInfo = lstat(installer);
  if (!installerInfo?.isFile() || installerInfo.isSymbolicLink()) throw coded('health_verifier_failed', 'Restored plugin installer entrypoint is missing or linked');
  try { execFileSync(process.execPath, ['--check', installer], { shell: false, timeout: 30000, windowsHide: true }); }
  catch (error) { throw coded('health_verifier_failed', `Restored plugin installer syntax check failed: ${error.message}`); }
  const markerPath = path.join(journal.pluginDir, '.peerpact-install.json');
  const markerInfo = lstat(markerPath);
  if (markerInfo) {
    if (!markerInfo.isFile() || markerInfo.isSymbolicLink()) throw coded('health_verifier_failed', 'Restored plugin ownership marker is not a regular file');
    let marker;
    try { marker = JSON.parse(fs.readFileSync(markerPath, 'utf8')); } catch { throw coded('health_verifier_failed', 'Restored plugin ownership marker is unreadable'); }
    if (marker?.version !== 1 || marker.name !== 'peerpact' || marker.mode !== 'copy' || !marker.files || typeof marker.files !== 'object' || Array.isArray(marker.files)) throw coded('health_verifier_failed', 'Restored plugin ownership marker is invalid');
    for (const [rel, hash] of Object.entries(marker.files)) {
      const parts = rel.split('/');
      if (!rel || rel === '.peerpact-install.json' || parts.some((part) => !part || part === '.' || part === '..' || /[\\:]/.test(part)) || !/^[a-f0-9]{64}$/.test(hash)) throw coded('health_verifier_failed', 'Restored plugin ownership marker contains an unsafe path or hash');
      let file = journal.pluginDir;
      for (const part of parts) {
        file = path.join(file, part);
        const info = lstat(file);
        if (!info || info.isSymbolicLink()) throw coded('health_verifier_failed', `Restored plugin ownership file is missing or linked: ${rel}`);
      }
      const fileInfo = lstat(file);
      if (!fileInfo.isFile() || digestFile(file) !== hash) throw coded('health_verifier_failed', `Restored plugin ownership hash mismatch: ${rel}`);
    }
  }
}
function recoverUnlocked(stateDir) {
  const journal = readJournal(stateDir);
  if (!journal || journal.phase === 'ready' || journal.phase === 'rolled_back') return;
  journal.stateDir = stateDir;
  try {
    validateJournalContainment(journal);
    if (journal.phase === 'checked' || journal.phase === 'verified') {
      throw coded('missing_health_verifier', 'Cannot mark pre-snapshot recovery healthy without explicit health proof');
    }
    if (!journal.snapshotDir) throw coded('snapshot_integrity_failed', 'Committing journal has no snapshot');
    restoreFromSnapshot(journal);
    verifyRestoredHealth(journal);
    journal.phase = 'rolled_back';
    journal.updatedAt = new Date().toISOString();
    journal.history.push({ phase: 'rolled_back', at: journal.updatedAt });
    writeJsonAtomic(journalFile(stateDir), journal);
  } catch (error) {
    try {
      journal.phase = 'failed';
      journal.failure = { message: error.message, code: error.code ?? null };
      journal.updatedAt = new Date().toISOString();
      writeJsonAtomic(journalFile(stateDir), journal);
    } catch {}
    throw error;
  }
}
function begin() {
  fs.mkdirSync(opts.state, { recursive: true });
  const txId = crypto.randomUUID();
  const lockToken = acquireLock(opts.state, txId);
  try {
    recoverUnlocked(opts.state);
    const base = {
      schemaVersion: 1,
      txId,
      lockToken,
      phase: 'checked',
      stateDir: path.resolve(opts.state),
      pluginDir: path.resolve(opts.plugin),
      releaseStateFile: path.resolve(opts.statefile),
      binaries: opts.bin.map((item) => ({ path: path.resolve(item), existed: false, snapshot: null })),
      snapshotDir: null,
      snapshotManifest: {},
      snapshotManifestSha256: null,
      pluginExisted: false,
      stateExisted: false,
      history: [],
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    writeJsonAtomic(journalFile(opts.state), base);
    base.phase = 'verified';
    base.history.push({ phase: 'checked', at: base.createdAt }, { phase: 'verified', at: new Date().toISOString() });
    writeJsonAtomic(journalFile(opts.state), base);
    const snapshot = makeSnapshot(opts.state, txId);
    base.snapshotDir = snapshot.snapshotDir;
    base.snapshotManifest = snapshot.manifest;
    base.snapshotManifestSha256 = digestBuffer(Buffer.from(JSON.stringify(snapshot.manifest), 'utf8'));
    base.binaries = snapshot.binaries;
    base.pluginExisted = snapshot.pluginExisted;
    base.stateExisted = snapshot.stateExisted;
    const pendingState = workingStateBase(opts.statefile);
    pendingState.pendingTransaction = { txId, phase: 'prepared', startedAt: new Date().toISOString() };
    pendingState.updatedAt = new Date().toISOString();
    writeJsonAtomic(opts.statefile, pendingState);
    base.phase = 'prepared';
    base.history.push({ phase: 'prepared', at: new Date().toISOString() });
    writeJsonAtomic(journalFile(opts.state), base);
    base.phase = 'committing';
    base.history.push({ phase: 'committing', at: new Date().toISOString() });
    writeJsonAtomic(journalFile(opts.state), base);
    assertLockOwnership(opts.state, base);
    process.stdout.write(txId);
  } catch (error) {
    releaseLock(opts.state, txId, lockToken);
    throw error;
  }
}
function rollback() {
  const journal = readJournalOrThrow(opts.state);
  if (opts.tx && journal.txId !== opts.tx) throw coded('invalid_transaction_journal', 'Transaction ID mismatch during rollback');
  assertLockOwnership(opts.state, journal);
  try {
    restoreFromSnapshot(journal);
    verifyRestoredHealth(journal);
    journal.phase = 'rolled_back';
    journal.updatedAt = new Date().toISOString();
    journal.history.push({ phase: 'rolled_back', at: journal.updatedAt });
    writeJsonAtomic(journalFile(opts.state), journal);
  } catch (error) {
    try {
      journal.phase = 'failed';
      journal.failure = { message: error.message, code: error.code ?? null };
      journal.updatedAt = new Date().toISOString();
      writeJsonAtomic(journalFile(opts.state), journal);
    } catch {}
    releaseLock(opts.state, journal.txId, journal.lockToken);
    throw error;
  }
  releaseLock(opts.state, journal.txId, journal.lockToken);
}
function commit() {
  const journal = readJournalOrThrow(opts.state);
  if (journal.txId !== opts.tx) throw coded('invalid_transaction_journal', 'Transaction ID mismatch during commit');
  assertLockOwnership(opts.state, journal);
  const now = new Date().toISOString();
  const version = opts.tag ? opts.tag.replace(/^[vV]/, '') : null;
  const binaryEntries = [];
  const binTargets = opts.bin.length ? opts.bin : journal.binaries.map((item) => item.path);
  for (const binaryPath of binTargets) {
    const info = lstat(binaryPath);
    if (info?.isFile()) binaryEntries.push({ path: path.resolve(binaryPath), sha256: digestFile(binaryPath), size: info.size });
  }
  const binaryManifest = manifestFileSet(binaryEntries);
  const pluginManifest = manifestFor(opts.plugin);
  let attestationRef = null;
  if (opts.attestationRefFile) {
    try {
      const parsed = JSON.parse(fs.readFileSync(opts.attestationRefFile, 'utf8'));
      if (parsed && typeof parsed === 'object' && parsed.schemaVersion === 1 && typeof parsed.commit === 'string' && /^[a-f0-9]{40}$/.test(parsed.commit) && typeof parsed.tag === 'string' && typeof parsed.workflow === 'string' && Array.isArray(parsed.artifacts) && parsed.artifacts.length === 2) {
        attestationRef = parsed;
      }
    } catch {}
    if (!attestationRef) throw coded('invalid_attestation_reference', 'Verified attestation reference file is missing or malformed');
  } else if (opts.attestationRef) {
    attestationRef = opts.attestationRef;
  }
  const generation = (opts.tag || opts.commit) ? {
    tag: opts.tag,
    version,
    commit: opts.commit || null,
    digest: opts.digest || null,
    channel: opts.channel,
    platform: opts.platform || process.platform,
    arch: opts.arch || process.arch,
    txId: journal.txId,
    attestationRef,
    binaryManifest,
    pluginManifest,
    verifiedAt: now,
  } : null;
  const state = {
    schemaVersion: 1,
    channel: opts.channel,
    installedTag: opts.tag || null,
    installedVersion: version,
    installedCommit: opts.commit || null,
    installedDigest: opts.digest || null,
    lastKnownGood: generation,
    pendingTransaction: null,
    allowDowngrade: false,
    updatedAt: now,
  };
  writeJsonAtomic(opts.statefile, state);
  journal.phase = 'ready';
  journal.updatedAt = now;
  journal.history.push({ phase: 'ready', at: now });
  writeJsonAtomic(journalFile(opts.state), journal);
  releaseLock(opts.state, journal.txId, journal.lockToken);
}
try {
  if (cmd === 'begin') begin();
  else if (cmd === 'rollback') rollback();
  else if (cmd === 'commit') commit();
  else throw coded('invalid_transaction_command', `Unknown transaction command: ${cmd}`);
} catch (error) {
  process.stderr.write(`Error: ${error.code ?? 'transaction_error'}: ${error.message}\n`);
  process.exit(1);
}
PEERPACT_TX

# Load the persisted channel only when neither flag nor environment selected one.
if [ "$CHANNEL_EXPLICIT" != 1 ] && [ -f "$STATE_FILE" ]; then
    PERSISTED_CHANNEL=$(node -e '
const fs = require("node:fs");
try {
  const state = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  if (state && (state.channel === "stable" || state.channel === "beta")) process.stdout.write(state.channel);
} catch {}
' "$STATE_FILE" 2>/dev/null || true)
    case "$PERSISTED_CHANNEL" in stable|beta) CHANNEL="$PERSISTED_CHANNEL" ;; esac
fi
case "$CHANNEL" in stable|beta) ;; *) die "Invalid release channel: $CHANNEL" ;; esac

if [ -z "$PUBKEY_FILE" ]; then
    PUBKEY_FILE="$WORK_DIR/pinned-release-public.pem"
    cat > "$PUBKEY_FILE" <<'EOF'
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAgcPQJu0OJj0nW0cafsyTb2z7bUhBuwf52Uf4GmnXLbQ=
-----END PUBLIC KEY-----
EOF
fi
[ -f "$PUBKEY_FILE" ] && [ ! -L "$PUBKEY_FILE" ] || die "Release public key must be a regular file."

fetch() {
    URL=$1
    DEST=$2
    CAP=$3
    case "$URL" in https://*) PROTO=https ;; http://*) PROTO=http ;; *) die "Invalid download URL." ;; esac
    if ! curl -q -fsSL --proto "=$PROTO" --proto-redir '=https' --max-time 600 \
        --max-filesize "$CAP" -o "$DEST" "$URL"; then
        rm -f "$DEST"
        die "Could not download $URL within the $CAP-byte cap."
    fi
}

# Resolve one immutable tag for the whole install; absence is never a source fallback.
if [ "$SOURCE" != 1 ] && [ -z "$VERSION" ]; then
    if [ "$CHANNEL" = stable ]; then RELEASE_PATH="releases/latest"; else RELEASE_PATH="releases?per_page=30"; fi
    RELEASE_URL="${API_BASE_URL}/repos/${REPO}/${RELEASE_PATH}"
    case "$RELEASE_URL" in https://*) PROTO=https ;; http://*) PROTO=http ;; *) die "Invalid release API URL." ;; esac
    STATUS=$(curl -q -sS -L --proto "=$PROTO" --proto-redir '=https' --max-time 30 \
        --max-filesize "$MAX_METADATA_BYTES" -o "$WORK_DIR/release.json" -w '%{http_code}' "$RELEASE_URL") \
        || die "GitHub release lookup failed."
    case "$STATUS" in
        200) VERSION=$(node -e '
            const fs = require("node:fs");
            const data = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
            const channel = process.argv[2];
            const candidates = channel === "beta" ? data : [data];
            if (!Array.isArray(candidates)) process.exit(1);
            const release = candidates.find((item) => item && item.draft !== true && (channel === "beta" || item.prerelease !== true));
            const tag = release?.tag_name;
            if (typeof tag !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(tag)) process.exit(1);
            process.stdout.write(tag)' "$WORK_DIR/release.json" "$CHANNEL") || die "no_eligible_release" ;;
        404) die "no_eligible_release" ;;
        *) die "GitHub release lookup returned HTTP $STATUS." ;;
    esac
fi
case "$VERSION" in
    ""|[!A-Za-z0-9]*|*[!A-Za-z0-9._-]*)
        [ "$SOURCE" = 1 ] && [ -z "$VERSION" ] || die "Invalid release tag." ;;
esac

verify_signature() {
    node -e '
const fs = require("node:fs");
const crypto = require("node:crypto");
const [repo, tag, sumsFile, sigFile, keyFile] = process.argv.slice(1);
const sumsText = fs.readFileSync(sumsFile, "utf8");
const envelope = JSON.parse(fs.readFileSync(sigFile, "utf8"));
const keys = envelope && typeof envelope === "object" && !Array.isArray(envelope) ? Object.keys(envelope).sort() : [];
if (JSON.stringify(keys) !== JSON.stringify(["repo", "schemaVersion", "sha256sumsSha256", "signature", "tag"])
  || envelope.schemaVersion !== 1 || envelope.repo !== repo || envelope.tag !== tag
  || !/^[a-f0-9]{64}$/.test(envelope.sha256sumsSha256)) throw new Error("release signature repo/tag/schema mismatch");
const sumsDigest = crypto.createHash("sha256").update(Buffer.from(sumsText, "utf8")).digest("hex");
if (sumsDigest !== envelope.sha256sumsSha256) throw new Error("signed SHA256SUMS digest mismatch");
const signature = Buffer.from(envelope.signature, "base64");
if (signature.length !== 64 || signature.toString("base64") !== envelope.signature) throw new Error("invalid canonical Ed25519 signature");
const pem = fs.readFileSync(keyFile, "utf8");
if (!pem.includes("-----BEGIN PUBLIC KEY-----") || pem.includes("PRIVATE KEY")) throw new Error("a public SPKI key is required");
const key = crypto.createPublicKey(pem);
if (key.asymmetricKeyType !== "ed25519") throw new Error("release key must be Ed25519");
const message = `peerpact-release-v1\nrepo=${repo}\ntag=${tag}\nsha256sums=${sumsDigest}\n${sumsText}`;
if (!crypto.verify(null, Buffer.from(message, "utf8"), key, signature)) throw new Error("release signature invalid");
process.stdout.write(sumsDigest);
' "$REPO" "$VERSION" "$WORK_DIR/SHA256SUMS" "$WORK_DIR/SHA256SUMS.sig" "$PUBKEY_FILE" \
        > "$WORK_DIR/sums.digest" || die "Release signature verification failed; nothing was installed."
    say "Ed25519 release signature verified: $VERSION"
}

verify_asset() {
    EXPECTED=$(awk -v asset="$1" '
        $2 == asset || $2 == "*" asset { if (NF != 2 || ++n != 1) exit 1; print tolower($1) }
    ' "$WORK_DIR/SHA256SUMS") || die "Invalid SHA-256 entry for $1."
    printf '%s' "$EXPECTED" | grep -Eq '^[0-9a-f]{64}$' || die "Missing or invalid SHA-256 entry for $1."
    if command -v sha256sum >/dev/null 2>&1; then ACTUAL=$(sha256sum < "$WORK_DIR/$1"); else ACTUAL=$(shasum -a 256 < "$WORK_DIR/$1"); fi
    [ "${ACTUAL%% *}" = "$EXPECTED" ] || die "Checksum mismatch for $1; nothing was installed."
    say "SHA-256 verified: $1"
}
verify_sums_allowlist() {
    node -e '
const fs = require("node:fs");
const [sumsFile, platform] = process.argv.slice(1);
const allowed = new Set([
  "peerpact-windows-x86_64.zip",
  "peerpact-linux-x86_64.tar.gz",
  "peerpact-linux-aarch64.tar.gz",
  "peerpact-darwin-arm64.tar.gz",
  "peerpact-darwin-x86_64.tar.gz",
  "peerpact-plugin.tar.gz",
  "get.sh",
  "get.ps1",
]);
const expectedHost = platform === "windows-x86_64" ? "peerpact-windows-x86_64.zip" : `peerpact-${platform}.tar.gz`;
const required = new Set([expectedHost, "peerpact-plugin.tar.gz"]);
const lines = fs.readFileSync(sumsFile, "utf8").split(/\r?\n/);
const seen = new Set();
for (const line of lines) {
  if (line === "") continue;
  const match = /^([0-9a-fA-F]{64})[ \t]+([^\s*].*)$/.exec(line);
  if (!match) throw new Error(`invalid_sha256sums line: ${line}`);
  const name = match[2];
  if (!allowed.has(name)) throw new Error(`disallowed_sha256sums_asset: ${name}`);
  if (/[\\/:]/.test(name) || name !== name.trim() || name.includes("..")) throw new Error(`unsafe SHA256SUMS asset name: ${name}`);
  if (seen.has(name)) throw new Error(`duplicate_sha256sums_asset: ${name}`);
  seen.add(name);
}
if (!seen.size) throw new Error("empty_sha256sums");
for (const name of required) if (!seen.has(name)) throw new Error(`missing_sha256sums_asset: ${name}`);
' "$WORK_DIR/SHA256SUMS" "$PLATFORM" || die "Invalid or disallowed SHA256SUMS allowlist."
}

verify_attestation() {
    ASSET_PATH="$WORK_DIR/$1"
    ASSET_NAME="$1"
    if [ "$REQUIRE_ATTESTATION" != 1 ]; then return 0; fi
    command -v gh >/dev/null 2>&1 || die "attestation_verification_failed: gh is required for release attestation."
    if ! gh attestation verify "$ASSET_PATH" --repo "$REPO" --signer-workflow "${REPO}/.github/workflows/release.yml" --format json > "$WORK_DIR/attestation.json" 2> "$WORK_DIR/attestation.err"; then
        die "attestation_verification_failed: gh attestation verification failed for $ASSET_NAME."
    fi
    node -e '
const fs = require("node:fs");
const crypto = require("node:crypto");
const [claimsFile, repo, tag, assetPath, expectedCommit] = process.argv.slice(1);
const parsed = JSON.parse(fs.readFileSync(claimsFile, "utf8"));
const claims = Array.isArray(parsed) ? parsed : parsed && typeof parsed === "object" ? [parsed] : [];
if (!claims.length) throw new Error("attestation_malformed: no claims");
const expectedDigest = crypto.createHash("sha256").update(fs.readFileSync(assetPath)).digest("hex");
const expectedWorkflow = `${repo}/.github/workflows/release.yml`;
const normalizeWorkflow = (value) => {
  let input = String(value || "").replace(/^https?:\/\/github\.com\//i, "").replace(/^\.\//, "");
  if (!input.startsWith(`${repo}/`)) input = `${repo}/${input}`;
  return input;
};
const normalizeTag = (value) => String(value || "").replace(/^refs\/tags\//, "").replace(/^v/, "");
if (!/^[a-f0-9]{40}$/.test(String(expectedCommit || "").toLowerCase())) throw new Error("attestation_commit_missing: expected full 40-hex release commit");
const expectedCommitLower = expectedCommit.toLowerCase();
for (const claim of claims) {
  const result = claim?.verificationResult;
  const statement = result?.statement;
  const cert = result?.signature?.certificate;
  if (!claim || typeof claim !== "object" || !statement || typeof statement !== "object"
    || !Array.isArray(statement.subject) || !statement.subject.length
    || !cert || typeof cert !== "object") throw new Error("attestation_malformed: missing verificationResult statement/certificate");
  const digests = statement.subject.map((subject) => String(subject?.digest?.sha256 || "").toLowerCase());
  if (!digests.every((item) => /^[a-f0-9]{64}$/.test(item))) throw new Error("attestation_malformed: bad subject digest");
  if (!digests.includes(expectedDigest)) throw new Error("attestation_digest_mismatch: subject digest does not match asset");
  const candidates = [claim.workflow, cert.githubWorkflowRef, cert.buildSignerUri, cert.subjectAlternativeName]
    .filter((value) => typeof value === "string" && value.includes(".github/workflows/"));
  const workflows = new Set();
  const refs = [];
  for (const candidate of candidates) {
    const uri = candidate.replace(/^https?:\/\/(?:www\.)?github\.com\//i, "").replace(/^\.\//, "");
    const at = uri.lastIndexOf("@");
    const pathPart = at === -1 ? uri : uri.slice(0, at);
    workflows.add(normalizeWorkflow(pathPart));
    if (at !== -1) refs.push(uri.slice(at + 1));
  }
  if (workflows.size !== 1 || !workflows.has(expectedWorkflow)) throw new Error("attestation_identity_mismatch: signer workflow mismatch");
  const repositories = new Set();
  if (typeof claim.repository === "string") repositories.add(claim.repository.replace(/^https?:\/\/github\.com\//i, "").replace(/\/+$/, ""));
  for (const uri of [cert.sourceRepositoryUri, cert.buildSourceRepositoryUri]) {
    if (typeof uri === "string" && /github\.com\//i.test(uri)) repositories.add(uri.replace(/^https?:\/\/(?:www\.)?github\.com\//i, "").replace(/\/+$/, ""));
  }
  if (cert.sourceRepositoryOwner !== undefined && cert.sourceRepositoryName !== undefined) repositories.add(`${cert.sourceRepositoryOwner}/${cert.sourceRepositoryName}`);
  if (repositories.size !== 1 || !repositories.has(repo)) throw new Error("attestation_identity_mismatch: repository mismatch");
  for (const ref of [cert.sourceRepositoryRef, claim.ref, claim.tag]) if (typeof ref === "string") refs.push(ref);
  if (!refs.length || !refs.every((ref) => normalizeTag(ref) === normalizeTag(tag))) throw new Error("attestation_ref_mismatch: release tag mismatch");
  if (cert.githubWorkflowSha !== undefined && !/^[a-f0-9]{7,64}$/i.test(String(cert.githubWorkflowSha))) throw new Error("attestation_malformed: invalid workflow commit");
  const certCommits = [cert.sourceRepositoryDigest, cert.githubWorkflowSha].filter((value) => typeof value === "string").map((value) => value.toLowerCase());
  const fullCertCommits = certCommits.filter((value) => /^[a-f0-9]{40}$/.test(value));
  if (!fullCertCommits.length || !fullCertCommits.every((value) => value === expectedCommitLower)) {
    throw new Error("attestation_commit_mismatch: verified certificate source/workflow commit does not match resolved release commit");
  }
  if (cert.buildSignerDigest !== undefined && !/^[a-f0-9]{40}$/i.test(String(cert.buildSignerDigest))) throw new Error("attestation_malformed: invalid build signer commit");
  if (cert.buildSignerDigest !== undefined && String(cert.buildSignerDigest).toLowerCase() !== expectedCommitLower) throw new Error("attestation_commit_mismatch: build signer commit mismatch");
}
process.stdout.write("ok");
' "$WORK_DIR/attestation.json" "$REPO" "$VERSION" "$ASSET_PATH" "${TAG_COMMIT:-}" > /dev/null \
        || die "attestation_verification_failed: invalid attestation claims for $ASSET_NAME."
    node -e '
const fs = require("node:fs");
const crypto = require("node:crypto");
const [repo, tag, assetName, assetPath, commit, outFile] = process.argv.slice(1);
const digest = crypto.createHash("sha256").update(fs.readFileSync(assetPath)).digest("hex");
const ref = {
  schemaVersion: 1,
  repo,
  workflow: `${repo}/.github/workflows/release.yml`,
  tag,
  commit: String(commit || "").toLowerCase(),
  asset: assetName,
  digest,
  verifiedBy: "gh attestation verify --format json",
  verifiedAt: new Date().toISOString(),
};
fs.writeFileSync(outFile, `${JSON.stringify(ref, null, 2)}\n`, { flag: "wx" });
' "$REPO" "$VERSION" "$ASSET_NAME" "$ASSET_PATH" "$TAG_COMMIT" "$WORK_DIR/attestation-ref-$ASSET_NAME.json" \
        || die "attestation_verification_failed: could not record verified attestation reference for $ASSET_NAME."
    say "GitHub artifact attestation verified: $ASSET_NAME"
}

validate_archive() {
    node -e '
const fs = require("node:fs");
const zlib = require("node:zlib");
const [archive, root] = process.argv.slice(1);
const compressed = fs.statSync(archive).size;
const MAX_UNCOMPRESSED = 134217728;
const MAX_ENTRIES = 2000;
const MAX_RATIO = 40;
let data;
try { data = zlib.gunzipSync(fs.readFileSync(archive), { maxOutputLength: MAX_UNCOMPRESSED }); }
catch { throw new Error("Archive decompression cap exceeded or invalid gzip data"); }
const text = (buffer) => buffer.toString("utf8").replace(/\0.*$/s, "");
let offset = 0, entries = 0, totalUncompressed = 0;
while (offset + 512 <= data.length) {
  const header = data.subarray(offset, offset + 512);
  if (header.every((byte) => byte === 0)) break;
  const prefix = text(header.subarray(345, 500));
  const shortName = text(header.subarray(0, 100));
  const name = prefix ? `${prefix}/${shortName}` : shortName;
  const type = String.fromCharCode(header[156] || 48);
  const sizeText = text(header.subarray(124, 136)).trim();
  if (!/^[0-7]+$/.test(sizeText)) throw new Error(`Unsafe archive entry size: ${name}`);
  const size = Number.parseInt(sizeText, 8);
  if (!Number.isSafeInteger(size) || size < 0 || !name || name.startsWith("/") || /[\\:]/.test(name)) throw new Error(`Unsafe archive entry: ${name}`);
  const normalized = name.replace(/\/+$/, "");
  const parts = normalized.split("/");
  if (parts.some((part) => !part || part === "." || part === "..") || (normalized !== root && !normalized.startsWith(`${root}/`))) throw new Error(`Unexpected path: ${name}`);
  if (type !== "0" && type !== "5") throw new Error(`Links or special files are forbidden: ${name}`);
  entries += 1;
  if (entries > MAX_ENTRIES) throw new Error("Archive entry count exceeds cap");
  if (type === "0") totalUncompressed += size;
  if (totalUncompressed > MAX_UNCOMPRESSED) throw new Error("Archive uncompressed size cap exceeded");
  offset += 512 + Math.ceil(size / 512) * 512;
}
if (!entries || offset > data.length) throw new Error("Unsafe or empty archive");
if ((totalUncompressed > 16 * 1024 * 1024 || compressed >= 1024 * 1024) && compressed > 0 && totalUncompressed / compressed > MAX_RATIO) {
  throw new Error("Archive compression ratio exceeds cap");
}
' "$WORK_DIR/$1" "$2" || die "Unsafe release archive: $1"
}

build_source() {
    command -v git >/dev/null 2>&1 || die "git is required for explicit --source."
    command -v cargo >/dev/null 2>&1 || die "Rust/Cargo is required for explicit --source. Install Rust 1.88+ and retry."
    if [ -n "$VERSION" ]; then
        git clone --depth 1 --branch "$VERSION" "https://github.com/${REPO}.git" "${WORK_DIR}/source"
    else
        git clone --depth 1 "https://github.com/${REPO}.git" "${WORK_DIR}/source"
    fi
    SOURCE_COMMIT=$(git -C "${WORK_DIR}/source" rev-parse HEAD) || die "Could not resolve source commit."
    printf '%s' "$SOURCE_COMMIT" | grep -Eq '^[0-9a-f]{40}$' || die "Invalid immutable source commit."
    say "Source commit: $SOURCE_COMMIT"
    (cd "$WORK_DIR/source" && cargo build --target-dir target --release --locked -p peerpact-node -p peerpact-relay)
    mkdir -p "${WORK_DIR}/package/bin"
    cp "${WORK_DIR}/source/target/release/peerpact-node" "${WORK_DIR}/package/bin/peerpact-node"
    cp "${WORK_DIR}/source/target/release/peerpact-relay" "${WORK_DIR}/package/bin/peerpact-relay"
    cp -R "${WORK_DIR}/source/plugin" "${WORK_DIR}/package/plugin"
}

assert_version_transition() {
    [ "$SOURCE" != 1 ] || return 0
    node -e '
const fs = require("node:fs");
const [file, candidate, channel, allow] = process.argv.slice(1);
function parse(value) {
  const match = /^[vV]?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/.exec(value.trim());
  if (!match) throw new Error("invalid_semver");
  const core = match.slice(1, 4).map(Number);
  if (core.some((number) => !Number.isSafeInteger(number))) throw new Error("invalid_semver");
  const pre = match[4] ? match[4].split(".").map((part) => (/^(?:0|[1-9]\d*)$/.test(part) ? Number(part) : part)) : [];
  return { core, pre };
}
function compare(a, b) {
  for (let i = 0; i < 3; i += 1) if (a.core[i] !== b.core[i]) return a.core[i] < b.core[i] ? -1 : 1;
  if (a.pre.length === 0 || b.pre.length === 0) {
    if (a.pre.length === b.pre.length) return 0;
    return a.pre.length === 0 ? 1 : -1;
  }
  const length = Math.max(a.pre.length, b.pre.length);
  for (let i = 0; i < length; i += 1) {
    if (i >= a.pre.length) return -1;
    if (i >= b.pre.length) return 1;
    if (a.pre[i] === b.pre[i]) continue;
    if (typeof a.pre[i] === "number" && typeof b.pre[i] === "number") return a.pre[i] < b.pre[i] ? -1 : 1;
    if (typeof a.pre[i] === "number") return -1;
    if (typeof b.pre[i] === "number") return 1;
    return a.pre[i] < b.pre[i] ? -1 : 1;
  }
  return 0;
}
const next = parse(candidate);
if (channel === "stable" && next.pre.length) throw new Error("prerelease_disallowed_on_stable");
if (!fs.existsSync(file)) process.exit(0);
const state = JSON.parse(fs.readFileSync(file, "utf8"));
if (state.schemaVersion !== 1) throw new Error("invalid_release_state");
if (state.installedTag === null || state.installedTag === undefined) process.exit(0);
if (typeof state.installedTag !== "string") throw new Error("invalid_release_state");
const current = parse(state.installedTag);
const comparison = compare(next, current);
if (comparison < 0 && allow !== "1") throw new Error("downgrade_blocked");
' "$STATE_FILE" "$VERSION" "$CHANNEL" "$ALLOW_DOWNGRADE" || die "Release transition rejected (downgrade or channel policy)."
}

REQUIRE_ATTESTATION=${REQUIRE_ATTESTATION:-1}

say "==> Installing PeerPact (${VERSION:-source}, ${PLATFORM}; channel: ${CHANNEL}; plugin update: ${UPDATE_MODE})"
PACKAGE="$WORK_DIR/package"
SOURCE_COMMIT=
TAG_COMMIT=
SUMS_DIGEST=
assert_version_transition
if [ "$SOURCE" = 1 ]; then
    build_source
else
    BASE_URL="${RELEASE_BASE_URL}/${VERSION}"
    fetch "$BASE_URL/SHA256SUMS" "$WORK_DIR/SHA256SUMS" "$MAX_SUMS_BYTES"
    fetch "$BASE_URL/SHA256SUMS.sig" "$WORK_DIR/SHA256SUMS.sig" "$MAX_SIGNATURE_BYTES"
    verify_signature
    verify_sums_allowlist
    SUMS_DIGEST=$(cat "$WORK_DIR/sums.digest")
    if [ "$REQUIRE_ATTESTATION" = 1 ]; then
        TAG_COMMIT=""
        if [ -f "$WORK_DIR/release.json" ]; then
            TAG_COMMIT=$(node -e '
const fs = require("node:fs"); const [metaFile, tag] = process.argv.slice(1);
try {
  const data = JSON.parse(fs.readFileSync(metaFile, "utf8"));
  const list = Array.isArray(data) ? data : [data];
  const found = list.find((item) => item && item.tag_name === tag);
  for (const candidate of [found?.commit, found?.target_commitish]) {
    if (typeof candidate === "string" && /^[a-f0-9]{40}$/i.test(candidate.trim())) {
      process.stdout.write(candidate.trim().toLowerCase());
      process.exit(0);
    }
  }
} catch {}
process.exit(1);
' "$WORK_DIR/release.json" "$VERSION" 2>/dev/null || true)
        fi
        if [ -z "$TAG_COMMIT" ] && printf '%s' "${PEERPACT_RELEASE_COMMIT:-}" | grep -Eq '^[0-9a-fA-F]{40}$'; then
            TAG_COMMIT=$(printf '%s' "$PEERPACT_RELEASE_COMMIT" | tr 'A-F' 'a-f')
        fi
        if [ -z "$TAG_COMMIT" ]; then
            REF_URL="${API_BASE_URL}/repos/${REPO}/git/ref/tags/${VERSION}"
            REF_STATUS=$(curl -q -sS -L --proto "=$PROTO" --proto-redir '=https' --max-time 30 \
                --max-filesize "$MAX_METADATA_BYTES" -o "$WORK_DIR/tag-ref.json" -w '%{http_code}' "$REF_URL") || REF_STATUS=0
            if [ "$REF_STATUS" = 200 ]; then
                TAG_COMMIT=$(node -e '
const fs = require("node:fs");
const [refFile, tag] = process.argv.slice(1);
const record = JSON.parse(fs.readFileSync(refFile, "utf8"));
if (!record || record.ref !== `refs/tags/${tag}` || !record.object || typeof record.object !== "object") process.exit(1);
if (record.object.type === "commit" && typeof record.object.sha === "string" && /^[a-f0-9]{40}$/i.test(record.object.sha)) {
  process.stdout.write(record.object.sha.toLowerCase());
  process.exit(0);
}
if (record.object.type === "tag" && typeof record.object.sha === "string" && /^[a-f0-9]{40}$/i.test(record.object.sha)) {
  process.stdout.write(`tag:${record.object.sha.toLowerCase()}`);
  process.exit(0);
}
process.exit(1);
' "$WORK_DIR/tag-ref.json" "$VERSION" 2>/dev/null || true)
            fi
            case "$TAG_COMMIT" in
                tag:*)
                    TAG_SHA="${TAG_COMMIT#tag:}"
                    TAG_URL="${API_BASE_URL}/repos/${REPO}/git/tags/${TAG_SHA}"
                    TAG_STATUS=$(curl -q -sS -L --proto "=$PROTO" --proto-redir '=https' --max-time 30 \
                        --max-filesize "$MAX_METADATA_BYTES" -o "$WORK_DIR/tag-object.json" -w '%{http_code}' "$TAG_URL") || TAG_STATUS=0
                    if [ "$TAG_STATUS" != 200 ]; then
                        TAG_COMMIT=""
                    else
                        TAG_COMMIT=$(node -e '
const fs = require("node:fs");
const record = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
if (record && record.object && record.object.type === "commit" && typeof record.object.sha === "string" && /^[a-f0-9]{40}$/i.test(record.object.sha)) {
  process.stdout.write(record.object.sha.toLowerCase());
  process.exit(0);
}
process.exit(1);
' "$WORK_DIR/tag-object.json" 2>/dev/null || true)
                    fi
                    ;;
            esac
        fi
        case "$TAG_COMMIT" in
            *[!0-9a-f]*|'') die "attestation_commit_missing: cannot resolve a full 40-hex immutable commit for $VERSION." ;;
        esac
        [ "${#TAG_COMMIT}" -eq 40 ] || die "attestation_commit_missing: cannot resolve a full 40-hex immutable commit for $VERSION."
    fi
    for FILE in "$ASSET" "$PLUGIN"; do
        fetch "$BASE_URL/$FILE" "$WORK_DIR/$FILE" "$MAX_ASSET_BYTES"
        verify_asset "$FILE"
        verify_attestation "$FILE"
    done
    validate_archive "$ASSET" bin
    validate_archive "$PLUGIN" plugin
    mkdir "$PACKAGE"
    tar -xzf "$WORK_DIR/$ASSET" -C "$PACKAGE"
    tar -xzf "$WORK_DIR/$PLUGIN" -C "$PACKAGE"
fi

for REQUIRED in bin/peerpact-node bin/peerpact-relay plugin/scripts/install-antigravity.mjs plugin/plugin.json; do
    [ -f "$PACKAGE/$REQUIRED" ] && [ ! -L "$PACKAGE/$REQUIRED" ] || die "Missing or invalid $REQUIRED."
done
INSTALLER="$PACKAGE/plugin/scripts/install-antigravity.mjs"
node "$INSTALLER" --dry-run --update-mode "$UPDATE_MODE" > /dev/null
mkdir -p "$BIN_DIR"
for NAME in peerpact-node peerpact-relay; do
    [ ! -d "$BIN_DIR/$NAME" ] || die "Directory conflicts with $BIN_DIR/$NAME."
done
COMMIT_ARG="${TAG_COMMIT:-${SOURCE_COMMIT:-}}"
ATTEST_REF_FILE="-"
if [ "$SOURCE" != 1 ] && [ "$REQUIRE_ATTESTATION" = 1 ]; then
    ATTEST_REF_FILE="$WORK_DIR/attestation-ref.json"
    node -e '
const fs = require("node:fs");
const [hostRef, pluginRef, outFile] = process.argv.slice(1);
const artifacts = [JSON.parse(fs.readFileSync(hostRef, "utf8")), JSON.parse(fs.readFileSync(pluginRef, "utf8"))];
const payload = { schemaVersion: 1, repo: artifacts[0].repo, tag: artifacts[0].tag, commit: artifacts[0].commit, workflow: artifacts[0].workflow, artifacts };
fs.writeFileSync(outFile, `${JSON.stringify(payload, null, 2)}\n`, { flag: "wx" });
' "$WORK_DIR/attestation-ref-${ASSET}.json" "$WORK_DIR/attestation-ref-${PLUGIN}.json" "$ATTEST_REF_FILE" \
        || die "Could not assemble verified attestation reference."
fi
TX_ID=$(node "$WORK_DIR/peerpact-tx.mjs" begin --state "$TX_STATE" --plugin "$PLUGIN_TARGET" --bin "$NODE_BIN" --bin "$RELAY_BIN" --statefile "$STATE_FILE" --owner-pid "$$") \
    || die "Could not start durable install transaction (transaction_locked or recovery failed)."
case "$TX_ID" in
    *[!0-9a-fA-F-]*|'') die "Invalid transaction identifier." ;;
esac
TRANSACTION_ACTIVE=1
STAGING=$(mktemp -d "$BIN_DIR/.peerpact.XXXXXX")
for NAME in peerpact-node peerpact-relay; do install -m 755 "$PACKAGE/bin/$NAME" "$STAGING/$NAME"; done
for NAME in peerpact-node peerpact-relay; do
    mv -f "$STAGING/$NAME" "$BIN_DIR/$NAME"
    say "Installed $BIN_DIR/$NAME"
done
node "$INSTALLER" --apply --update-mode "$UPDATE_MODE" || die "Antigravity plugin installation failed."
node "$INSTALLER" --check --mode copy > /dev/null || die "Antigravity plugin postcheck failed."
node "$WORK_DIR/peerpact-tx.mjs" commit --state "$TX_STATE" --statefile "$STATE_FILE" --plugin "$PLUGIN_TARGET" --bin "$NODE_BIN" --bin "$RELAY_BIN" --tx "$TX_ID" --tag "${VERSION:-}" --channel "$CHANNEL" --digest "${SUMS_DIGEST:-}" --commit "${COMMIT_ARG}" --platform "$PLATFORM" --arch "$ARCH" --attestation-ref-file "${ATTEST_REF_FILE}" \
    || die "Could not commit durable install transaction."
TRANSACTION_ACTIVE=0
COMMITTED=1

say "PeerPact installed. Drain and restart running processes to use the new binaries."
case ":${PATH}:" in
    *":${BIN_DIR}:"*) ;;
    *) say "Add ${BIN_DIR} to PATH, for example: export PATH=\"${BIN_DIR}:\$PATH\"" ;;
esac
