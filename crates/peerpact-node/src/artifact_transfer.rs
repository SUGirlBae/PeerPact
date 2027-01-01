//! Opt-in, bounded artifact pull over the existing sealed Chunk transport.
//! No inbound frame can select a local file or materialize a workspace path.
use crate::{
    egress_guard::{inspect_and_redact, EgressMode},
    mcp,
    peer::{frame::PeerFrame, sync::InboundOutcome},
    tools::Node,
};
use peerpact_crypto::PublicIdentity;
use peerpact_proto::ErrorCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
const CHUNK: usize = 64 * 1024;
const MAX_FILE: u64 = 2 * 1024 * 1024 * 1024;
const MAX_RECORDS: usize = 16;
const MAX_ACTIVE: usize = 2;
const MAX_BLOB_STORAGE: u64 = 8 * 1024 * 1024 * 1024;
const MAX_BLOB_SCAN: usize = 8192;
// Distinct byte credit for authenticated artifact data, not model/Board messages.
// A full chunk is charged for both Pull and Data to bound response amplification.
const PEER_BYTES_PER_SECOND: u64 = 8 * 1024 * 1024;
const NODE_BYTES_PER_SECOND: u64 = 16 * 1024 * 1024;
const REQUEST_RETRY_MS: i64 = 15_000;
const MAX_RETRIES: u8 = 5;
const PULL_COMPACT_RETAIN_RECENT: usize = 64;
const PULL_COMPACT_MAX_PRUNE: usize = 256;
const MIN_DISK_HEADROOM_BYTES: u64 = 16 * 1024 * 1024;
// A local status/read or durable file write can briefly hold the artifact
// mutex. Give authenticated inbound Pull/Data a bounded event-driven wait
// for that local contention, rather than treating it as actual byte quota
// exhaustion and incurring the durable network retry delay.
const ADMISSION_LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(100);

/// Existing artifact mutex with a release notification. The synchronous
/// mutex and its poison semantics are retained for blocking filesystem work.
#[derive(Debug, Default)]
pub(crate) struct ArtifactGate {
    inner: std::sync::Mutex<()>,
    released: tokio::sync::Notify,
}

pub(crate) struct ArtifactGuard<'a> {
    inner: Option<std::sync::MutexGuard<'a, ()>>,
    released: &'a tokio::sync::Notify,
}

impl Drop for ArtifactGuard<'_> {
    fn drop(&mut self) {
        // Unlock before notifying so an awakened waiter can acquire the mutex.
        drop(self.inner.take());
        self.released.notify_waiters();
    }
}

impl ArtifactGate {
    fn wrap<'a>(&'a self, inner: std::sync::MutexGuard<'a, ()>) -> ArtifactGuard<'a> {
        ArtifactGuard {
            inner: Some(inner),
            released: &self.released,
        }
    }

    pub(crate) fn lock(&self) -> std::result::Result<ArtifactGuard<'_>, ()> {
        self.inner.lock().map(|g| self.wrap(g)).map_err(|_| ())
    }

    pub(crate) fn try_lock(&self) -> std::result::Result<ArtifactGuard<'_>, ()> {
        self.inner.try_lock().map(|g| self.wrap(g)).map_err(|_| ())
    }

    // Keep the non-Send std mutex guard inside a synchronous function. No
    // blocking mutex guard is ever carried across an async wait point.
    fn try_admission<T, F: FnOnce() -> Result<T>>(
        &self,
        work: &mut Option<F>,
    ) -> Option<Result<T>> {
        match self.inner.try_lock() {
            Ok(inner) => {
                let _guard = self.wrap(inner);
                Some(work.take().ok_or(ErrorCode::HashMismatch).and_then(|f| f()))
            }
            Err(std::sync::TryLockError::WouldBlock) => None,
            Err(std::sync::TryLockError::Poisoned(_)) => Some(Err(ErrorCode::RateLimited)),
        }
    }

    async fn with_admission_window<T, F: FnOnce() -> Result<T>>(
        &self,
        wait: std::time::Duration,
        work: F,
    ) -> Result<T> {
        let deadline = tokio::time::Instant::now() + wait;
        let mut work = Some(work);
        // Keep the uncontended hot path free of notification registration.
        if let Some(result) = self.try_admission(&mut work) {
            return result;
        }
        loop {
            // Register before attempting the lock to avoid losing a release
            // between failed acquisition and sleeping. No polling timer.
            let notified = self.released.notified();
            tokio::pin!(notified);
            let _enabled = notified.as_mut().enable();
            if tokio::time::Instant::now() >= deadline {
                return Err(ErrorCode::RateLimited);
            }
            if let Some(result) = self.try_admission(&mut work) {
                return result;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                if let Some(result) = self.try_admission(&mut work) {
                    return result;
                }
                return Err(ErrorCode::RateLimited);
            }
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct BulkBudget {
    second: i64,
    node_bytes: u64,
    peers: std::collections::HashMap<String, u64>,
}
impl BulkBudget {
    fn admit(&mut self, peer: &str, now_ms: i64) -> Result<()> {
        let second = now_ms.div_euclid(1000);
        if second != self.second {
            self.second = second;
            self.node_bytes = 0;
            self.peers.clear();
        }
        let bytes = CHUNK as u64;
        if self.node_bytes.saturating_add(bytes) > NODE_BYTES_PER_SECOND {
            return Err(ErrorCode::RateLimited);
        }
        if self.peers.len() >= MAX_RECORDS && !self.peers.contains_key(peer) {
            return Err(ErrorCode::RateLimited);
        }
        let used = self.peers.entry(peer.into()).or_default();
        if used.saturating_add(bytes) > PEER_BYTES_PER_SECOND {
            return Err(ErrorCode::RateLimited);
        }
        *used += bytes;
        self.node_bytes += bytes;
        Ok(())
    }
}

const LIFE_MS: i64 = 24 * 60 * 60 * 1000;
type Result<T> = std::result::Result<T, ErrorCode>;
fn io<T>(r: std::io::Result<T>) -> Result<T> {
    r.map_err(|_| ErrorCode::HashMismatch)
}
fn valid_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn now() -> i64 {
    peerpact_store::now_ms()
}
/// Metadata for a locally offered immutable artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offer {
    /// Unique transfer id.
    pub id: String,
    /// Whole artifact BLAKE3 digest.
    pub hash: String,
    /// Artifact byte length.
    pub size: u64,
    /// Relative display name, not a destination.
    pub name: String,
}
impl Offer {
    fn validate(&self) -> Result<()> {
        if !valid_hex(&self.id, 32)
            || !valid_hex(&self.hash, 64)
            || self.size > MAX_FILE
            || self.name.len() > 1024
        {
            return Err(ErrorCode::ConsentRequired);
        }
        let rel = peerpact_sync::normalize_rel_path(&self.name).map_err(|e| e.code)?;
        if peerpact_sync::is_git_internal_path(&rel)
            || peerpact_sync::is_secret_path(&rel, &Default::default())
        {
            return Err(ErrorCode::ConsentRequired);
        }
        Ok(())
    }
    fn total(&self) -> u32 {
        self.size.div_ceil(CHUNK as u64).max(1) as u32
    }
    fn len(&self, index: u32) -> Result<usize> {
        if index >= self.total() {
            return Err(ErrorCode::HashMismatch);
        }
        Ok((self.size - index as u64 * CHUNK as u64).min(CHUNK as u64) as usize)
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
/// Consent-gated packet carried in the existing sealed Chunk envelope.
pub enum Packet {
    /// Metadata only; no bytes or local write authorization.
    Offer {
        /// Offered artifact.
        offer: Offer,
    },
    /// Request one missing chunk.
    Pull {
        /// Transfer id.
        id: String,
        /// Chunk index.
        index: u32,
    },
    /// Response to a pull.
    Data {
        /// Transfer id.
        id: String,
        /// Chunk index.
        index: u32,
        /// Chunk BLAKE3 digest.
        hash: String,
        /// Hex-encoded chunk.
        bytes_hex: String,
    },
    /// Withdraw an incomplete transfer.
    Cancel {
        /// Transfer id.
        id: String,
    },
    /// Receiver verified the assembled artifact.
    Complete {
        /// Transfer id.
        id: String,
    },
}
impl Packet {
    pub(crate) fn id(&self) -> &str {
        match self {
            Self::Offer { offer } => &offer.id,
            Self::Pull { id, .. }
            | Self::Data { id, .. }
            | Self::Cancel { id }
            | Self::Complete { id } => id,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Preparing,
    Offered,
    Sending,
    Receiving,
    Complete,
    Cancelled,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Record {
    offer: Offer,
    project: String,
    peer: PublicIdentity,
    #[serde(default)]
    incoming: bool,
    #[serde(default)]
    auto: bool,
    state: State,
    next: u32,
    requested: Option<u32>,
    #[serde(default)]
    request_at: i64,
    #[serde(default)]
    retries: u8,
    #[serde(default)]
    recovery_epoch: Option<u64>,
    #[serde(default)]
    receipt_queued: bool,
    expires: i64,
}
impl Record {
    fn matches(&self, project: &str, peer: &PublicIdentity) -> bool {
        self.project == project && self.peer == *peer && self.expires >= now()
    }
}
fn dir(node: &Node) -> Result<PathBuf> {
    let root = node
        .blobs
        .root()
        .parent()
        .ok_or(ErrorCode::PathEscape)?
        .join("artifact-transfer-v1");
    io(fs::create_dir_all(&root))?;
    let meta = io(fs::symlink_metadata(&root))?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(ErrorCode::PathEscape);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            io(fs::set_permissions(
                &root,
                fs::Permissions::from_mode(0o700),
            ))?;
        }
    }
    Ok(root)
}
fn record_path(root: &Path, id: &str) -> Result<PathBuf> {
    if !valid_hex(id, 32) {
        return Err(ErrorCode::ConsentRequired);
    }
    Ok(root.join(format!("{id}.json")))
}
fn partial(root: &Path, id: &str) -> PathBuf {
    root.join(format!("{id}.part"))
}
fn read(root: &Path, id: &str) -> Result<Record> {
    let p = record_path(root, id)?;
    let f = io(File::open(p))?;
    if io(f.metadata())?.len() > 8192 {
        return Err(ErrorCode::HashMismatch);
    }
    let r: Record = serde_json::from_reader(f).map_err(|_| ErrorCode::HashMismatch)?;
    r.offer.validate()?;
    if r.offer.id != id {
        return Err(ErrorCode::HashMismatch);
    }
    Ok(r)
}
fn save(root: &Path, r: &Record) -> Result<()> {
    let p = record_path(root, &r.offer.id)?;
    let tmp = root.join(format!("{}.tmp", r.offer.id));
    let mut f = io(File::create(&tmp))?;
    serde_json::to_writer(&mut f, r).map_err(|_| ErrorCode::HashMismatch)?;
    io(f.sync_all())?;
    drop(f);
    io(fs::rename(tmp, p))
}
fn records(root: &Path) -> Result<Vec<Record>> {
    let mut out = Vec::new();
    for e in io(fs::read_dir(root))? {
        let p = io(e)?.path();
        if p.extension().and_then(|v| v.to_str()) != Some("json") {
            continue;
        }
        if out.len() >= MAX_RECORDS {
            return Err(ErrorCode::RateLimited);
        }
        let id = p
            .file_stem()
            .and_then(|v| v.to_str())
            .ok_or(ErrorCode::HashMismatch)?;
        let mut r = read(root, id)?;
        if r.state == State::Preparing
            || (r.expires < now()
                && matches!(r.state, State::Offered | State::Receiving | State::Sending))
        {
            r.state = State::Cancelled;
            r.requested = None;
            save(root, &r)?;
            let _ignored = fs::remove_file(partial(root, id));
        }
        out.push(r);
    }
    Ok(out)
}
fn capacity(root: &Path, active: bool) -> Result<()> {
    let mut all = records(root)?;
    // Terminal records may be removed only after expiry; until then duplicate offers cannot resurrect consent.
    for r in all
        .iter()
        .filter(|r| r.expires < now() && matches!(r.state, State::Complete | State::Cancelled))
    {
        let _ignored = fs::remove_file(record_path(root, &r.offer.id)?);
    }
    all.retain(|r| !(r.expires < now() && matches!(r.state, State::Complete | State::Cancelled)));
    if all.len() >= MAX_RECORDS
        || (active
            && all
                .iter()
                .filter(|r| matches!(r.state, State::Sending | State::Receiving))
                .count()
                >= MAX_ACTIVE)
    {
        return Err(ErrorCode::RateLimited);
    }
    Ok(())
}
fn stored_blob_bytes(node: &Node) -> Result<u64> {
    let mut used = 0u64;
    let mut entries = 0usize;
    for e in io(fs::read_dir(node.blobs.root()))? {
        let entry = io(e)?;
        entries += 1;
        if entries > MAX_BLOB_SCAN {
            return Err(ErrorCode::RateLimited);
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !valid_hex(&name, 64) {
            continue;
        }
        let meta = io(fs::symlink_metadata(entry.path()))?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err(ErrorCode::HashMismatch);
        }
        used = used.saturating_add(meta.len());
    }
    Ok(used)
}
fn reserve_blob_capacity(node: &Node, root: &Path, size: u64) -> Result<()> {
    let reserved = records(root)?
        .iter()
        .filter(|r| r.incoming && r.state == State::Receiving)
        .map(|r| r.offer.size)
        .sum::<u64>();
    if stored_blob_bytes(node)?
        .saturating_add(reserved)
        .saturating_add(size)
        > MAX_BLOB_STORAGE
    {
        return Err(ErrorCode::RateLimited);
    }
    let available = fs4::available_space(root).map_err(|_| ErrorCode::RateLimited)?;
    if available < size.saturating_add(MIN_DISK_HEADROOM_BYTES) {
        return Err(ErrorCode::RateLimited);
    }
    Ok(())
}
fn active_capacity(root: &Path, project: &str, size: u64) -> Result<()> {
    if size > MAX_FILE {
        return Err(ErrorCode::RateLimited);
    }
    let all = records(root)?;
    let active = all
        .iter()
        .filter(|r| matches!(r.state, State::Sending | State::Receiving))
        .collect::<Vec<_>>();
    let project_bytes = active
        .iter()
        .filter(|r| r.project == project)
        .map(|r| r.offer.size)
        .sum::<u64>();
    let node_bytes = active.iter().map(|r| r.offer.size).sum::<u64>();
    if active.len() >= MAX_ACTIVE
        || project_bytes.saturating_add(size) > MAX_FILE
        || node_bytes.saturating_add(size) > MAX_FILE * MAX_ACTIVE as u64
    {
        return Err(ErrorCode::RateLimited);
    }
    Ok(())
}
fn path(root: &Path, rel: &str) -> Result<PathBuf> {
    if rel.len() > 1024 {
        return Err(ErrorCode::ConsentRequired);
    }
    let dst = peerpact_sync::validate_rel_path(root, rel).map_err(|e| e.code)?;
    let normalized = dst.strip_prefix(root).map_err(|_| ErrorCode::PathEscape)?;
    let config = peerpact_sync::load_config(root).unwrap_or_default();
    let canonical = normalized
        .components()
        .map(|v| v.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    if canonical != rel
        || peerpact_sync::is_git_internal_path(normalized)
        || peerpact_sync::is_secret_path(normalized, &config)
        || config.is_excluded(&canonical)
    {
        return Err(ErrorCode::ConsentRequired);
    }
    Ok(dst)
}
fn hash_file(p: &Path) -> Result<(String, u64)> {
    let mut f = io(File::open(p))?;
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0; CHUNK];
    let mut size = 0u64;
    loop {
        let n = io(f.read(&mut buf))?;
        if n == 0 {
            break;
        }
        size += n as u64;
        if size > MAX_FILE {
            return Err(ErrorCode::RateLimited);
        }
        h.update(&buf[..n]);
    }
    Ok((h.finalize().to_hex().to_string(), size))
}
fn snapshot(src: &Path, dst: &Path) -> Result<(String, u64)> {
    let meta = io(fs::symlink_metadata(src))?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return Err(ErrorCode::ConsentRequired);
    }
    let mut from = io(File::open(src))?;
    let mut to = io(OpenOptions::new().write(true).create_new(true).open(dst))?;
    let mut h = blake3::Hasher::new();
    let mut total = 0u64;
    let mut buf = vec![0; CHUNK];
    let mut overlap = Vec::new();
    loop {
        let n = io(from.read(&mut buf))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_FILE {
            return Err(ErrorCode::RateLimited);
        }
        // Preserve overlap for credentials split across chunks; never log file text.
        overlap.extend_from_slice(&buf[..n]);
        inspect_and_redact(&String::from_utf8_lossy(&overlap), EgressMode::FailClosed)
            .map_err(|_| ErrorCode::ConsentRequired)?;
        let keep = overlap.len().min(CHUNK);
        if overlap.len() > keep {
            overlap.drain(..overlap.len() - keep);
        }
        h.update(&buf[..n]);
        io(to.write_all(&buf[..n]))?;
    }
    io(to.sync_all())?;
    if total != meta.len() {
        return Err(ErrorCode::HashMismatch);
    }
    Ok((h.finalize().to_hex().to_string(), total))
}
fn pin(node: &Node, project: &str, fp: &str) -> Result<PublicIdentity> {
    let (id, role, scope) = node.pinned_peer_identity(fp)?;
    if scope != project || !matches!(role.as_str(), "owner" | "collaborator") {
        return Err(ErrorCode::ConsentRequired);
    }
    Ok(id)
}
fn frame(project: &str, packet: Packet) -> PeerFrame {
    PeerFrame::Artifact {
        project_id: project.into(),
        packet,
    }
}
fn schedule_pull(r: &mut Record) -> Result<Option<Packet>> {
    if r.state != State::Receiving || r.next >= r.offer.total() {
        return Ok(None);
    }
    if r.recovery_epoch.is_some()
        || (r.requested.is_some()
            && (now().saturating_sub(r.request_at) < REQUEST_RETRY_MS || r.retries >= MAX_RETRIES))
    {
        return Ok(None);
    }
    r.requested = Some(r.next);
    r.request_at = now();
    r.retries += 1;
    Ok(Some(Packet::Pull {
        id: r.offer.id.clone(),
        index: r.next,
    }))
}
fn status(r: &Record) -> Value {
    json!({"id":r.offer.id,"hash":r.offer.hash,"size_bytes":r.offer.size,"name":r.offer.name,"state":r.state,"received_chunks":r.next,"total_chunks":r.offer.total(),"requested":r.requested,"auto":r.auto,"paused":r.retries>=MAX_RETRIES,"recovering":r.recovery_epoch.is_some(),"direction":if r.incoming{"incoming"}else{"outgoing"}})
}
fn finish(node: &Node, root: &Path, r: &mut Record) -> Result<()> {
    let p = partial(root, &r.offer.id);
    if hash_file(&p)? != (r.offer.hash.clone(), r.offer.size) {
        r.state = State::Cancelled;
        save(root, r)?;
        let _ignored = fs::remove_file(&p);
        return Err(ErrorCode::HashMismatch);
    }
    let blob = node.blobs.path_for(&r.offer.hash);
    let created = if !blob.exists() {
        if stored_blob_bytes(node)?.saturating_add(r.offer.size) > MAX_BLOB_STORAGE {
            return Err(ErrorCode::RateLimited);
        }
        match fs::hard_link(&p, &blob) {
            Ok(()) => true,
            Err(_) if blob.exists() => false,
            Err(_) => return Err(ErrorCode::HashMismatch),
        }
    } else {
        false
    };
    if !created && hash_file(&blob)? != (r.offer.hash.clone(), r.offer.size) {
        return Err(ErrorCode::HashMismatch);
    }
    r.state = State::Complete;
    r.requested = None;
    save(root, r)?;
    let _ignored = fs::remove_file(p);
    Ok(())
}
fn materialize(node: &Node, root: &Path, r: &Record, dest: &str) -> Result<()> {
    let dst = path(root, dest)?;
    let parent = dst.parent().ok_or(ErrorCode::PathEscape)?;
    if !parent.is_dir() || dst.exists() {
        return Err(ErrorCode::ConsentRequired);
    }
    let src = node.blobs.path_for(&r.offer.hash);
    let tmp = parent.join(format!(".pp-artifact-{}.tmp", r.offer.id));
    let mut f = io(OpenOptions::new().write(true).create_new(true).open(&tmp))?;
    let result = (|| {
        let mut input = io(File::open(&src))?;
        let mut h = blake3::Hasher::new();
        let mut size = 0u64;
        let mut buf = vec![0; CHUNK];
        loop {
            let n = io(input.read(&mut buf))?;
            if n == 0 {
                break;
            }
            size += n as u64;
            if size > r.offer.size {
                return Err(ErrorCode::HashMismatch);
            }
            h.update(&buf[..n]);
            io(f.write_all(&buf[..n]))?;
        }
        if size != r.offer.size || h.finalize().to_hex().as_str() != r.offer.hash {
            return Err(ErrorCode::HashMismatch);
        }
        io(f.sync_all())?;
        drop(f);
        if path(root, dest)? != dst {
            return Err(ErrorCode::PathEscape);
        }
        node.kill_switch.guard()?;
        if !pin(node, &r.project, &r.peer.fingerprint.to_hex())
            .is_ok_and(|p| r.matches(&r.project, &p))
        {
            return Err(ErrorCode::ConsentRequired);
        }
        io(fs::hard_link(&tmp, &dst))
    })();
    let _ignored = fs::remove_file(tmp);
    result
}
async fn record_completion(node: &Node, project: &str, packet: &Packet) -> Result<()> {
    let Packet::Complete { id } = packet else {
        return Ok(());
    };
    let root = dir(node)?;
    let r = node
        .artifact_lock
        .with_admission_window(ADMISSION_LOCK_WAIT, || read(&root, id))
        .await?;
    if r.project != project || !r.incoming || r.state != State::Complete {
        return Err(ErrorCode::ConsentRequired);
    }
    node.record_artifact_blob(&r.offer.hash, r.offer.size, None, Some(&r.offer.name), true)
        .await
        .map_err(|e| e.code().unwrap_or(ErrorCode::HashMismatch))
}
fn note_receipt_queued(node: &Node, project: &str, packet: &Packet) {
    let Packet::Complete { id } = packet else {
        return;
    };
    let Ok(root) = dir(node) else { return };
    let Ok(_guard) = node.artifact_lock.try_lock() else {
        return;
    };
    if let Ok(mut r) = read(&root, id) {
        if r.project == project && r.incoming && r.state == State::Complete {
            r.receipt_queued = true;
            let _saved = save(&root, &r);
        }
    }
}
pub(crate) async fn tool(node: &Node, args: &Value) -> Value {
    match tool_inner(node, args).await {
        Ok(v) => mcp::ok(v),
        Err(e) => mcp::err(e, "artifact operation refused or failed"),
    }
}
async fn tool_inner(node: &Node, args: &Value) -> Result<Value> {
    node.kill_switch.guard()?;
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or(ErrorCode::ConsentRequired)?;
    let project = args
        .get("project_id")
        .and_then(Value::as_str)
        .ok_or(ErrorCode::ConsentRequired)?;
    let scope = if matches!(action, "offer" | "materialize") {
        Some(node.git_scope(Some(project)).await.map_err(|e| e.code)?)
    } else {
        None
    };
    let root = dir(node)?;
    // Preserve the explicit workspace-binding guard while bounded filesystem I/O runs
    // on the blocking pool. No model or network waits while artifact_lock is held.
    let workspace = scope.as_ref().map(|s| s.root.clone());
    let work_node = node.clone();
    let work_args = args.clone();
    let work_project = project.to_owned();
    let work_action = action.to_owned();
    let work_root = root.clone();
    enum Phase {
        Immediate(Value),
        Transfer(Box<(Record, Option<Packet>)>),
    }
    let phase=tokio::task::spawn_blocking(move||->Result<Phase>{
        let node=&work_node;let args=&work_args;let project=work_project.as_str();let action=work_action.as_str();let root=work_root;
        let _guard = node
            .artifact_lock
            .lock()
            .map_err(|_| ErrorCode::RateLimited)?;
        if action == "list" {
            return Ok(Phase::Immediate(json!({"transfers":records(&root)?.iter().filter(|r|r.project==project).map(status).collect::<Vec<_>>() })));
        }
        if action == "offer" {
            capacity(&root, true)?;
            let fp = args
                .get("peer_fp")
                .and_then(Value::as_str)
                .ok_or(ErrorCode::ConsentRequired)?;
            let peer = pin(node, project, fp)?;
            let rel = args
                .get("rel_path")
                .and_then(Value::as_str)
                .ok_or(ErrorCode::ConsentRequired)?;
            let src = path(workspace.as_deref().ok_or(ErrorCode::ConsentRequired)?, rel)?;
            let size=io(fs::metadata(&src))?.len();
            active_capacity(&root,project,size)?;
            let id=hex::encode(crate::manual_auth::generate_epoch_salt());
            let p=partial(&root,&id);
            let mut r=Record{offer:Offer{id:id.clone(),hash:"00".repeat(32),size,name:rel.into()},project:project.into(),peer,
                incoming:false,auto:false,state:State::Preparing,next:0,requested:None,request_at:0,retries:0,recovery_epoch:None,receipt_queued:false,expires:now()+LIFE_MS};
            save(&root,&r)?;
            let copied=snapshot(&src,&p);
            let result=(||{
                let (hash,actual_size)=copied?;
                if actual_size!=size{return Err(ErrorCode::HashMismatch)}
                node.kill_switch.guard()?;
                if !pin(node,project,&r.peer.fingerprint.to_hex()).is_ok_and(|p|r.matches(project,&p)){return Err(ErrorCode::ConsentRequired)}
                r.offer.hash=hash;r.state=State::Sending;r.offer.validate()?;save(&root,&r)?;Ok(())
            })();
            if let Err(e)=result{r.state=State::Cancelled;let _saved=save(&root,&r);let _cleanup=fs::remove_file(p);return Err(e)}
            let offer=r.offer.clone();
            Ok(Phase::Transfer(Box::new((r, Some(Packet::Offer { offer })))))
        } else {
            let id = args
                .get("id")
                .and_then(Value::as_str)
                .ok_or(ErrorCode::ConsentRequired)?;
            let mut r = read(&root, id)?;
            if r.project != project {
                return Err(ErrorCode::ConsentRequired);
            }
            if action == "status" {
                return Ok(Phase::Immediate(status(&r)));
            }
            let live_pin = pin(node, project, &r.peer.fingerprint.to_hex())
                .is_ok_and(|p| r.matches(project, &p));
            if !live_pin && action != "cancel" {
                return Err(ErrorCode::ConsentRequired);
            }
            let packet = match action {
                "accept" if r.state == State::Offered => {
                    active_capacity(&root,project,r.offer.size)?;
                    reserve_blob_capacity(node,&root,r.offer.size)?;
                    let p = partial(&root, id);
                    io(OpenOptions::new().write(true).create_new(true).open(p))?;
                    r.state = State::Receiving;
                    r.auto = args.get("auto").and_then(Value::as_bool).unwrap_or(false);
                    let packet = if r.auto { schedule_pull(&mut r)? } else { None };
                    save(&root, &r)?;
                    packet
                }
                "pull" if r.state == State::Receiving => {
                    if r.next == r.offer.total() {
                        finish(node, &root, &mut r)?;
                        Some(Packet::Complete { id: id.into() })
                    } else {
                        let p = schedule_pull(&mut r)?.ok_or(ErrorCode::RateLimited)?;
                        save(&root, &r)?;
                        Some(p)
                    }
                }
                "resume" if r.state == State::Receiving => {
                    // Explicit new local action renews the bounded retry budget.
                    r.auto = true;
                    if now().saturating_sub(r.request_at)>=REQUEST_RETRY_MS{r.requested=None;r.retries=0;}
                    let p = schedule_pull(&mut r)?;
                    save(&root, &r)?;
                    p
                }
                "pause" if r.state == State::Receiving => {
                    r.auto = false;
                    save(&root, &r)?;
                    None
                }
                "cancel"
                    if matches!(r.state, State::Offered | State::Sending | State::Receiving) =>
                {
                    r.state = State::Cancelled;
                    r.requested = None;
                    save(&root, &r)?;
                    let _ignored = fs::remove_file(partial(&root, id));
                    live_pin.then(|| Packet::Cancel { id: id.into() })
                }
                "materialize" if r.incoming && r.state == State::Complete => {
                    let dest = args
                        .get("rel_path")
                        .and_then(Value::as_str)
                        .ok_or(ErrorCode::ConsentRequired)?;
                    materialize(
                        node,
                        workspace.as_deref().ok_or(ErrorCode::ConsentRequired)?,
                        &r,
                        dest,
                    )?;
                    None
                }
                "finish_ack" if r.incoming && r.state == State::Complete => {
                    Some(Packet::Complete { id: id.into() })
                }
                "reoffer" if r.state == State::Sending => Some(Packet::Offer {
                    offer: r.offer.clone(),
                }),
                _ => return Err(ErrorCode::ConsentRequired),
            };
            Ok(Phase::Transfer(Box::new((r, packet))))
        }
    }).await.map_err(|_|ErrorCode::HashMismatch)??;
    let (r, outbound) = match phase {
        Phase::Immediate(v) => return Ok(v),
        Phase::Transfer(inner) => *inner,
    };
    mark_due(node);
    let _ui = node.notify_ui(
        project,
        "artifacts",
        "transfer_changed",
        Some(r.offer.id.clone()),
        false,
        None,
    );
    if let Some(packet) = outbound {
        record_completion(node, project, &packet).await?;
        if !node
            .enqueue_graph_frame_to(project, &r.peer, &frame(project, packet.clone()))
            .await?
        {
            return Err(ErrorCode::NotPaired);
        }
        note_receipt_queued(node, project, &packet);
        let _ignored = node.flush_outbox().await;
    }
    Ok(status(&r))
}
pub(crate) async fn inbound(
    node: &Node,
    project: &str,
    packet: &Packet,
    auth: Option<&crate::direct_wake::AuthenticatedBoard>,
    enqueue_guard: Option<&tokio::sync::MutexGuard<'_, ()>>,
) -> Result<InboundOutcome> {
    node.kill_switch.guard()?;
    let auth = auth.ok_or(ErrorCode::ConsentRequired)?;
    let peer = pin(node, project, &auth.identity.fingerprint.to_hex())?;
    if auth.project_id != project
        || auth.identity != peer
        || !matches!(auth.role.as_str(), "owner" | "collaborator")
    {
        return Err(ErrorCode::ConsentRequired);
    }
    let root = dir(node)?;
    let id = packet.id();
    record_path(&root, id)?;
    let work_node = node.clone();
    let work_root = root.clone();
    let work_packet = packet.clone();
    let work_peer = peer.clone();
    let work_project = project.to_owned();
    let work_id = id.to_owned();
    let out = tokio::task::spawn_blocking(move || -> Result<(Option<Packet>, bool)> {
        let node = &work_node;
        let root = work_root;
        let packet = &work_packet;
        let peer = work_peer;
        let project = work_project.as_str();
        let id = work_id.as_str();
        let _guard = node
            .artifact_lock
            .lock()
            .map_err(|_| ErrorCode::RateLimited)?;
        let response = match packet {
            Packet::Offer { offer } => {
                offer.validate()?;
                if record_path(&root, id)?.exists() {
                    let r = read(&root, id)?;
                    if r.offer != *offer || !r.matches(project, &peer) {
                        return Err(ErrorCode::ConsentRequired);
                    }
                    (None, true)
                } else {
                    capacity(&root, false)?;
                    save(
                        &root,
                        &Record {
                            offer: offer.clone(),
                            project: project.into(),
                            peer: peer.clone(),
                            incoming: true,
                            auto: false,
                            state: State::Offered,
                            next: 0,
                            requested: None,
                            request_at: 0,
                            retries: 0,
                            recovery_epoch: None,
                            receipt_queued: false,
                            expires: now() + LIFE_MS,
                        },
                    )?;
                    (None, true)
                }
            }
            Packet::Pull { index, .. } => {
                let mut r = read(&root, id)?;
                if !r.matches(project, &peer) || r.state != State::Sending || r.incoming {
                    return Err(ErrorCode::ConsentRequired);
                }
                if *index > r.next || (*index < r.next && index.saturating_add(1) != r.next) {
                    return Err(ErrorCode::HashMismatch);
                }
                let n = r.offer.len(*index)?;
                let mut f = io(File::open(partial(&root, id)))?;
                io(f.seek(SeekFrom::Start(*index as u64 * CHUNK as u64)))?;
                let mut data = vec![0; n];
                io(f.read_exact(&mut data))?;
                if *index == r.next {
                    r.next += 1;
                    r.retries = 0;
                } else {
                    if r.retries >= MAX_RETRIES {
                        return Err(ErrorCode::RateLimited);
                    }
                    r.retries += 1;
                }
                save(&root, &r)?;
                (
                    Some(Packet::Data {
                        id: id.into(),
                        index: *index,
                        hash: peerpact_proto::chunk_hash(&data),
                        bytes_hex: hex::encode(data),
                    }),
                    false,
                )
            }
            Packet::Data {
                index,
                hash,
                bytes_hex,
                ..
            } => {
                let mut r = read(&root, id)?;
                if !r.matches(project, &peer) {
                    return Err(ErrorCode::ConsentRequired);
                }
                if r.incoming && r.state == State::Complete {
                    if bytes_hex.len() != r.offer.len(*index)? * 2 {
                        return Err(ErrorCode::HashMismatch);
                    }
                    let mut f = io(File::open(node.blobs.path_for(&r.offer.hash)))?;
                    io(f.seek(SeekFrom::Start(*index as u64 * CHUNK as u64)))?;
                    let mut data = vec![0; r.offer.len(*index)?];
                    io(f.read_exact(&mut data))?;
                    if hex::encode(&data) != *bytes_hex
                        || peerpact_proto::chunk_hash(&data) != *hash
                    {
                        return Err(ErrorCode::HashMismatch);
                    }
                    return Ok((None, false));
                }
                if !r.incoming || r.state != State::Receiving {
                    return Err(ErrorCode::ConsentRequired);
                }
                if *index < r.next {
                    if bytes_hex.len() != r.offer.len(*index)? * 2 {
                        return Err(ErrorCode::HashMismatch);
                    }
                    let mut f = io(File::open(partial(&root, id)))?;
                    io(f.seek(SeekFrom::Start(*index as u64 * CHUNK as u64)))?;
                    let mut data = vec![0; r.offer.len(*index)?];
                    io(f.read_exact(&mut data))?;
                    if hex::encode(&data) != *bytes_hex
                        || peerpact_proto::chunk_hash(&data) != *hash
                    {
                        return Err(ErrorCode::HashMismatch);
                    }
                    return Ok((None, false));
                }
                if r.requested != Some(*index)
                    || *index != r.next
                    || bytes_hex.len() != r.offer.len(*index)? * 2
                {
                    return Err(ErrorCode::HashMismatch);
                }
                let data = hex::decode(bytes_hex).map_err(|_| ErrorCode::HashMismatch)?;
                if peerpact_proto::chunk_hash(&data) != *hash {
                    return Err(ErrorCode::HashMismatch);
                }
                let mut f = io(OpenOptions::new().write(true).open(partial(&root, id)))?;
                let offset = *index as u64 * CHUNK as u64;
                let end = offset + data.len() as u64;
                io(f.seek(SeekFrom::Start(offset)))?;
                io(f.write_all(&data))?;
                if io(f.metadata())?.len() != end {
                    io(f.set_len(end))?;
                }
                io(f.sync_all())?;
                drop(f);
                r.next += 1;
                r.recovery_epoch = None;
                r.requested = None;
                r.retries = 0;
                if r.next == r.offer.total() {
                    save(&root, &r)?;
                    finish(node, &root, &mut r)?;
                    (Some(Packet::Complete { id: id.into() }), true)
                } else if r.auto {
                    let p = schedule_pull(&mut r)?;
                    save(&root, &r)?;
                    let compact_due =
                        p.is_none() || (r.next as usize).is_multiple_of(PULL_COMPACT_RETAIN_RECENT);
                    (p, compact_due)
                } else {
                    save(&root, &r)?;
                    (None, false)
                }
            }
            Packet::Complete { .. } => {
                let mut r = read(&root, id)?;
                if !r.matches(project, &peer) {
                    return Err(ErrorCode::ConsentRequired);
                }
                if !r.incoming && r.state == State::Sending {
                    if r.next != r.offer.total() {
                        return Err(ErrorCode::ConsentRequired);
                    }
                    r.state = State::Complete;
                    save(&root, &r)?;
                    let _cleanup = fs::remove_file(partial(&root, id));
                }
                (None, true)
            }
            Packet::Cancel { .. } => {
                let mut r = read(&root, id)?;
                if !r.matches(project, &peer) {
                    return Err(ErrorCode::ConsentRequired);
                }
                if matches!(r.state, State::Sending | State::Receiving | State::Offered) {
                    r.state = State::Cancelled;
                    r.requested = None;
                    save(&root, &r)?;
                    let _ignored = fs::remove_file(partial(&root, id));
                }
                (None, true)
            }
        };
        Ok(response)
    })
    .await
    .map_err(|_| ErrorCode::HashMismatch)??;
    let (out, needs_reconcile) = out;
    if needs_reconcile {
        mark_due(node);
    } else {
        schedule_due(node, now().saturating_add(REQUEST_RETRY_MS));
    }
    let _ui = node.notify_ui(
        project,
        "artifacts",
        "transfer_changed",
        Some(id.to_owned()),
        false,
        None,
    );
    if let Some(p) = out {
        record_completion(node, project, &p).await?;
        // A receiver chooses the next request; avoid bursts that can exceed the
        // independently bounded authenticated data lane when both active files share peer.
        if matches!(p, Packet::Pull { .. }) {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let body = frame(project, p.clone());
        let fp = peer.fingerprint.to_hex();
        let queued = if let Some(g) = enqueue_guard {
            node.enqueue_frame_to_locked(g, project, &fp, &body)
                .await
                .map(|_| ())
        } else {
            node.enqueue_frame_to(project, &fp, &body).await.map(|_| ())
        };
        if let Err(err) = queued {
            mark_due(node);
            return Err(err);
        }
        note_receipt_queued(node, project, &p);
    }
    Ok(InboundOutcome::ignored("artifact state updated"))
}

/// Rate-classify only exact, current, consented file packets. Unsolicited
/// packets, offers/cancels, and agent messages still use the ordinary limiter.
/// Inbound processing rechecks the same pin and transfer record before I/O.
pub(crate) async fn admit_bulk(
    node: &Node,
    project: &str,
    packet: &Packet,
    auth: Option<&crate::direct_wake::AuthenticatedBoard>,
) -> Result<bool> {
    let Some(auth) = auth else { return Ok(false) };
    let Ok(peer) = pin(node, project, &auth.identity.fingerprint.to_hex()) else {
        return Ok(false);
    };
    if auth.identity != peer
        || auth.project_id != project
        || !matches!(auth.role.as_str(), "owner" | "collaborator")
    {
        return Ok(false);
    }
    if !matches!(packet, Packet::Pull { .. } | Packet::Data { .. }) {
        return Ok(false);
    }
    node.artifact_lock
        .with_admission_window(ADMISSION_LOCK_WAIT, || {
            node.kill_switch.guard()?;
            if !pin(node, project, &auth.identity.fingerprint.to_hex())
                .is_ok_and(|current| current == peer)
            {
                return Ok(false);
            }
            let root = dir(node)?;
            let Ok(r) = read(&root, packet.id()) else {
                return Ok(false);
            };
            if !r.matches(project, &peer) {
                return Ok(false);
            }
            let authorized = match packet {
                Packet::Pull { index, .. } => {
                    !r.incoming
                        && r.state == State::Sending
                        && r.offer.len(*index).is_ok()
                        && (*index == r.next
                            || (index.saturating_add(1) == r.next && r.retries < MAX_RETRIES))
                }
                Packet::Data {
                    index, bytes_hex, ..
                } => {
                    r.incoming
                        && r.state == State::Receiving
                        && r.requested == Some(*index)
                        && r.next == *index
                        && r.offer.len(*index).is_ok_and(|n| bytes_hex.len() == n * 2)
                }
                _ => false,
            };
            if !authorized {
                return Ok(false);
            }
            node.artifact_bulk
                .lock()
                .map_err(|_| ErrorCode::RateLimited)?
                .admit(&peer.signing_key, now())?;
            Ok(true)
        })
        .await
}

fn mark_due(node: &Node) {
    node.artifact_due_ms
        .store(0, std::sync::atomic::Ordering::Release);
}
fn schedule_due(node: &Node, at_ms: i64) {
    let _prior = node
        .artifact_due_ms
        .fetch_min(at_ms, std::sync::atomic::Ordering::AcqRel);
}
pub(crate) fn maintenance_due(node: &Node) -> bool {
    node.artifact_due_ms
        .load(std::sync::atomic::Ordering::Acquire)
        <= now()
}

/// Called by the already-existing daemon outbox tick, not by an AI loop.
/// Only locally accepted auto transfers can enqueue one outstanding pull.
/// A failed route leaves the same durable request pending, retries bounded.
pub(crate) async fn reconcile(node: &Node) {
    if node.kill_switch.guard().is_err() || !maintenance_due(node) {
        return;
    }
    let Ok(root) = dir(node) else { return };
    node.artifact_due_ms
        .store(i64::MAX, std::sync::atomic::Ordering::Release);
    if let Err(err) = node
        .store
        .compact_acked_artifact_pulls(PULL_COMPACT_RETAIN_RECENT, PULL_COMPACT_MAX_PRUNE)
        .await
    {
        tracing::warn!(error = %err, "artifact pull outbox compaction failed");
    }
    let candidates = {
        let Ok(_guard) = node.artifact_lock.try_lock() else {
            mark_due(node);
            return;
        };
        let Ok(all) = records(&root) else {
            mark_due(node);
            return;
        };
        all.into_iter()
            .filter(|r| {
                matches!(r.state, State::Sending | State::Receiving)
                    || (r.incoming && r.state == State::Complete && !r.receipt_queued)
            })
            .collect::<Vec<_>>()
    };
    let next_due = candidates
        .iter()
        .map(|r| {
            if r.incoming && r.state == State::Complete && !r.receipt_queued {
                now() + 1000
            } else if r.auto && r.state == State::Receiving && r.retries < MAX_RETRIES {
                if r.recovery_epoch.is_some() || r.requested.is_none() {
                    now() + 1000
                } else {
                    r.request_at
                        .saturating_add(REQUEST_RETRY_MS)
                        .max(now() + 1000)
                }
            } else {
                r.expires.min(now() + 60_000)
            }
        })
        .min()
        .unwrap_or(i64::MAX);
    let _prior = node
        .artifact_due_ms
        .fetch_min(next_due, std::sync::atomic::Ordering::AcqRel);
    for r in candidates {
        let fp = r.peer.fingerprint.to_hex();
        if !pin(node, &r.project, &fp).is_ok_and(|p| r.matches(&r.project, &p)) {
            if let Ok(_guard) = node.artifact_lock.try_lock() {
                if let Ok(mut current) = read(&root, &r.offer.id) {
                    if matches!(current.state, State::Sending | State::Receiving) {
                        current.state = State::Cancelled;
                        current.auto = false;
                        if save(&root, &current).is_ok() {
                            let _cleanup = fs::remove_file(partial(&root, &r.offer.id));
                        }
                    }
                }
            }
            continue;
        }
        if r.incoming && r.state == State::Complete && !r.receipt_queued {
            let packet = Packet::Complete {
                id: r.offer.id.clone(),
            };
            if record_completion(node, &r.project, &packet).await.is_ok()
                && node
                    .enqueue_graph_frame_to(&r.project, &r.peer, &frame(&r.project, packet.clone()))
                    .await
                    .unwrap_or(false)
            {
                note_receipt_queued(node, &r.project, &packet);
            }
            continue;
        }
        if !r.auto || r.state != State::Receiving {
            continue;
        }

        // Do not accumulate redundant durable requests while earlier delivery is pending.
        let pending = sqlx::query_scalar::<_, i64>(
            "SELECT 1 FROM outbox WHERE acked_at IS NULL AND project_id=? AND peer_fp=? LIMIT 1",
        )
        .bind(&r.project)
        .bind(&fp)
        .fetch_optional(node.store.pool())
        .await;
        let mismatch_rekey_only = if pending.is_ok_and(|row| row.is_none()) {
            false
        } else if node
            .outbox_blocked_by_hash_mismatch_without_hello(&r.project, &fp)
            .await
        {
            true
        } else {
            continue;
        };
        enum RecoveryWork {
            Packet(PublicIdentity, String, Packet),
            Rekey(PublicIdentity, String),
        }
        let work = {
            let Ok(_guard) = node.artifact_lock.try_lock() else {
                mark_due(node);
                continue;
            };
            let Ok(mut curr) = read(&root, &r.offer.id) else {
                continue;
            };
            if !curr.auto || curr.state != State::Receiving || !curr.matches(&r.project, &r.peer) {
                continue;
            }
            let epoch = node.artifact_session_epoch(&curr.project, &curr.peer);
            if let Some(old) = curr.recovery_epoch {
                if epoch.is_some_and(|new| new != old) {
                    if mismatch_rekey_only {
                        None
                    } else {
                        curr.recovery_epoch = None;
                        curr.requested = None;
                        let packet = schedule_pull(&mut curr).ok().flatten();
                        if save(&root, &curr).is_err() {
                            continue;
                        }
                        packet.map(|p| RecoveryWork::Packet(curr.peer, curr.project, p))
                    }
                } else if now().saturating_sub(curr.request_at) >= REQUEST_RETRY_MS
                    && curr.retries < MAX_RETRIES
                {
                    curr.request_at = now();
                    curr.retries += 1;
                    if save(&root, &curr).is_err() {
                        continue;
                    }
                    Some(RecoveryWork::Rekey(curr.peer, curr.project))
                } else {
                    None
                }
            } else if curr.requested.is_some()
                && now().saturating_sub(curr.request_at) >= REQUEST_RETRY_MS
                && curr.retries < MAX_RETRIES
            {
                // An acknowledged-but-lost sealed request may leave an AEAD gap;
                // never jump ordinary data counters. Recover via signed Hello.
                let Some(current_epoch) = epoch else { continue };
                curr.recovery_epoch = Some(current_epoch);
                curr.request_at = now();
                curr.retries += 1;
                if save(&root, &curr).is_err() {
                    continue;
                }
                Some(RecoveryWork::Rekey(curr.peer, curr.project))
            } else if mismatch_rekey_only {
                None
            } else {
                let packet = if curr.next == curr.offer.total() {
                    if finish(node, &root, &mut curr).is_ok() {
                        Some(Packet::Complete {
                            id: curr.offer.id.clone(),
                        })
                    } else {
                        None
                    }
                } else {
                    schedule_pull(&mut curr).ok().flatten()
                };
                if packet.is_some() && save(&root, &curr).is_err() {
                    continue;
                }
                packet.map(|p| RecoveryWork::Packet(curr.peer, curr.project, p))
            }
        };
        match work {
            Some(RecoveryWork::Packet(peer, project, packet)) => {
                if record_completion(node, &project, &packet).await.is_ok()
                    && node
                        .enqueue_graph_frame_to(&project, &peer, &frame(&project, packet.clone()))
                        .await
                        .unwrap_or(false)
                {
                    note_receipt_queued(node, &project, &packet);
                }
            }
            Some(RecoveryWork::Rekey(peer, project)) => {
                let _queued = node.queue_artifact_rekey(&project, &peer).await;
            }
            None => {}
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn contended_artifact_admission_wakes_on_release() {
        use std::{future::Future, task::Poll, time::Duration};
        let gate = ArtifactGate::default();
        let guard = gate.lock().unwrap();
        let waiter = gate.with_admission_window(Duration::from_secs(5), || Ok(7u8));
        tokio::pin!(waiter);
        // Poll exactly once with the mutex held to prove admission waits
        // instead of returning RateLimited. Dropping the guard then emits
        // the release notification that registration must not miss.
        let pending = std::future::poll_fn(|cx| {
            Poll::Ready(matches!(waiter.as_mut().poll(cx), Poll::Pending))
        })
        .await;
        assert!(pending);
        drop(guard);
        assert_eq!(waiter.await, Ok(7));
    }

    #[tokio::test]
    async fn contended_artifact_admission_times_out_without_running_callback() {
        let gate = ArtifactGate::default();
        let guard = gate.lock().unwrap();
        let mut ran = false;
        let start = tokio::time::Instant::now();
        let res = gate
            .with_admission_window(ADMISSION_LOCK_WAIT, || {
                ran = true;
                Ok(())
            })
            .await;
        assert_eq!(ADMISSION_LOCK_WAIT, std::time::Duration::from_millis(100));
        assert!(start.elapsed() >= ADMISSION_LOCK_WAIT);
        assert_eq!(res, Err(ErrorCode::RateLimited));
        assert!(!ran);
        drop(guard);
        assert_eq!(
            gate.with_admission_window(ADMISSION_LOCK_WAIT, || Ok(()))
                .await,
            Ok(())
        );
    }

    #[tokio::test]
    async fn poisoned_artifact_admission_is_still_rejected() {
        use std::time::Duration;
        let gate = ArtifactGate::default();
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = gate.lock().unwrap();
            panic!("synthetic poison");
        }));
        assert!(caught.is_err());
        let mut ran = false;
        let res = gate
            .with_admission_window(Duration::from_millis(20), || {
                ran = true;
                Ok(())
            })
            .await;
        assert_eq!(res, Err(ErrorCode::RateLimited));
        assert!(!ran);
        assert!(gate.try_lock().is_err());
    }

    #[test]
    fn independent_bulk_bytes_are_bounded_per_peer_and_node() {
        let mut budget = BulkBudget::default();
        for _ in 0..PEER_BYTES_PER_SECOND / CHUNK as u64 {
            assert!(budget.admit("peer-a", 1000).is_ok());
        }
        assert_eq!(budget.admit("peer-a", 1000), Err(ErrorCode::RateLimited));
        for _ in 0..PEER_BYTES_PER_SECOND / CHUNK as u64 {
            assert!(budget.admit("peer-b", 1000).is_ok());
        }
        assert_eq!(budget.admit("peer-c", 1000), Err(ErrorCode::RateLimited));
        assert!(budget.admit("peer-a", 2000).is_ok());
        let ordinary = crate::RateLimiter::new();
        for _ in 0..30 {
            assert!(ordinary.admit("peer-a", "project", 2000).is_ok());
        }
        assert!(ordinary.admit("peer-a", "project", 2000).is_err());
    }
    #[test]
    fn transfer_size_path_and_chunk_bounds() {
        let mut offer = Offer {
            id: "ab".repeat(16),
            hash: "cd".repeat(32),
            size: MAX_FILE,
            name: "safe.bin".into(),
        };
        assert!(offer.validate().is_ok());
        assert_eq!(offer.total(), 32768);
        assert_eq!(offer.len(32767), Ok(CHUNK));
        assert!(offer.len(32768).is_err());
        offer.size += 1;
        assert!(offer.validate().is_err());
        offer.size = 0;
        assert_eq!(offer.total(), 1);
        assert_eq!(offer.len(0), Ok(0));
        offer.name = "../escape.bin".into();
        assert!(offer.validate().is_err());
        offer.name = ".git/config".into();
        assert!(offer.validate().is_err());
        offer.name = ".env".into();
        assert!(offer.validate().is_err());
    }

    #[tokio::test]
    async fn reconcile_compacts_acked_artifact_pulls_when_due() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            peerpact_store::Store::open_with_additive_migrations(&dir.path().join("replica.db"))
                .await
                .unwrap();
        let node = Node::new(
            store,
            crate::Ports::default(),
            "local",
            None,
            dir.path().join("blobs"),
        )
        .unwrap();

        let total_acked = PULL_COMPACT_RETAIN_RECENT as u32 + 5;
        for idx in 0..total_acked {
            let msg_id = format!("pull-ack-{idx:03}");
            node.store
                .enqueue_artifact_pull_to(&msg_id, "proj", "peer1", b"pull-bytes", "xfer-1", idx)
                .await
                .unwrap();
            node.store.ack(&msg_id).await.unwrap();
        }
        node.store
            .enqueue_artifact_pull_to(
                "pull-pending",
                "proj",
                "peer1",
                b"pending-bytes",
                "xfer-1",
                total_acked,
            )
            .await
            .unwrap();

        mark_due(&node);
        reconcile(&node).await;

        assert_eq!(node.store.pending_count().await.unwrap(), 1);
        assert!(node
            .store
            .outbox_frame("pull-pending")
            .await
            .unwrap()
            .is_some());
        let receipt_raw = node
            .store
            .get_local("artifact.pull.compaction_receipt")
            .await
            .unwrap()
            .unwrap();
        let receipt: Value = serde_json::from_str(&receipt_raw).unwrap();
        assert_eq!(receipt["total_pruned"], 5);
    }

    #[tokio::test]
    async fn schedule_due_never_delays_earlier_maintenance() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            peerpact_store::Store::open_with_additive_migrations(&dir.path().join("replica.db"))
                .await
                .unwrap();
        let node = Node::new(
            store,
            crate::Ports::default(),
            "local",
            None,
            dir.path().join("blobs"),
        )
        .unwrap();
        node.artifact_due_ms
            .store(i64::MAX, std::sync::atomic::Ordering::Release);
        schedule_due(&node, 5_000);
        assert_eq!(
            node.artifact_due_ms
                .load(std::sync::atomic::Ordering::Acquire),
            5_000
        );
        schedule_due(&node, 15_000);
        assert_eq!(
            node.artifact_due_ms
                .load(std::sync::atomic::Ordering::Acquire),
            5_000
        );
        mark_due(&node);
        schedule_due(&node, 15_000);
        assert_eq!(
            node.artifact_due_ms
                .load(std::sync::atomic::Ordering::Acquire),
            0
        );
    }

    #[tokio::test]
    async fn record_completion_waits_for_brief_artifact_lock_hold() {
        use std::{future::Future, task::Poll};
        let dir_tmp = tempfile::tempdir().unwrap();
        let store = peerpact_store::Store::open_with_additive_migrations(
            &dir_tmp.path().join("replica.db"),
        )
        .await
        .unwrap();
        let node = Node::new(
            store,
            crate::Ports::default(),
            "local",
            None,
            dir_tmp.path().join("blobs"),
        )
        .unwrap();
        let root = dir(&node).unwrap();
        let id = "ab".repeat(16);
        let hash = "cd".repeat(32);
        let peer = peerpact_crypto::Identity::generate().public();
        save(
            &root,
            &Record {
                offer: Offer {
                    id: id.clone(),
                    hash: hash.clone(),
                    size: 123,
                    name: "done.bin".into(),
                },
                project: "proj".into(),
                peer,
                incoming: true,
                auto: true,
                state: State::Complete,
                next: 1,
                requested: None,
                request_at: 0,
                retries: 0,
                recovery_epoch: None,
                receipt_queued: false,
                expires: now() + LIFE_MS,
            },
        )
        .unwrap();
        let guard = node.artifact_lock.lock().unwrap();
        let packet = Packet::Complete { id };
        let waiter = record_completion(&node, "proj", &packet);
        tokio::pin!(waiter);
        let pending = std::future::poll_fn(|cx| {
            Poll::Ready(matches!(waiter.as_mut().poll(cx), Poll::Pending))
        })
        .await;
        assert!(
            pending,
            "record_completion must wait for brief artifact_lock hold instead of returning RateLimited"
        );
        drop(guard);
        assert_eq!(waiter.await, Ok(()));
        let complete: i64 =
            sqlx::query_scalar("SELECT complete FROM artifact_blobs WHERE hash = ?")
                .bind(&hash)
                .fetch_one(node.store.pool())
                .await
                .unwrap();
        assert_eq!(complete, 1);
    }
}
