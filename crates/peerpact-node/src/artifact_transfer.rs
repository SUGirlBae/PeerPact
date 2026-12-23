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
    state: State,
    next: u32,
    requested: Option<u32>,
    #[serde(default)]
    request_at: i64,
    #[serde(default)]
    retries: u8,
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
        if r.expires < now()
            && matches!(r.state, State::Offered | State::Receiving | State::Sending)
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
fn path(root: &Path, rel: &str) -> Result<PathBuf> {
    if rel.len() > 1024 {
        return Err(ErrorCode::ConsentRequired);
    }
    let dst = peerpact_sync::validate_rel_path(&root, rel).map_err(|e| e.code)?;
    let normalized = dst.strip_prefix(&root).map_err(|_| ErrorCode::PathEscape)?;
    let config = peerpact_sync::load_config(&root).unwrap_or_default();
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
        overlap = overlap[overlap.len() - keep..].to_vec();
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
fn status(r: &Record) -> Value {
    json!({"id":r.offer.id,"hash":r.offer.hash,"size_bytes":r.offer.size,"name":r.offer.name,"state":r.state,"received_chunks":r.next,"total_chunks":r.offer.total(),"requested":r.requested})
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
    if !blob.exists() {
        match fs::hard_link(&p, &blob) {
            Ok(()) => {}
            Err(_) if blob.exists() => {}
            Err(_) => return Err(ErrorCode::HashMismatch),
        }
    }
    if hash_file(&blob)? != (r.offer.hash.clone(), r.offer.size) {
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
        io(fs::hard_link(&tmp, &dst))
    })();
    let _ignored = fs::remove_file(tmp);
    result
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
    // State changes are synchronous and bounded; never hold this lock while network I/O runs.
    let (r, outbound) = {
        let _guard = node
            .artifact_lock
            .lock()
            .map_err(|_| ErrorCode::RateLimited)?;
        if action == "list" {
            return Ok(
                json!({"transfers":records(&root)?.iter().filter(|r|r.project==project).map(status).collect::<Vec<_>>() }),
            );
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
            let src = path(&scope.as_ref().ok_or(ErrorCode::ConsentRequired)?.root, rel)?;
            let id = hex::encode(crate::manual_auth::generate_epoch_salt());
            let p = partial(&root, &id);
            let (hash, size) = match snapshot(&src, &p) {
                Ok(v) => v,
                Err(e) => {
                    let _ignored = fs::remove_file(p);
                    return Err(e);
                }
            };
            let offer = Offer {
                id,
                hash,
                size,
                name: rel.into(),
            };
            offer.validate()?;
            let r = Record {
                offer: offer.clone(),
                project: project.into(),
                peer,
                incoming: false,
                state: State::Sending,
                next: 0,
                requested: None,
                request_at: 0,
                retries: 0,
                expires: now() + LIFE_MS,
            };
            if let Err(e) = save(&root, &r) {
                let _ignored = fs::remove_file(p);
                return Err(e);
            }
            (r, Some(Packet::Offer { offer }))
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
                return Ok(status(&r));
            }
            let live_pin = pin(node, project, &r.peer.fingerprint.to_hex())
                .is_ok_and(|p| r.matches(project, &p));
            if !live_pin && action != "cancel" {
                return Err(ErrorCode::ConsentRequired);
            }
            let packet = match action {
                "accept" if r.state == State::Offered => {
                    if records(&root)?
                        .iter()
                        .filter(|x| matches!(x.state, State::Sending | State::Receiving))
                        .count()
                        >= MAX_ACTIVE
                    {
                        return Err(ErrorCode::RateLimited);
                    }
                    let p = partial(&root, id);
                    io(OpenOptions::new().write(true).create_new(true).open(p))?;
                    r.state = State::Receiving;
                    save(&root, &r)?;
                    None
                }
                "pull" if r.state == State::Receiving => {
                    if r.next == r.offer.total() {
                        finish(node, &root, &mut r)?;
                        Some(Packet::Complete { id: id.into() })
                    } else {
                        if r.requested.is_some()
                            && (now().saturating_sub(r.request_at) < 15_000 || r.retries >= 5)
                        {
                            return Err(ErrorCode::RateLimited);
                        }
                        r.requested = Some(r.next);
                        r.request_at = now();
                        r.retries += 1;
                        save(&root, &r)?;
                        Some(Packet::Pull {
                            id: id.into(),
                            index: r.next,
                        })
                    }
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
                        &scope.as_ref().ok_or(ErrorCode::ConsentRequired)?.root,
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
            (r, packet)
        }
    };
    if let Some(packet) = outbound {
        if !node
            .enqueue_graph_frame_to(project, &r.peer, &frame(project, packet))
            .await?
        {
            return Err(ErrorCode::NotPaired);
        }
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
    let out = {
        let _guard = node
            .artifact_lock
            .lock()
            .map_err(|_| ErrorCode::RateLimited)?;
        match packet {
            Packet::Offer { offer } => {
                offer.validate()?;
                if record_path(&root, id)?.exists() {
                    let r = read(&root, id)?;
                    if r.offer != *offer || !r.matches(project, &peer) {
                        return Err(ErrorCode::ConsentRequired);
                    }
                    None
                } else {
                    capacity(&root, false)?;
                    save(
                        &root,
                        &Record {
                            offer: offer.clone(),
                            project: project.into(),
                            peer: peer.clone(),
                            incoming: true,
                            state: State::Offered,
                            next: 0,
                            requested: None,
                            request_at: 0,
                            retries: 0,
                            expires: now() + LIFE_MS,
                        },
                    )?;
                    None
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
                    save(&root, &r)?;
                }
                Some(Packet::Data {
                    id: id.into(),
                    index: *index,
                    hash: peerpact_proto::chunk_hash(&data),
                    bytes_hex: hex::encode(data),
                })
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
                    return Ok(InboundOutcome::ignored("artifact already complete"));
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
                    return Ok(InboundOutcome::ignored("artifact chunk already committed"));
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
                io(f.seek(SeekFrom::Start(offset)))?;
                io(f.write_all(&data))?;
                io(f.set_len(offset + data.len() as u64))?;
                io(f.sync_all())?;
                drop(f);
                r.next += 1;
                r.requested = None;
                r.retries = 0;
                save(&root, &r)?;
                if r.next == r.offer.total() {
                    finish(node, &root, &mut r)?;
                    Some(Packet::Complete { id: id.into() })
                } else {
                    None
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
                None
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
                None
            }
        }
    };
    if let Some(p) = out {
        let body = frame(project, p);
        let fp = peer.fingerprint.to_hex();
        if let Some(g) = enqueue_guard {
            node.enqueue_frame_to_locked(g, project, &fp, &body).await?;
        } else {
            node.enqueue_frame_to(project, &fp, &body).await?;
        }
    }
    Ok(InboundOutcome::ignored("artifact state updated"))
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
