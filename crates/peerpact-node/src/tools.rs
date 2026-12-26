//! Tool behaviour: the 51 handlers, plus the node state they share.
//!
//! Every handler here follows the same shape: validate arguments, take the guards
//! in a fixed order (kill switch, then rate limit, then wall-clock, then subject),
//! touch the store, and return either `{ok, data}` or `{ok:false, error}`.
//!
//! The ordering of guards is not arbitrary. The kill switch is first so that a
//! test (and an operator) can prove no store write happens while it is engaged.
//! The rate limit is second because a refused send must not consume a sequence
//! number, and time is third because a tool that needs the clock should not read
//! it before it knows it is allowed to act.

mod relay_pairing;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use peerpact_crypto::session::{
    direction_for_pair, InitiatorHandshake, ResponderHandshake, Session, SessionSnapshot,
};
use peerpact_crypto::{Fingerprint, Identity, PairCode, PublicIdentity};
use peerpact_proto::{ErrorCode, TelemetryKind};
use peerpact_store::{AuditResult, NewMessage, Store, StoreError};
use peerpact_sync::env::{
    execute_bootstrap, host_os_arch, run_doctor, BootstrapOutcome, DoctorReport, OsCommandRunner,
    OsToolProbe, PendingPlan,
};
use peerpact_sync::{
    build_manifest_with_config, load_config, validate_rel_path, write_sidecar, PathPolicy,
    SyncConfig,
};
use peerpact_transport::{TransportKind, TransportState};
use serde_json::{json, Value};

use crate::blob::BlobStore;
use crate::egress_guard::{self, EgressMode};
use crate::events::{Event, EventQueue, UiEvent, UiEventStream};
use crate::git_collab::{
    self, GitBranchAction, GitBranchOpts, GitCommitOpts, GitDiffOpts, GitSyncMode, GitSyncOpts,
};
use crate::graph::{DeliveryEvidence, FlowEvent, FLOW_RING_CAPACITY};
use crate::killswitch::KillSwitch;
use crate::manual_auth::{self, AuthExportOptions, AuthFormat, AuthImportOptions};
use crate::mcp::{self, TOOLS};
use crate::ops_log::{NewOpsLogEntry, OpsLogError, OpsLogLevel, OpsLogger, OpsSubsystem};
use crate::peer::exchange;
use crate::peer::exchange::{GithubCheckWire, PairingProof, PairingRequest, PairingResponse};
use crate::peer::frame::{
    open_frame, seal_frame, BoardAttachment, BoardMarker, PeerFrame, SealedFrame, SessionState,
};
use crate::peer::github::{GithubContext, GithubEndpoints};
use crate::peer::pairing::{PairingSession, PairingSessions, PendingPairing};
use crate::peer::server::{DirectTcpSink, FrameSink};
use crate::peer::sync::{self, InboundOutcome};
use crate::rate_limit::{RateLimiter, MSG_PER_HOUR_PER_PROJECT, MSG_PER_MIN_PER_PEER};
use crate::workflow::{self, GoalCreateParams, SubtaskPlan, WorkflowRunParams};

tokio::task_local! {
    static HELD_INBOUND_PEER_LOCKS: std::cell::RefCell<HashSet<String>>;
}

/// Maximum inline blob size (64 KiB) supported by `peerpact_file_send` and `peerpact_sync_now`.
pub const INLINE_BLOB_LIMIT: usize = 64 * 1024;

/// Maximum number of attachments accepted on a single `peerpact_board_post`.
pub const MAX_BOARD_ATTACHMENTS: usize = 16;

const KEY_PAIR_HOST_SESSIONS: &str = "pair.host_sessions.v1";
const KEY_PAIR_HOST_REQUEST: &str = "pair.host_request.v1";
const KEY_PAIR_JOINER_RESPONSE: &str = "pair.joiner_response.v1";
const KEY_OUTBOX_REVOKED_PREFIX: &str = "outbox_revoked.";
const HELLO_RELAY_BACKOFF_MS: [i64; 4] = [5_000, 10_000, 20_000, 30_000];

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct PersistedHostSession {
    code: String,
    project_id: String,
    role: String,
    expires_at_ms: i64,
    attempts: u32,
    max_attempts: u32,
}

/// The node's bind addresses (spec §4.5, G5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ports {
    /// MCP and internal REST. Loopback only.
    pub mcp: u16,
    /// Peer transport.
    pub peer: u16,
    /// Health and metrics. Loopback only.
    pub metrics: u16,
}

impl Default for Ports {
    fn default() -> Self {
        Self {
            mcp: 8787,
            peer: 8788,
            metrics: 8790,
        }
    }
}

impl Ports {
    /// Read the ports from the environment, falling back to the spec defaults.
    #[must_use]
    pub fn from_env() -> Self {
        let read = |name: &str, default: u16| -> u16 {
            std::env::var(name)
                .ok()
                .and_then(|raw| raw.trim().parse::<u16>().ok())
                .filter(|port| *port != 0)
                .unwrap_or(default)
        };
        Self {
            mcp: read("PEERPACT_PORT_MCP", 8787),
            peer: read("PEERPACT_PORT_PEER", 8788),
            metrics: read("PEERPACT_PORT_METRICS", 8790),
        }
    }

    /// The loopback address the MCP surface must bind, never `0.0.0.0`.
    #[must_use]
    pub fn mcp_addr(&self) -> String {
        format!("127.0.0.1:{}", self.mcp)
    }

    /// The loopback address the metrics surface must bind.
    #[must_use]
    pub fn metrics_addr(&self) -> String {
        format!("127.0.0.1:{}", self.metrics)
    }

    /// The configured direct peer address. The historical default is all IPv4
    /// interfaces; explicit `PEERPACT_PEER_BIND` accepts a numeric IP only.
    /// Invalid configuration is never resolved through DNS.
    ///
    /// # Errors
    ///
    /// Returns InvalidInput for an invalid or non-UTF-8 bind value.
    pub fn peer_bind_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        parse_peer_bind_addr(std::env::var_os("PEERPACT_PEER_BIND").as_deref(), self.peer)
    }

    /// Display the configured direct peer endpoint, retaining the legacy string
    /// API. Invalid input is not a usable address; listeners use peer_bind_addr.
    #[must_use]
    pub fn peer_addr(&self) -> String {
        self.peer_bind_addr()
            .map(|addr| addr.to_string())
            .unwrap_or_else(|_| "invalid peer bind configuration".to_owned())
    }
}

fn parse_peer_bind_addr(
    value: Option<&std::ffi::OsStr>,
    port: u16,
) -> std::io::Result<std::net::SocketAddr> {
    let ip = match value {
        None => std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        Some(raw) => raw
            .to_str()
            .and_then(|s| s.parse::<std::net::IpAddr>().ok())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "PEERPACT_PEER_BIND must be a numeric IPv4 or IPv6 address",
                )
            })?,
    };
    Ok(std::net::SocketAddr::new(ip, port))
}

#[cfg(test)]
mod peer_bind_tests {
    use super::parse_peer_bind_addr;
    use std::ffi::OsStr;

    #[test]
    fn default_preserves_all_ipv4_interfaces() {
        assert_eq!(
            parse_peer_bind_addr(None, 8788)
                .map(|a| a.to_string())
                .ok()
                .as_deref(),
            Some("0.0.0.0:8788")
        );
    }

    #[test]
    fn explicit_loopback_ip_selects_only_that_interface() {
        assert_eq!(
            parse_peer_bind_addr(Some(OsStr::new("127.0.0.1")), 18788)
                .map(|a| a.to_string())
                .ok()
                .as_deref(),
            Some("127.0.0.1:18788")
        );
        assert_eq!(
            parse_peer_bind_addr(Some(OsStr::new("::1")), 18788)
                .map(|a| a.to_string())
                .ok()
                .as_deref(),
            Some("[::1]:18788")
        );
    }

    #[test]
    fn invalid_or_hostname_bind_is_rejected_not_resolved() {
        for raw in ["localhost", "", "127.0.0.1:8788", " 127.0.0.1", "invalid"] {
            assert_eq!(
                parse_peer_bind_addr(Some(OsStr::new(raw)), 8788)
                    .err()
                    .map(|err| err.kind()),
                Some(std::io::ErrorKind::InvalidInput)
            );
        }
    }
}

/// Maximum number of rotated previous sessions retained for in-flight fallback decryption.
const MAX_PREVIOUS_SESSIONS: usize = 3;

/// Maximum number of transient outbox recovery snapshots retained across session transitions.
const MAX_PENDING_RESEAL_SNAPSHOTS: usize = 16;

/// Grace window (ms) for older previous sessions once the primary session opens a frame.
const PREVIOUS_SESSION_GRACE_MS: i64 = 15_000;

fn same_session_keys(a: &SessionSnapshot, b: &SessionSnapshot) -> bool {
    a.send == b.send
        && a.initiator_to_responder == b.initiator_to_responder
        && a.responder_to_initiator == b.responder_to_initiator
}

pub(crate) fn push_unique_reseal_snapshot(dst: &mut Vec<SessionSnapshot>, snap: SessionSnapshot) {
    if !dst
        .iter()
        .any(|existing| same_session_keys(existing, &snap))
    {
        if dst.len() >= MAX_PENDING_RESEAL_SNAPSHOTS {
            let excess = dst.len() + 1 - MAX_PENDING_RESEAL_SNAPSHOTS;
            dst.drain(..excess);
        }
        dst.push(snap);
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct ResealOutcome {
    changed: bool,
    skipped_in_flight: bool,
    reordered_tail: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AtomicResealOutcome {
    ResealedSameEpoch,
    ResealedEpochShifted,
    EpochShiftedBeforeSeal,
    TransientError,
    Unchanged,
}

async fn preserve_channel_less_project_legacy_subs_tx(
    conn: &mut sqlx::SqliteConnection,
    project_id: &str,
    skip_channel: Option<&str>,
    raw_channel_pairs: &[(String, String)],
    db_known_projects: &[String],
    v2_keys: &[String],
) -> Result<(), StoreError> {
    use sqlx::Row;

    let pid_in_db = db_known_projects.iter().any(|p| p.trim() == project_id);
    let pid_has_channels = raw_channel_pairs
        .iter()
        .any(|(p, _)| p.trim() == project_id);
    if !pid_in_db || pid_has_channels {
        return Ok(());
    }

    let claimed_tails: HashSet<String> = v2_keys
        .iter()
        .filter_map(|k| crate::graph::parse_channel_sub_v2_key(k))
        .map(|(o, c)| format!("{o}.{c}"))
        .collect();

    let legacy_rows = sqlx::query("SELECT k, v FROM local_device WHERE k LIKE 'channel_sub.%'")
        .fetch_all(&mut *conn)
        .await?;
    for row in legacy_rows {
        let Ok(k) = row.try_get::<String, _>("k") else {
            continue;
        };
        let Ok(v) = row.try_get::<String, _>("v") else {
            continue;
        };
        let Some(tail) = k.strip_prefix("channel_sub.") else {
            continue;
        };
        if claimed_tails.contains(tail) {
            continue;
        }
        let aug_pairs = crate::graph::augment_channel_pairs_from_known_projects(
            raw_channel_pairs,
            db_known_projects,
            &[tail],
        );
        let Some((owner, ch)) = crate::graph::resolve_legacy_channel_sub_owner(
            tail,
            &aug_pairs,
            db_known_projects,
            false,
        ) else {
            continue;
        };
        if owner != project_id || skip_channel.is_some_and(|sc| sc == ch) {
            continue;
        }
        let has_other_candidate = aug_pairs.iter().any(|(p, c)| {
            let pt = p.trim();
            let ct = c.trim();
            !pt.is_empty()
                && !ct.is_empty()
                && format!("{pt}.{ct}") == tail
                && (pt != owner || ct != ch)
        }) || db_known_projects.iter().any(|p| {
            let pt = p.trim();
            !pt.is_empty()
                && pt != owner
                && tail
                    .strip_prefix(pt)
                    .and_then(|s| s.strip_prefix('.'))
                    .is_some_and(|rem| !rem.trim().is_empty())
        });
        if owner.contains('.') || has_other_candidate {
            let owner_v2 = crate::graph::format_channel_sub_v2_key(&owner, &ch);
            sqlx::query(
                "INSERT INTO local_device (k, v) VALUES (?, ?)
                 ON CONFLICT(k) DO NOTHING",
            )
            .bind(owner_v2)
            .bind(v)
            .execute(&mut *conn)
            .await?;
        }
    }
    Ok(())
}

/// Serializable snapshot of a rotated previous session for restart recovery.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct PersistedPreviousSnapshot {
    pub(crate) snapshot: SessionSnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) grace_until_ms: Option<i64>,
}

/// Serializable candidate fallback specification persisted for manual-auth
/// multi-export convergence and DB-wipe recovery.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct PersistedCandidateSpec {
    pub(crate) project_id: String,
    pub(crate) peer_salt_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) own_salt_hex: Option<String>,
    pub(crate) role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) unconfirm_prior_own_salt: Option<String>,
    #[serde(default)]
    pub(crate) retain_primary_on_promote: bool,
    #[serde(default)]
    pub(crate) send_counter: u64,
}

/// Snapshot of the pre-probe primary session persisted while probing speculative
/// manual-auth candidates so all-candidates-exhausted can roll back cleanly.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct PersistedProbeRollback {
    pub(crate) snapshot: SessionSnapshot,
    pub(crate) role: String,
    pub(crate) project_id: String,
}

/// Bounded candidate `salted_static` session kept apart from `previous_sessions`
/// until either inbound verification or outbound `Hello v2` probing promotes it.
#[derive(Debug)]
pub(crate) struct CandidateSession {
    pub(crate) session: Session,
    pub(crate) spec: PersistedCandidateSpec,
}

/// Metadata committed to `local_device` once a [`CandidateSession`] is confirmed.
#[derive(Debug, Clone)]
pub(crate) struct PromotedCandidateMeta {
    pub(crate) peer_fp: String,
    pub(crate) spec: PersistedCandidateSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CandidatePromoteOutcome {
    Promoted,
    AlreadyResolved,
    Exhausted { msg_id: String, epoch: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HelloMismatchAction {
    Superseded,
    EpochShifted,
    PromoteCandidate,
    RollbackSpeculative,
    RecordFailure,
}

#[derive(Debug)]
struct FlushOnceReport {
    sent: usize,
    retry_candidates: Vec<(String, String, String, u64)>,
    orphaned_hello_inits: Vec<(String, String, String)>,
    epoch_shifted: bool,
}

/// Live telemetry snapshot for one relay route, surfaced via `connection_report`.
#[derive(Debug, Clone)]
pub(crate) struct RelayTelemetryEntry {
    /// Project scope.
    pub project_id: String,
    /// Route label: `peer_relay`, `shared_relay`, or `local_ingress`.
    pub route: String,
    /// Peer fingerprint (`None` for shared/local relays).
    pub peer_fp: Option<String>,
    /// Transport mode: `ws`, `wss`, `http_drain`, `backoff`, `connecting`.
    pub mode: String,
    /// Number of WebSocket frames received on this relay.
    pub ws_frames: u64,
    /// Number of HTTP drain requests issued.
    pub drain_requests: u64,
    /// Number of consecutive failures.
    pub failures: u64,
}

/// Local aggregate relay delivery outcomes, counting attempts rather than
/// unique messages. The key is the configured subscription project, not the
/// unauthenticated relay-supplied envelope identifiers.
#[derive(Debug, Default, Clone, serde::Serialize)]
struct RelayInboundEvidence {
    project_id: String,
    recipient_board_persisted: u64,
    recipient_other_applied: u64,
    accepted_without_write: u64,
    permanent_rejected: u64,
    transient_deferred: u64,
    resolution_unknown: u64,
    // Closed ErrorCode vocabulary only; no relay-provided strings or payloads.
    sealed_error_codes: BTreeMap<&'static str, u64>,
    pairing_error_codes: BTreeMap<&'static str, u64>,
    // Header kinds are merely claimed until cryptographic open succeeds.
    claimed_sealed_error_codes_by_kind: BTreeMap<&'static str, BTreeMap<&'static str, u64>>,
}

/// Prune old telemetry entries, keeping at most one per `(project_id, route, peer_fp)`.
fn relay_telemetry_upsert(entries: &mut Vec<RelayTelemetryEntry>, entry: RelayTelemetryEntry) {
    if let Some(existing) = entries.iter_mut().find(|e| {
        e.project_id == entry.project_id && e.route == entry.route && e.peer_fp == entry.peer_fp
    }) {
        *existing = entry;
    } else {
        entries.push(entry);
        // Bound the ring buffer so long-running nodes don't grow without limit.
        if entries.len() > 256 {
            entries.drain(..entries.len() - 256);
        }
    }
}

/// Validate a manually configured relay URL (`http://` or `https://`, valid host,
/// no userinfo, no query, no fragment, no control characters; local/LAN allowed).
fn validate_manual_relay_url(raw: &str) -> Result<String, ErrorCode> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(ErrorCode::ConsentRequired);
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|_| ErrorCode::ConsentRequired)?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(ErrorCode::ConsentRequired);
    }
    let authority = trimmed
        .split("://")
        .nth(1)
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .unwrap_or("");
    if !parsed.username().is_empty() || parsed.password().is_some() || authority.contains('@') {
        return Err(ErrorCode::ConsentRequired);
    }
    if parsed.query().is_some()
        || trimmed.contains('?')
        || parsed.fragment().is_some()
        || trimmed.contains('#')
    {
        return Err(ErrorCode::ConsentRequired);
    }
    Ok(crate::peer::server::normalise_relay_url(trimmed))
}

fn verified_peer_signing_key(peer: &PublicIdentity) -> Result<[u8; 32], ErrorCode> {
    let signing: [u8; 32] = hex::decode(&peer.signing_key)
        .map_err(|_| ErrorCode::HashMismatch)?
        .try_into()
        .map_err(|_| ErrorCode::HashMismatch)?;
    if peerpact_crypto::fingerprint_of(&signing) != peer.fingerprint {
        return Err(ErrorCode::HashMismatch);
    }
    Ok(signing)
}

fn role_for_single_scope(
    rows: &[(String, String, Vec<u8>, String)],
    project: &str,
    signing: &[u8; 32],
) -> Result<Option<String>, ErrorCode> {
    if rows.is_empty() {
        return Ok(None);
    }
    let [(stored_project, role, pubkey, trust)] = rows else {
        return Err(ErrorCode::ConsentRequired);
    };
    if stored_project != project || pubkey.as_slice() != signing.as_slice() {
        return Err(ErrorCode::ConsentRequired);
    }
    if trust == "revoked" {
        return Err(ErrorCode::PeerRevoked);
    }
    PeerRole::parse(role)?;
    Ok(Some(role.clone()))
}

/// Non-blocking snapshot of a peer's live in-memory session status.
#[derive(Debug, Clone)]
pub(crate) struct LiveSessionStatus {
    pub(crate) identity: PublicIdentity,
    pub(crate) project_id: String,
    pub(crate) revoked: bool,
    pub(crate) has_session: bool,
    pub(crate) send_counter: u64,
    pub(crate) recv_counter: u64,
    pub(crate) has_previous: bool,
}

/// Rotated outgoing session kept briefly for authentic frames sealed before key switch.
#[derive(Debug)]
struct PreviousSession {
    session: Session,
    grace_until_ms: Option<i64>,
    prev_id: u64,
    prev_hello_ignored: bool,
}

/// In-flight `Hello v2` initiator state linked to a shared completion waiter.
#[derive(Debug)]
struct PendingHelloEntry {
    handshake: InitiatorHandshake,
    session_epoch: u64,
    msg_id: String,
    waiter_id: u64,
    probe_key: Option<(String, Option<String>)>,
    cached_probe_bytes: Option<Vec<u8>>,
}

/// What one peer session holds: the cipher, the pin, and the role.
///
/// A node keeps at most one primary session per peer plus a bounded fallback
/// history for in-flight frames sealed prior to a key rotation. [`Session`] is
/// not `Clone` and its counters are strictly increasing per direction, so it
/// lives behind the same lock as the pin and is borrowed for the duration of one
/// seal or one open — never across an await, which is why the sealing helpers are
/// synchronous.
#[derive(Debug)]
struct PeerSession {
    /// The pinned identity of the peer.
    identity: PublicIdentity,
    /// The role the host granted.
    role: String,
    /// The project this session belongs to.
    project_id: String,
    /// The cipher, or `None` while the peer is revoked.
    session: Option<Session>,
    /// Bounded rotated previous sessions for fallback decryption before transition converges.
    previous_sessions: Vec<PreviousSession>,
    /// Bounded unconfirmed manual-auth candidate sessions for fallback probing.
    candidate_sessions: Vec<CandidateSession>,
    /// Monotonic epoch incremented on each rotation, install, revoke, or promotion.
    session_epoch: u64,
    /// Spec of the speculative candidate currently in `session`, awaiting peer confirmation.
    unconfirmed_candidate_spec: Option<PersistedCandidateSpec>,
    /// Pre-probe primary session snapshot for rollback if all speculative candidates fail.
    probe_rollback: Option<PersistedProbeRollback>,
    /// Whether the current primary session was established as initiator via `handle_hello_v2_reply`.
    rotated_by_reply: bool,
    /// Transient old-session snapshots queued on confirmed transition for non-`Hello` re-sealing.
    pending_outbox_reseal_snapshots: Vec<SessionSnapshot>,
    /// Whether a revoked session was replaced and `outbox_revoked` rows must be purged.
    pending_outbox_purge_revoked: bool,
    /// Where the session is in its lifecycle.
    state: SessionState,
}

#[derive(Debug)]
struct InboundSessionRollback {
    identity: PublicIdentity,
    role: String,
    project_id: String,
    session: Option<SessionSnapshot>,
    previous_sessions: Vec<(SessionSnapshot, Option<i64>, u64, bool)>,
    candidate_sessions: Vec<(SessionSnapshot, PersistedCandidateSpec)>,
    session_epoch: u64,
    unconfirmed_candidate_spec: Option<PersistedCandidateSpec>,
    probe_rollback: Option<PersistedProbeRollback>,
    rotated_by_reply: bool,
    pending_outbox_reseal_snapshots: Vec<SessionSnapshot>,
    pending_outbox_purge_revoked: bool,
    state: SessionState,
}

impl InboundSessionRollback {
    fn capture(session: &PeerSession) -> Self {
        Self {
            identity: session.identity.clone(),
            role: session.role.clone(),
            project_id: session.project_id.clone(),
            session: session.session.as_ref().map(Session::snapshot),
            previous_sessions: session
                .previous_sessions
                .iter()
                .map(|previous| {
                    (
                        previous.session.snapshot(),
                        previous.grace_until_ms,
                        previous.prev_id,
                        previous.prev_hello_ignored,
                    )
                })
                .collect(),
            candidate_sessions: session
                .candidate_sessions
                .iter()
                .map(|candidate| (candidate.session.snapshot(), candidate.spec.clone()))
                .collect(),
            session_epoch: session.session_epoch,
            unconfirmed_candidate_spec: session.unconfirmed_candidate_spec.clone(),
            probe_rollback: session.probe_rollback.clone(),
            rotated_by_reply: session.rotated_by_reply,
            pending_outbox_reseal_snapshots: session.pending_outbox_reseal_snapshots.clone(),
            pending_outbox_purge_revoked: session.pending_outbox_purge_revoked,
            state: session.state,
        }
    }

    fn restore(self, session: &mut PeerSession) {
        *session = PeerSession {
            identity: self.identity,
            role: self.role,
            project_id: self.project_id,
            session: self
                .session
                .map(|snapshot| Session::from_snapshot(&snapshot)),
            previous_sessions: self
                .previous_sessions
                .into_iter()
                .map(
                    |(snapshot, grace_until_ms, prev_id, prev_hello_ignored)| PreviousSession {
                        session: Session::from_snapshot(&snapshot),
                        grace_until_ms,
                        prev_id,
                        prev_hello_ignored,
                    },
                )
                .collect(),
            candidate_sessions: self
                .candidate_sessions
                .into_iter()
                .map(|(snapshot, spec)| CandidateSession {
                    session: Session::from_snapshot(&snapshot),
                    spec,
                })
                .collect(),
            session_epoch: self.session_epoch,
            unconfirmed_candidate_spec: self.unconfirmed_candidate_spec,
            probe_rollback: self.probe_rollback,
            rotated_by_reply: self.rotated_by_reply,
            pending_outbox_reseal_snapshots: self.pending_outbox_reseal_snapshots,
            pending_outbox_purge_revoked: self.pending_outbox_purge_revoked,
            state: self.state,
        };
    }
}

impl PeerSession {
    fn is_unconfirmed_candidate(&self) -> bool {
        self.unconfirmed_candidate_spec.is_some()
    }
}

fn probe_error_status(code: ErrorCode) -> u16 {
    match code {
        ErrorCode::NotPaired => 404,
        ErrorCode::PeerRevoked => 403,
        ErrorCode::RateLimited => 429,
        ErrorCode::HashMismatch => 409,
        ErrorCode::Killed => 503,
        _ => 500,
    }
}

/// Bound peer-controlled probe text and remove control characters before it is
/// persisted or interpolated into a single-line operational log message.
#[must_use]
pub(crate) fn sanitize_probe_log_field(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .take(max_chars)
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect::<String>()
        .trim()
        .to_owned()
}

type ProbeKey = (String, String, String); // project, lowercase peer fingerprint, probe ID
const COMPLETED_PROBE_ACK_TTL_MS: i64 = 30_000;
const COMPLETED_PROBE_ACK_CAP: usize = 64;

/// Prune closed senders on timeout, send failure, or caller cancellation.
struct ProbeWaiter<'a> {
    peer: &'a PeerCell,
    key: ProbeKey,
}

/// Marks a caller looking up an existing probe so an ack racing the lookup is cached.
struct ProbeLookupGuard<'a> {
    peer: &'a PeerCell,
    key: (String, String),
}

impl<'a> ProbeLookupGuard<'a> {
    fn new(peer: &'a PeerCell, project_id: &str, to: &str) -> Result<Self, ErrorCode> {
        let key = (project_id.to_owned(), to.to_ascii_lowercase());
        let mut state = peer.state.lock().map_err(|_| ErrorCode::NotPaired)?;
        *state.probe_lookups.entry(key.clone()).or_insert(0) += 1;
        drop(state);
        Ok(Self { peer, key })
    }

    fn finish(self, state: &mut PeerState) {
        self.remove(state);
        std::mem::forget(self);
    }

    fn remove(&self, state: &mut PeerState) {
        if let Some(count) = state.probe_lookups.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.probe_lookups.remove(&self.key);
            }
        }
    }
}

impl Drop for ProbeLookupGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.peer.state.lock() {
            self.remove(&mut state);
        }
    }
}

impl Drop for ProbeWaiter<'_> {
    /// Prune only this caller's closed sender; concurrent probes remain subscribed.
    fn drop(&mut self) {
        if let Ok(mut state) = self.peer.state.lock() {
            let remove_entry = state
                .probe_waiters
                .get_mut(&self.key)
                .is_some_and(|senders| {
                    senders.retain(|sender| !sender.is_closed());
                    senders.is_empty()
                });
            if remove_entry {
                state.probe_waiters.remove(&self.key);
            }
        }
    }
}

/// The mutable half of a node's peer state, behind one lock.
#[derive(Debug)]
struct PeerState {
    /// Live sessions, keyed by peer fingerprint.
    sessions: HashMap<String, PeerSession>,
    /// Monotonic per-peer mutation revisions used to prevent stale rollback.
    session_revisions: HashMap<String, u64>,
    /// The pairing exchange in flight on this node, if any.
    pending: Option<PendingPairing>,
    /// The pairing sessions this node minted, keyed by code.
    codes: PairingSessions,
    /// Role granted per minted pairing code (keyed by code).
    code_roles: HashMap<String, String>,
    /// The pairing request a host is midway through answering.
    host_request: Option<PairingRequest>,
    /// The role this node will grant the next joiner.
    next_role: String,
    /// The host's answer, once it arrives on the wire.
    ///
    /// A joiner's second round needs this, and it arrives asynchronously through
    /// the relay rather than as a tool argument. Stashing it is what lets
    /// `peerpact_pair_join` drop the second call's `response` argument and still
    /// complete: the client loop deposits the answer, the tool picks it up.
    pairing_response: Option<PairingResponse>,
    relay_pair_reply: Option<relay_pairing::ReplySlot>,
    /// In-flight ephemeral `Hello` handshakes keyed by `(canonical_peer_fp, nonce)`.
    pending_hello: HashMap<(String, String), PendingHelloEntry>,
    /// Completion waiters for `initiate_hello_rekey`, keyed by `waiter_id`.
    hello_waiters: HashMap<u64, tokio::sync::oneshot::Sender<()>>,
    /// Diagnostics are correlated here, never through the agent event queue.
    probe_waiters: HashMap<ProbeKey, Vec<tokio::sync::oneshot::Sender<(u16, String)>>>,
    /// Briefly retains unmatched acks so a reused probe cannot miss an early reply.
    completed_probe_acks: HashMap<ProbeKey, (i64, u16, String)>,
    /// Recently delivered probe IDs used to suppress duplicate-ack caching.
    delivered_probe_acks: HashMap<ProbeKey, i64>,
    /// Number of callers currently resolving an existing `(project, peer)` probe.
    probe_lookups: HashMap<(String, String), usize>,
    /// Recently observed `Hello` nonces to prevent replay or reply loops.
    seen_hello_nonces: HashSet<String>,
}

impl Default for PeerState {
    fn default() -> Self {
        Self {
            sessions: HashMap::new(),
            session_revisions: HashMap::new(),
            pending: None,
            codes: PairingSessions::new(),
            code_roles: HashMap::new(),
            host_request: None,
            // A joiner is never granted ownership: the host decides, and the safe
            // default for a peer nobody has vetted is the weakest role.
            next_role: "observer".to_owned(),
            pairing_response: None,
            relay_pair_reply: None,
            pending_hello: HashMap::new(),
            hello_waiters: HashMap::new(),
            probe_waiters: HashMap::new(),
            completed_probe_acks: HashMap::new(),
            delivered_probe_acks: HashMap::new(),
            probe_lookups: HashMap::new(),
            seen_hello_nonces: HashSet::new(),
        }
    }
}

impl PeerState {
    fn bump_session_revision(&mut self, fp: &str) -> u64 {
        let key = fp.trim().to_ascii_lowercase();
        let revision = self.session_revisions.entry(key).or_insert(0);
        *revision = revision.saturating_add(1);
        *revision
    }

    fn session_revision(&self, fp: &str) -> u64 {
        self.session_revisions
            .get(&fp.trim().to_ascii_lowercase())
            .copied()
            .unwrap_or(0)
    }

    fn find_session_entry(&self, fp: &str) -> Option<(&str, &PeerSession)> {
        let trimmed = fp.trim();
        if let Some((k, s)) = self.sessions.get_key_value(trimmed) {
            return Some((k.as_str(), s));
        }
        self.sessions
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(trimmed))
            .map(|(k, s)| (k.as_str(), s))
    }

    fn find_session(&self, fp: &str) -> Option<&PeerSession> {
        self.find_session_entry(fp).map(|(_, s)| s)
    }

    fn find_session_mut(&mut self, fp: &str) -> Option<&mut PeerSession> {
        self.bump_session_revision(fp);
        self.find_session_mut_untracked(fp)
    }

    fn find_session_mut_untracked(&mut self, fp: &str) -> Option<&mut PeerSession> {
        let trimmed = fp.trim();
        if self.sessions.contains_key(trimmed) {
            return self.sessions.get_mut(trimmed);
        }
        self.sessions
            .iter_mut()
            .find(|(k, _)| k.eq_ignore_ascii_case(trimmed))
            .map(|(_, s)| s)
    }
}

#[derive(Debug, Clone)]
struct OutboxMeta {
    kind: String,
    channel: Option<String>,
    ref_id: Option<String>,
    is_hello_init: bool,
}

/// The node's live peer state, kept private so no caller can reach into a session.
#[derive(Debug)]
struct PeerCell {
    /// Sessions, pairing exchanges and the code table.
    state: Mutex<PeerState>,
    pairing_call: tokio::sync::Mutex<()>,
    /// One operational log ring per node, initialized on first use.
    ops_logger: tokio::sync::OnceCell<OpsLogger>,
    /// The outbound sink, once a transport is up.
    sink: Mutex<Option<Arc<dyn FrameSink>>>,
    /// Direct TCP sink populated from persisted `peer_endpoint.*` entries.
    direct_sink: Arc<DirectTcpSink>,
    /// The transport state the surfaces reached, and the path behind it.
    transport: Mutex<(TransportState, Option<TransportKind>)>,
    /// Whether the peer surface is listening.
    listening: AtomicBool,
    /// The sequence counter for outbound frames.
    frame_seq: AtomicU64,
    /// Wakeup signal when active pairing/project scopes change for the relay client.
    relay_projects_tx: tokio::sync::watch::Sender<u64>,
    /// Per-peer 1 Hz outbox retry cooldown deadlines (epoch ms), keyed by lowercase fp.
    outbox_retry_until_ms: Mutex<HashMap<String, i64>>,
    /// Reset SQLite `next_attempt_at` backoff on the next flush after `set_sink`.
    outbox_reset_backoff: AtomicBool,
    /// Serializes `flush_outbox` passes so two callers never race on outbox rows or watermarks.
    outbox_flush_lock: tokio::sync::Mutex<()>,
    /// Serializes seal -> outbox enqueue -> metadata -> session save ordering.
    outbox_enqueue_lock: tokio::sync::Mutex<()>,
    /// Serializes reading session snapshot + writing `session.<fp>` to SQLite.
    session_save_lock: tokio::sync::Mutex<()>,
    /// Bounded in-memory ring buffer of structural flow metadata.
    flow_events: Mutex<VecDeque<FlowEvent>>,
    /// Strictly monotonic sequence counter for `flow_events`.
    flow_seq: AtomicU64,
    /// Structural metadata for pending outbox frames.
    outbox_meta: Mutex<HashMap<String, OutboxMeta>>,
    /// In-memory latest inbound frame timestamps keyed by `(project_id, fp_lower)`.
    last_seen_ms: Mutex<HashMap<(String, String), i64>>,
    /// Exact project/full-signing-key authenticated inbound timestamps.
    verified_seen_ms: Mutex<HashMap<String, i64>>,
    /// Last SQLite `peers.last_seen_at` write timestamps keyed by `(project_id, fp_lower)`.
    last_seen_db_ms: Mutex<HashMap<(String, String), i64>>,
    /// Peers (lowercase fp) whose latest outbound delivery attempt failed and
    /// have not yet recovered via successful outbox flush or inbound frame.
    delivery_failed_peers: Mutex<HashSet<String>>,
    /// Latest sink error code per unacked outbox `msg_id` (bounded).
    outbox_last_error: Mutex<HashMap<String, ErrorCode>>,
    /// Outbox `msg_id`s synchronously marked superseded upon inbound candidate promotion.
    superseded_outbox_msgs: Mutex<HashSet<String>>,
    /// Outbox `msg_id`s carrying signed membership records (exempt from pre-send revocation purge).
    membership_record_outbox_msgs: Mutex<HashSet<String>>,
    /// Currently in-flight outbox row `(msg_id, project_id, peer_lower, epoch_before)` inside `sink.submit_with_outcome`.
    in_flight_outbox_msg: Mutex<Option<(String, String, String, u64)>>,
    /// Retry attempt counters for unacked `v2:init` relay holds, keyed by `msg_id`.
    hello_relay_attempts: Mutex<HashMap<String, u32>>,
    /// Monotonic waiter identifier for `PendingHelloEntry` resolution across candidate retries.
    next_hello_waiter_id: AtomicU64,
    /// Monotonic identifier assigned to each `PreviousSession` entry.
    next_prev_session_id: AtomicU64,
    /// Additional project IDs persisted or exported/imported that relay clients should track.
    extra_relay_projects: Mutex<HashSet<String>>,
    /// Cached per-peer relay URLs (`fp_lower -> relay_url`) synced with `peer_relay.*` KV rows.
    peer_relay_urls: Arc<Mutex<HashMap<String, String>>>,
    /// Loopback URL (`http://127.0.0.1:<port>`) of the embedded Peer-Ingress Relay when bound.
    local_tunnel_ingress_url: Arc<RwLock<Option<String>>>,
    /// Deterministic test barrier parked right after Phase 2 `UPDATE outbox` in `promote_next_candidate_for_hello`.
    #[cfg(test)]
    test_promote_phase2_barrier: Mutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
    #[cfg(test)]
    test_inbound_after_open_barrier: Mutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
}

impl Default for PeerCell {
    fn default() -> Self {
        Self {
            state: Mutex::new(PeerState::default()),
            pairing_call: tokio::sync::Mutex::new(()),
            ops_logger: tokio::sync::OnceCell::new(),
            sink: Mutex::new(None),
            direct_sink: Arc::new(DirectTcpSink::new()),
            transport: Mutex::new((TransportState::OfflineOutbox, None)),
            listening: AtomicBool::new(false),
            frame_seq: AtomicU64::new(0),
            relay_projects_tx: tokio::sync::watch::channel(0u64).0,
            outbox_retry_until_ms: Mutex::new(HashMap::new()),
            outbox_reset_backoff: AtomicBool::new(false),
            outbox_flush_lock: tokio::sync::Mutex::new(()),
            outbox_enqueue_lock: tokio::sync::Mutex::new(()),
            session_save_lock: tokio::sync::Mutex::new(()),
            flow_events: Mutex::new(VecDeque::with_capacity(FLOW_RING_CAPACITY)),
            flow_seq: AtomicU64::new(0),
            outbox_meta: Mutex::new(HashMap::new()),
            last_seen_ms: Mutex::new(HashMap::new()),
            verified_seen_ms: Mutex::new(HashMap::new()),
            last_seen_db_ms: Mutex::new(HashMap::new()),
            delivery_failed_peers: Mutex::new(HashSet::new()),
            outbox_last_error: Mutex::new(HashMap::new()),
            superseded_outbox_msgs: Mutex::new(HashSet::new()),
            membership_record_outbox_msgs: Mutex::new(HashSet::new()),
            in_flight_outbox_msg: Mutex::new(None),
            hello_relay_attempts: Mutex::new(HashMap::new()),
            next_hello_waiter_id: AtomicU64::new(0),
            next_prev_session_id: AtomicU64::new(0),
            extra_relay_projects: Mutex::new(HashSet::new()),
            peer_relay_urls: Arc::default(),
            local_tunnel_ingress_url: Arc::new(RwLock::new(None)),
            #[cfg(test)]
            test_promote_phase2_barrier: Mutex::new(None),
            #[cfg(test)]
            test_inbound_after_open_barrier: Mutex::new(None),
        }
    }
}

fn local_mutation_panel(tool_name: &str) -> Option<&'static str> {
    if matches!(tool_name, "peerpact_board_post") {
        Some("board")
    } else if matches!(
        tool_name,
        "peerpact_task_propose"
            | "peerpact_task_accept"
            | "peerpact_task_decline"
            | "peerpact_task_update"
            | "peerpact_task_submit"
            | "peerpact_task_verify"
            | "peerpact_workflow_run"
            | "peerpact_goal_create"
            | "peerpact_boost_request"
            | "peerpact_boost_round"
            | "peerpact_boost_conclude"
    ) {
        Some("workflow")
    } else if matches!(
        tool_name,
        "peerpact_lease_acquire"
            | "peerpact_lease_release"
            | "peerpact_kill_switch"
            | "peerpact_pair_create"
            | "peerpact_pair_join"
            | "peerpact_pair_approve"
            | "peerpact_pair_revoke"
    ) {
        Some("peers")
    } else {
        None
    }
}

/// One node's live state.
#[derive(Debug, Clone)]
pub struct Node {
    /// The local replica.
    pub store: Store,
    /// The kill switch.
    pub kill_switch: KillSwitch,
    /// The loop breaker.
    pub rate_limiter: RateLimiter,
    /// Events waiting for the host.
    pub events: EventQueue,
    pub(crate) direct_wake_enabled: bool,
    #[cfg(test)]
    pub(crate) test_inbound_receipt_capability:
        Option<crate::board_receipt::persistence::TestInboundCapability>,
    pub(crate) direct_wake_notify: Arc<tokio::sync::Notify>,
    pub(crate) task_status_due: Arc<AtomicI64>,
    pub(crate) task_status_dispatching: Arc<AtomicBool>,
    pub(crate) task_status_lock: Arc<tokio::sync::Mutex<()>>,
    pub(crate) direct_wake_wait_sessions: Arc<Mutex<HashSet<String>>>,
    pub(crate) graph_pending: Arc<AtomicBool>,
    pub(crate) graph_pending_cursor: Arc<AtomicI64>,
    pub(crate) graph_pending_lock: Arc<tokio::sync::Mutex<()>>,
    /// Bounded UI invalidation stream (separate from hook/peer event cursors).
    pub ui_events: UiEventStream,
    /// Content-addressed blobs.
    pub blobs: BlobStore,
    pub(crate) artifact_lock: Arc<crate::artifact_transfer::ArtifactGate>,
    pub(crate) artifact_bulk: Arc<Mutex<crate::artifact_transfer::BulkBudget>>,
    pub(crate) artifact_due_ms: Arc<AtomicI64>,
    /// Bind addresses.
    pub ports: Ports,
    /// This node's fingerprint.
    pub device_fp: String,
    /// This node's long-term identity.
    ///
    /// Held as an `Arc` because a seal needs it on every frame, and generating one
    /// per call would rotate the identity mid-session.
    identity: Arc<Identity>,
    /// The workspace root, behind a lock so `peerpact_workspace_bind` takes effect on
    /// the next tool call instead of on the next restart.
    workspace_root: Arc<RwLock<Option<PathBuf>>>,
    /// A binding edit waits until any project-scoped Git operation finishes.
    git_scope_gate: Arc<tokio::sync::RwLock<()>>,
    /// Serializes multi-command Git mutations for each canonical workspace.
    git_workspace_locks: Arc<Mutex<HashMap<PathBuf, Arc<tokio::sync::Mutex<()>>>>>,
    /// Serializes inbound open/apply/outcome and direct peer-session mutations.
    inbound_peer_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    /// Serialize manual imports, SPAKE2 membership installation, and explicit membership changes.
    pub(crate) auth_membership_lock: Arc<tokio::sync::Mutex<()>>,
    /// Peer sessions, pairing exchanges and the outbound sink.
    peer: Arc<PeerCell>,
    /// Plans produced by `peerpact_env_doctor`, keyed by `plan_sha256`.
    plans: Arc<Mutex<HashMap<String, PendingPlan>>>,
    /// The most recent doctor report, for `peerpact_diagnostics`.
    last_doctor: Arc<Mutex<Option<DoctorReport>>>,
    /// How many telemetry events have been accepted, for diagnostics.
    telemetry_count: Arc<AtomicU64>,
    /// Live per-relay telemetry surfaced via `connection_report`.
    relay_telemetry: Arc<Mutex<Vec<RelayTelemetryEntry>>>,
    /// Local receive outcomes, bounded by project and reset on node restart.
    relay_inbound_evidence: Arc<Mutex<Vec<RelayInboundEvidence>>>,
    /// Monotonic counter disambiguating same-millisecond task and boost IDs.
    local_id_seq: Arc<AtomicU64>,
    /// External tunnel publishing manager (`cloudflared` + Tailscale).
    tunnel: Arc<crate::tunnel::TunnelManager>,
    /// Cached version & changelog checker.
    version_checker: Arc<crate::version_check::VersionChecker>,
}

pub(crate) struct GitWorkspaceScope {
    pub(crate) project_id: String,
    pub(crate) root: PathBuf,
    _guard: tokio::sync::OwnedRwLockReadGuard<()>,
}

impl Node {
    /// Build a node around an already-open store, generating a fresh identity.
    ///
    /// This is the constructor a test wants. A process that has an identity on disk
    /// uses [`Node::with_identity`] instead, so a restart keeps its fingerprint.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the blob directory cannot be created.
    pub fn new(
        store: Store,
        ports: Ports,
        device_fp: impl Into<String>,
        workspace_root: Option<PathBuf>,
        blob_root: PathBuf,
    ) -> Result<Self, StoreError> {
        let identity = Arc::new(Identity::generate());
        let requested = device_fp.into();
        // A caller that passes a fingerprint it generated itself would get a node
        // whose key does not match that fingerprint, which makes every signature it
        // produces unattributable. The identity wins: it is the thing that signs.
        let device_fp = if requested.is_empty() {
            identity.fingerprint().to_hex()
        } else {
            requested
        };
        Self::build(store, ports, device_fp, identity, workspace_root, blob_root)
    }

    /// Build a node around a persisted identity, deriving the fingerprint from it.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the blob directory cannot be created.
    pub fn with_identity(
        store: Store,
        ports: Ports,
        identity: Identity,
        workspace_root: Option<PathBuf>,
        blob_root: PathBuf,
    ) -> Result<Self, StoreError> {
        let device_fp = identity.fingerprint().to_hex();
        Self::build(
            store,
            ports,
            device_fp,
            Arc::new(identity),
            workspace_root,
            blob_root,
        )
    }

    fn build(
        store: Store,
        ports: Ports,
        device_fp: String,
        identity: Arc<Identity>,
        workspace_root: Option<PathBuf>,
        blob_root: PathBuf,
    ) -> Result<Self, StoreError> {
        let data_dir = blob_root
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| blob_root.clone(), Path::to_path_buf);
        let tunnel = Arc::new(crate::tunnel::TunnelManager::new(
            store.clone(),
            ports.clone(),
            data_dir,
        ));
        let blobs = BlobStore::open(&blob_root).map_err(StoreError::Protocol)?;
        let ui_events = UiEventStream::new();
        let events = EventQueue::with_ui_mirror(ui_events.clone(), device_fp.clone());
        Ok(Self {
            store,
            kill_switch: KillSwitch::new(),
            rate_limiter: RateLimiter::new(),
            events,
            direct_wake_enabled: std::env::var("PEERPACT_DIRECT_WAKE_ENABLED").as_deref()
                == Ok("1"),
            #[cfg(test)]
            test_inbound_receipt_capability: None,
            direct_wake_notify: Arc::new(tokio::sync::Notify::new()),
            task_status_due: Arc::new(AtomicI64::new(0)),
            task_status_dispatching: Arc::new(AtomicBool::new(false)),
            task_status_lock: Arc::new(tokio::sync::Mutex::new(())),
            direct_wake_wait_sessions: Arc::new(Mutex::new(HashSet::new())),
            graph_pending: Arc::new(AtomicBool::new(true)),
            graph_pending_cursor: Arc::new(AtomicI64::new(0)),
            graph_pending_lock: Arc::new(tokio::sync::Mutex::new(())),
            ui_events,
            blobs,
            artifact_lock: Arc::new(crate::artifact_transfer::ArtifactGate::default()),
            artifact_bulk: Arc::new(Mutex::new(crate::artifact_transfer::BulkBudget::default())),
            artifact_due_ms: Arc::new(AtomicI64::new(0)),
            ports,
            device_fp,
            identity,
            workspace_root: Arc::new(RwLock::new(workspace_root)),
            git_scope_gate: Arc::new(tokio::sync::RwLock::new(())),
            git_workspace_locks: Arc::new(Mutex::new(HashMap::new())),
            inbound_peer_locks: Arc::new(Mutex::new(HashMap::new())),
            auth_membership_lock: Arc::new(tokio::sync::Mutex::new(())),
            peer: Arc::new(PeerCell::default()),
            plans: Arc::new(Mutex::new(HashMap::new())),
            last_doctor: Arc::new(Mutex::new(None)),
            telemetry_count: Arc::new(AtomicU64::new(0)),
            relay_telemetry: Arc::new(Mutex::new(Vec::new())),
            relay_inbound_evidence: Arc::new(Mutex::new(Vec::new())),
            local_id_seq: Arc::new(AtomicU64::new(0)),
            tunnel,
            version_checker: Arc::new(crate::version_check::VersionChecker::new()),
        })
    }

    /// Publish a sanitized UI invalidation notification to `ui_events`.
    ///
    /// Never modifies hook cursors or [`Self::events`].
    pub fn notify_ui(
        &self,
        project_id: &str,
        panel: &str,
        kind: &str,
        entity_id: Option<String>,
        durable: bool,
        durable_seq: Option<i64>,
    ) -> UiEvent {
        self.ui_events.push(UiEvent {
            ui_event_seq: 0,
            origin_device_fp: self.device_fp.clone(),
            project_id: project_id.to_owned(),
            panel: panel.to_owned(),
            kind: kind.to_owned(),
            entity_id,
            durable,
            projection_epoch: 0,
            occurred_at: peerpact_store::now_ms(),
            durable_seq,
        })
    }

    /// Commit a durable local domain event (with transactional projection) and
    /// publish a UI invalidation ONLY after the SQLite transaction commits.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when event validation, stream CAS, or persistence fails.
    /// No UI notification is published on failure.
    pub async fn record_and_publish_local_event(
        &self,
        input: &peerpact_store::event_store::NewLocalDomainEvent,
        panel: &str,
        project_id: &str,
        entity_id: Option<String>,
    ) -> Result<peerpact_store::event_store::AppendEventOutcome, StoreError> {
        let outcome = self.store.append_event_and_project(input).await?;
        let _ev = self.notify_ui(
            project_id,
            panel,
            &input.event_type,
            entity_id,
            true,
            Some(outcome.event.sequence),
        );
        Ok(outcome)
    }

    /// Replay committed durable local events after `after_durable_seq` into
    /// `ui_events` (crash-after-commit-before-notify recovery).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when replaying the durable log fails.
    pub async fn replay_durable_events_to_ui(
        &self,
        after_durable_seq: i64,
        limit: usize,
    ) -> Result<usize, StoreError> {
        let page = self
            .store
            .replay_local_events(
                after_durable_seq,
                limit,
                peerpact_store::event_store::MAX_REPLAY_BYTES,
            )
            .await?;
        let count = page.events.len();
        for ev in page.events {
            let panel =
                if ev.event_type.starts_with("thread.") || ev.event_type.starts_with("turn.") {
                    "workflow"
                } else if ev.event_type.starts_with("provider.") {
                    "sessions"
                } else {
                    "tasks"
                };
            let project_id = ev
                .payload
                .get("project_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let entity_id = ev
                .payload
                .get("thread_id")
                .or_else(|| ev.payload.get("provider_session_id"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let _published = self.ui_events.push(UiEvent {
                ui_event_seq: 0,
                origin_device_fp: self.device_fp.clone(),
                project_id: project_id.to_owned(),
                panel: panel.to_owned(),
                kind: format!("durable.{}", ev.event_type),
                entity_id,
                durable: true,
                projection_epoch: 0,
                occurred_at: ev.occurred_at,
                durable_seq: Some(ev.sequence),
            });
        }
        Ok(count)
    }

    /// Return this node's external tunnel manager.
    #[must_use]
    pub fn tunnel_manager(&self) -> Arc<crate::tunnel::TunnelManager> {
        Arc::clone(&self.tunnel)
    }

    /// Return this node's cached version & changelog checker.
    #[must_use]
    pub fn version_checker(&self) -> Arc<crate::version_check::VersionChecker> {
        Arc::clone(&self.version_checker)
    }

    /// Return this node's workload-drain [`crate::version_check::UpdateCoordinator`].
    #[must_use]
    pub fn version_coordinator(&self) -> Arc<crate::version_check::UpdateCoordinator> {
        Arc::clone(self.version_checker.coordinator())
    }

    /// Return the node data directory that contains the blob store.
    #[must_use]
    pub fn data_dir(&self) -> PathBuf {
        self.blobs
            .root()
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .map_or_else(|| self.blobs.root().to_path_buf(), Path::to_path_buf)
    }

    /// Atomically register one workload until the returned guard drops.
    pub(crate) fn try_begin_workload(
        &self,
    ) -> Option<crate::version_check::UpdateWorkloadGuard<'_>> {
        self.version_checker.coordinator().try_begin_workload()
    }

    /// Refresh [`crate::version_check::UpdateCoordinator`] workload counters from SQLite.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if any workload counter cannot be read. Callers must
    /// not treat a failed drain check as an idle node.
    pub(crate) async fn refresh_update_coordinator_activity(
        &self,
    ) -> Result<crate::version_check::UpdateSnapshot, StoreError> {
        let now_ms = peerpact_store::now_ms();
        let active_tasks: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM tasks WHERE state IN ('accepted', 'active', 'blocked', 'submitted')",
        )
        .fetch_one(self.store.pool())
        .await?;
        let active_leases: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM file_leases WHERE expires_at > ?")
                .bind(now_ms)
                .fetch_one(self.store.pool())
                .await?;
        let outbox_pending: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM outbox WHERE acked_at IS NULL")
                .fetch_one(self.store.pool())
                .await?;

        Ok(self.version_checker.coordinator().update_activity(
            usize::try_from(active_tasks.max(0)).unwrap_or(usize::MAX),
            usize::try_from(active_leases.max(0)).unwrap_or(usize::MAX),
            usize::try_from(outbox_pending.max(0)).unwrap_or(usize::MAX),
        ))
    }

    /// Record the post-bind loopback Peer-Ingress Relay port and expose its URL.
    ///
    /// # Errors
    ///
    /// Returns [`crate::tunnel::TunnelError::PortRejected`] when `port` is invalid.
    pub fn set_tunnel_ingress_port(&self, port: u16) -> Result<(), crate::tunnel::TunnelError> {
        self.tunnel.set_ingress_port(port)?;
        if let Ok(mut guard) = self.peer.local_tunnel_ingress_url.write() {
            *guard = Some(format!("http://127.0.0.1:{port}"));
        }
        Ok(())
    }

    /// Shared handle to the embedded tunnel ingress loopback URL (`http://127.0.0.1:<port>`).
    #[must_use]
    pub fn local_tunnel_ingress_url_arc(&self) -> Arc<RwLock<Option<String>>> {
        Arc::clone(&self.peer.local_tunnel_ingress_url)
    }

    /// Return the active external tunnel URL when enabled and healthy/active.
    #[must_use]
    pub fn active_tunnel_effective_url(&self) -> Option<String> {
        self.tunnel.active_effective_url()
    }

    /// Record a project identifier so relay clients subscribe to it immediately.
    pub fn record_relay_project(&self, project_id: &str) {
        let trimmed = project_id.trim();
        if !trimmed.is_empty() {
            if let Ok(mut guard) = self.peer.extra_relay_projects.lock() {
                guard.insert(trimmed.to_owned());
            }
        }
    }

    /// Cache a peer's explicit relay URL (`peer_relay.<fp>`) in memory.
    pub fn register_peer_relay(&self, peer_fp: &str, relay_url: &str) {
        let fp_low = peer_fp.trim().to_ascii_lowercase();
        let url_trimmed = crate::peer::server::normalise_relay_url(relay_url);
        if !fp_low.is_empty() && !url_trimmed.is_empty() {
            if let Ok(mut guard) = self.peer.peer_relay_urls.lock() {
                guard.insert(fp_low, url_trimmed);
            }
        }
    }

    // The route selector and connection report must see the same voucher
    // immediately, including during the interval before the next send.
    pub(crate) fn peer_relay_cache(&self) -> Arc<Mutex<HashMap<String, String>>> {
        Arc::clone(&self.peer.peer_relay_urls)
    }

    /// Look up a cached per-peer relay URL.
    #[must_use]
    pub fn peer_relay_url_cached(&self, peer_fp: &str) -> Option<String> {
        let fp_low = peer_fp.trim().to_ascii_lowercase();
        self.peer
            .peer_relay_urls
            .lock()
            .ok()
            .and_then(|g| g.get(&fp_low).cloned())
    }

    /// Return all cached `(peer_fp_lower, relay_url)` mappings.
    #[must_use]
    pub fn all_peer_relay_entries(&self) -> Vec<(String, String)> {
        self.peer
            .peer_relay_urls
            .lock()
            .map(|g| g.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default()
    }

    /// Load persisted `projects` and `peer_relay.*` mappings from SQLite into memory.
    pub async fn restore_persisted_relay_state(&self) {
        use sqlx::Row;
        if let Ok(rows) = sqlx::query("SELECT project_id FROM projects")
            .fetch_all(self.store.pool())
            .await
        {
            for row in rows {
                if let Ok(pid) = row.try_get::<String, _>("project_id") {
                    self.record_relay_project(&pid);
                }
            }
        }
        if let Ok(rows) = sqlx::query("SELECT k, v FROM local_device WHERE k LIKE 'peer_relay.%'")
            .fetch_all(self.store.pool())
            .await
        {
            for row in rows {
                let Ok(k) = row.try_get::<String, _>("k") else {
                    continue;
                };
                let Ok(v) = row.try_get::<String, _>("v") else {
                    continue;
                };
                if let Some(fp) = k.strip_prefix("peer_relay.").filter(|fp| !fp.contains('.')) {
                    self.register_peer_relay(fp, &v);
                }
            }
        }
        self.notify_relay_projects();
    }

    /// Return `(peer_fp, project_id)` for every established peer session.
    #[must_use]
    pub fn established_sessions_summary(&self) -> Vec<(String, String)> {
        self.peer
            .state
            .lock()
            .map(|state| {
                state
                    .sessions
                    .iter()
                    .filter(|(_, s)| s.state == SessionState::Established)
                    .map(|(fp, s)| (fp.clone(), s.project_id.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// This node's fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        self.identity.fingerprint()
    }

    /// This node's public identity.
    #[must_use]
    pub fn public_identity(&self) -> PublicIdentity {
        self.identity.public()
    }

    /// This node's long-term identity (Ed25519 and X25519 keypair).
    #[must_use]
    pub fn identity(&self) -> &peerpact_crypto::Identity {
        &self.identity
    }

    /// This node's 32-byte Ed25519 signing secret for relay proof-of-possession.
    #[must_use]
    pub fn signing_secret_bytes(&self) -> [u8; 32] {
        self.identity.signing_secret_bytes()
    }

    pub(crate) fn identity_ref(&self) -> &Identity {
        &self.identity
    }

    pub(crate) fn subscribe_relay_projects(&self) -> tokio::sync::watch::Receiver<u64> {
        self.peer.relay_projects_tx.subscribe()
    }

    pub(crate) fn notify_relay_projects(&self) {
        self.peer
            .relay_projects_tx
            .send_modify(|seq| *seq = seq.wrapping_add(1));
    }

    /// All active project scopes this node should register and listen for on the relay.
    #[must_use]
    pub fn active_relay_projects(&self) -> Vec<String> {
        let mut projects = Vec::new();
        let mut seen = HashSet::new();
        let mut push = |p: &str| {
            let trimmed = p.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
                projects.push(trimmed.to_owned());
            }
        };
        push("default");
        let now = peerpact_store::now_ms();
        if let Ok(state) = self.peer.state.lock() {
            for session in state.sessions.values() {
                if session.state == SessionState::Established {
                    push(&session.project_id);
                }
            }
            for code in state.codes.iter() {
                if code.is_live(now) {
                    push(&code.project_id);
                }
            }
            if let Some(ref pending) = state.pending {
                if pending.is_live(now) {
                    push(&pending.project_id);
                }
            }
        }
        if let Ok(extra) = self.peer.extra_relay_projects.lock() {
            for pid in extra.iter() {
                push(pid);
            }
        }
        projects
    }

    /// Register a pinned identity's public route update: persist endpoint and/or
    /// per-peer relay URL, refresh caches, reset cooldowns outside locks and flush
    /// the outbox once the locks are dropped.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Killed`] when the kill switch is engaged, [`ErrorCode::PeerRevoked`]
    /// when `peer_fp` is not pinned or is revoked, [`ErrorCode::NotPaired`] when
    /// `peer_fp` is malformed, and [`ErrorCode::ConsentRequired`] when an endpoint
    /// or relay URL fails validation.
    pub async fn update_peer_route(
        &self,
        peer_fp: &str,
        endpoint: Option<Option<&str>>,
        relay_url: Option<Option<&str>>,
    ) -> Result<serde_json::Value, ErrorCode> {
        use sqlx::Row;

        if self.kill_switch.is_engaged() {
            return Err(ErrorCode::Killed);
        }
        let canon = Fingerprint::parse(peer_fp.trim()).map_err(|_| ErrorCode::NotPaired)?;
        let canon = canon.to_hex();

        // Phase 1: authorize peer and validate ALL inputs before mutating any state.
        let session = {
            let state = self.peer.state.lock().map_err(|_| ErrorCode::NotPaired)?;
            match state.find_session(&canon) {
                Some(s) if s.state == SessionState::Established => {
                    Some((s.identity.fingerprint.to_hex(), s.project_id.clone()))
                }
                Some(_) => return Err(ErrorCode::PeerRevoked),
                None => None,
            }
        };
        let (peer_fp, project_id) = match session {
            Some(found) => found,
            None => {
                let row = sqlx::query(
                    "SELECT project_id, trust_state FROM peers
                     WHERE LOWER(fingerprint) = LOWER(?)
                     ORDER BY CASE trust_state WHEN 'pinned' THEN 0 ELSE 1 END, project_id
                     LIMIT 1",
                )
                .bind(&canon)
                .fetch_optional(self.store.pool())
                .await
                .map_err(|_| ErrorCode::HashMismatch)?;
                match row {
                    Some(r)
                        if r.try_get::<String, _>("trust_state").ok().as_deref()
                            == Some("pinned") =>
                    {
                        let pid = r
                            .try_get::<String, _>("project_id")
                            .unwrap_or_else(|_| "default".to_owned());
                        (canon.clone(), pid)
                    }
                    _ => return Err(ErrorCode::PeerRevoked),
                }
            }
        };

        let validated_endpoint: Option<Option<String>> = match endpoint {
            None => None,
            Some(None) => Some(None),
            Some(Some(raw)) if raw.trim().is_empty() => Some(None),
            Some(Some(raw)) => {
                let trimmed = raw.trim();
                if trimmed.contains("://")
                    || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
                    || trimmed.rsplit_once(':').is_none_or(|(h, p)| {
                        h.is_empty() || p.parse::<u16>().ok().is_none_or(|n| n == 0)
                    })
                {
                    return Err(ErrorCode::ConsentRequired);
                }
                peerpact_transport::wire::DirectTcpTransport::new(trimmed)
                    .map_err(|_| ErrorCode::ConsentRequired)?;
                Some(Some(trimmed.to_owned()))
            }
        };

        let validated_relay: Option<Option<String>> = match relay_url {
            None => None,
            Some(None) => Some(None),
            Some(Some(raw)) if raw.trim().is_empty() => Some(None),
            Some(Some(raw)) => Some(Some(validate_manual_relay_url(raw)?)),
        };

        // Phase 2: apply validated mutations atomically in SQLite + in-memory caches.
        let mut endpoint_changed = false;
        let mut relay_changed = false;

        if let Some(ep_update) = validated_endpoint {
            match ep_update {
                Some(ep) => {
                    self.save_peer_endpoint(&peer_fp, &ep).await?;
                }
                None => {
                    sqlx::query("DELETE FROM local_device WHERE LOWER(k) = LOWER(?)")
                        .bind(format!("peer_endpoint.{peer_fp}"))
                        .execute(self.store.pool())
                        .await
                        .map_err(|_| ErrorCode::HashMismatch)?;
                    self.peer.direct_sink.remove_endpoint(&peer_fp);
                }
            }
            endpoint_changed = true;
        }

        if let Some(relay_update) = validated_relay {
            let key_low = peer_fp.to_ascii_lowercase();
            match relay_update {
                Some(norm_url) => {
                    let relay_key = format!("peer_relay.{key_low}");
                    self.store
                        .set_local(&relay_key, &norm_url)
                        .await
                        .map_err(|_| ErrorCode::HashMismatch)?;
                    self.register_peer_relay(&key_low, &norm_url);
                }
                None => {
                    sqlx::query("DELETE FROM local_device WHERE LOWER(k) = LOWER(?)")
                        .bind(format!("peer_relay.{key_low}"))
                        .execute(self.store.pool())
                        .await
                        .map_err(|_| ErrorCode::HashMismatch)?;
                    if let Ok(mut guard) = self.peer.peer_relay_urls.lock() {
                        guard.remove(&key_low);
                    }
                    if let Some(sink) = self.sink() {
                        sink.invalidate_peer_relay_cache(&key_low);
                    }
                }
            }
            relay_changed = true;
        }

        if endpoint_changed || relay_changed {
            self.clear_peer_backoff(&peer_fp).await;
            self.notify_relay_projects();
            let _flushed = self.flush_outbox().await;
        }

        Ok(serde_json::json!({
            "peer_fp": peer_fp,
            "updated": true,
            "endpoint_configured": self.peer.direct_sink.has_endpoint(&peer_fp),
            "relay_configured": self.peer_relay_url_cached(&peer_fp).is_some(),
            "project_id": project_id,
        }))
    }

    /// Re-establish a two-way path to `peer_fp` for `project_id`: clear any
    /// backoff, probe once and flush the outbox, returning the probe result.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Killed`] when the kill switch is engaged,
    /// [`ErrorCode::PeerRevoked`] when `peer_fp` is not pinned or revoked,
    /// [`ErrorCode::NotPaired`] when `peer_fp` is malformed or not paired for `project_id`,
    /// and [`ErrorCode::ConsentRequired`] when `timeout_ms` is outside `1..=60_000`.
    pub async fn reconnect_peer(
        &self,
        peer_fp: &str,
        project_id: Option<&str>,
        timeout_ms: u64,
    ) -> Result<serde_json::Value, ErrorCode> {
        use sqlx::Row;

        if self.kill_switch.is_engaged() {
            return Err(ErrorCode::Killed);
        }
        if timeout_ms == 0 || timeout_ms > 60_000 {
            return Err(ErrorCode::ConsentRequired);
        }
        let canon = Fingerprint::parse(peer_fp.trim()).map_err(|_| ErrorCode::NotPaired)?;
        let canon = canon.to_hex();

        let session_info = {
            let state = self.peer.state.lock().map_err(|_| ErrorCode::NotPaired)?;
            state
                .find_session(&canon)
                .map(|s| (s.state, s.project_id.clone()))
        };
        if matches!(session_info, Some((SessionState::Revoked, _))) {
            return Err(ErrorCode::PeerRevoked);
        }

        let requested_project = project_id.map(str::trim).filter(|s| !s.is_empty());
        let target_project = if let Some(req_pid) = requested_project {
            let matches_session = matches!(
                &session_info,
                Some((SessionState::Established, sp)) if sp == req_pid
            );
            if matches_session {
                req_pid.to_owned()
            } else {
                let row = sqlx::query(
                    "SELECT trust_state FROM peers
                     WHERE project_id = ? AND LOWER(fingerprint) = LOWER(?) LIMIT 1",
                )
                .bind(req_pid)
                .bind(&canon)
                .fetch_optional(self.store.pool())
                .await
                .map_err(|_| ErrorCode::HashMismatch)?;
                match row
                    .and_then(|r| r.try_get::<String, _>("trust_state").ok())
                    .as_deref()
                {
                    Some("pinned") => req_pid.to_owned(),
                    Some("revoked") => return Err(ErrorCode::PeerRevoked),
                    _ => return Err(ErrorCode::NotPaired),
                }
            }
        } else if let Some((SessionState::Established, sp)) = session_info {
            sp
        } else {
            let row = sqlx::query(
                "SELECT project_id, trust_state FROM peers
                 WHERE LOWER(fingerprint) = LOWER(?)
                 ORDER BY CASE trust_state WHEN 'pinned' THEN 0 ELSE 1 END, project_id
                 LIMIT 1",
            )
            .bind(&canon)
            .fetch_optional(self.store.pool())
            .await
            .map_err(|_| ErrorCode::HashMismatch)?;
            match row {
                Some(r)
                    if r.try_get::<String, _>("trust_state").ok().as_deref() == Some("pinned") =>
                {
                    r.try_get::<String, _>("project_id")
                        .unwrap_or_else(|_| "default".to_owned())
                }
                _ => return Err(ErrorCode::PeerRevoked),
            }
        };

        self.clear_peer_backoff(&canon).await;
        let probe = self
            .probe_one(
                &target_project,
                &canon,
                "pinned",
                std::time::Duration::from_millis(timeout_ms),
            )
            .await;
        let _flushed = self.flush_outbox().await;
        let transport_path = self.peer_transport_path(&target_project, &canon).to_owned();
        let route = self.peer_route(&target_project, &canon).to_owned();
        let probe_id = probe
            .get("probe_id")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{}-{}", self.device_fp, peerpact_store::now_ms()));
        let status_u16 = u16::try_from(
            probe
                .get("status")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
        )
        .unwrap_or(0);
        Ok(serde_json::json!({
            "peer_fp": canon,
            "project_id": target_project,
            "probe": {
                "project_id": target_project,
                "to": canon,
                "probe_id": probe_id,
                "status": status_u16,
                "detail": probe.get("detail").and_then(serde_json::Value::as_str).unwrap_or("").to_owned(),
                "latency_ms": probe.get("latency_ms").and_then(serde_json::Value::as_u64).unwrap_or(0),
                "route": route,
                "transport_path": transport_path,
            },
            "outbox_pending": self.pending_for_project(Some(&target_project)).await,
        }))
    }

    /// Announce a tunnel URL change: sign fresh monotonically newer self-vouchers
    /// with `relay_url: Some(effective_url)` scoped per established session project,
    /// enqueue them via [`PeerFrame::NodeProfile`], notify relay projects, and flush
    /// the outbox outside locks. Returns the count of queued peer announcements.
    pub async fn announce_tunnel_url(&self, effective_url: &str) -> usize {
        let effective_url = effective_url.trim();
        if effective_url.is_empty() || manual_auth::relay_url_invalid(effective_url).is_err() {
            return 0;
        }
        if self.kill_switch.is_engaged() {
            return 0;
        }
        let norm_url = crate::peer::server::normalise_relay_url(effective_url);
        let profile = self.get_node_profile().await;
        let prev_announced = self
            .store
            .get_local("tunnel.last_voucher_at_ms")
            .await
            .ok()
            .flatten()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .unwrap_or(0);
        let ts_ms = peerpact_store::now_ms()
            .max(profile.updated_at_ms.saturating_add(1))
            .max(prev_announced.saturating_add(1));
        let _saved = self
            .store
            .set_local("tunnel.last_voucher_at_ms", &ts_ms.to_string())
            .await;

        let ai_model = if profile.ai_model.trim().is_empty() {
            "peerpact-node".to_owned()
        } else {
            profile.ai_model.clone()
        };
        let display_name = self
            .local_display_name()
            .await
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| ai_model.clone());
        let workspace_hint = self
            .workspace_root()
            .as_deref()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("default")
            .to_owned();
        let mut proto_caps = profile.proto_caps.clone();
        if !crate::mesh::supports_v02(&proto_caps) {
            proto_caps.push(crate::mesh::PROTO_CAP_V02.to_owned());
        }

        let fp = self.device_fp.clone();
        let mut queued = 0usize;
        let sessions = self.established_sessions_summary();
        for (peer_fp, project_id) in sessions {
            if !matches!(
                crate::project_transport_policy::load_runtime(&self.store, &project_id).await,
                Ok(None)
            ) {
                continue;
            }
            let Ok(voucher) = crate::mesh::MeshPeerVoucher::create_signed(
                &self.identity,
                crate::mesh::MeshVoucherClaims {
                    display_name: display_name.clone(),
                    role_callsign: profile.role_callsign.clone(),
                    project_id: project_id.clone(),
                    workspace_hint: workspace_hint.clone(),
                    endpoint: None,
                    relay_url: Some(norm_url.clone()),
                    proto_caps: proto_caps.clone(),
                },
                ts_ms,
            ) else {
                continue;
            };
            let frame = crate::peer::frame::PeerFrame::NodeProfile {
                project_id: project_id.clone(),
                fingerprint: fp.clone(),
                ai_model: ai_model.clone(),
                ai_provider: profile.ai_provider.clone(),
                adapter: profile.adapter.clone(),
                updated_at_ms: ts_ms,
                proto_caps: proto_caps.clone(),
                role_callsign: profile.role_callsign.clone(),
                mesh_vouchers: vec![voucher],
                session_capsule: None,
            };
            if let Ok(true) = self.enqueue_frame_to(&project_id, &peer_fp, &frame).await {
                queued = queued.saturating_add(1);
            }
        }
        self.notify_relay_projects();
        let _flushed = self.flush_outbox().await;
        queued
    }

    /// Remove the cached per-peer relay route for `peer_fp`: clear the persisted
    /// `peer_relay.<peer_fp>` KV row, the in-memory cache, invalidate sink cache,
    /// and notify relay projects.
    pub fn unregister_peer_relay(&self, peer_fp: &str) {
        let key = peer_fp.trim().to_ascii_lowercase();
        let key = match key.strip_prefix("peer_relay.") {
            Some(k) => k.to_owned(),
            None => key,
        };
        if let Ok(mut guard) = self.peer.peer_relay_urls.lock() {
            guard.remove(&key);
        }
        if let Some(sink) = self.sink() {
            sink.invalidate_peer_relay_cache(&key);
        }
        let store = self.store.clone();
        let db_key = format!("peer_relay.{key}");
        tokio::spawn(async move {
            let _deleted = sqlx::query("DELETE FROM local_device WHERE LOWER(k) = LOWER(?)")
                .bind(&db_key)
                .execute(store.pool())
                .await
                .ok();
        });
        self.notify_relay_projects();
    }

    #[allow(clippy::too_many_arguments)]
    /// Record live per-relay telemetry for surfacing via `connection_report`.
    pub(crate) fn record_relay_telemetry(
        &self,
        project_id: &str,
        route: &str,
        peer_fp: Option<&str>,
        mode: &str,
        ws_frames: u64,
        drain_requests: u64,
        failures: u64,
    ) {
        let entry = RelayTelemetryEntry {
            project_id: project_id.to_owned(),
            route: route.to_owned(),
            peer_fp: peer_fp.map(str::to_owned),
            mode: mode.to_owned(),
            ws_frames,
            drain_requests,
            failures,
        };
        if let Ok(mut guard) = self.relay_telemetry.lock() {
            relay_telemetry_upsert(&mut guard, entry);
        }
    }

    /// Count one local relay delivery attempt without treating queue resolution
    /// or permanent rejection as evidence of recipient persistence.
    pub(crate) fn record_relay_inbound_evidence(
        &self,
        project_id: &str,
        evidence: DeliveryEvidence,
        error_stage: Option<(Option<peerpact_proto::FrameKind>, ErrorCode)>,
    ) {
        if let Ok(mut entries) = self.relay_inbound_evidence.lock() {
            let pos = entries
                .iter()
                .position(|entry| entry.project_id == project_id);
            let mut entry =
                pos.map(|index| entries.remove(index))
                    .unwrap_or_else(|| RelayInboundEvidence {
                        project_id: project_id.to_owned(),
                        ..Default::default()
                    });
            let counter = match evidence {
                DeliveryEvidence::RecipientPersistedLocal => &mut entry.recipient_board_persisted,
                DeliveryEvidence::RecipientAppliedLocal => &mut entry.recipient_other_applied,
                DeliveryEvidence::RecipientAcceptedNoWrite => &mut entry.accepted_without_write,
                DeliveryEvidence::RecipientRejectedLocal => &mut entry.permanent_rejected,
                DeliveryEvidence::DeferredLocal => &mut entry.transient_deferred,
                _ => &mut entry.resolution_unknown,
            };
            *counter = counter.saturating_add(1);
            if let Some((kind, code)) = error_stage {
                let codes = if kind.is_some() {
                    &mut entry.sealed_error_codes
                } else {
                    &mut entry.pairing_error_codes
                };
                let count = codes.entry(code.as_str()).or_default();
                *count = count.saturating_add(1);
                if let Some(kind) = kind {
                    let count = entry
                        .claimed_sealed_error_codes_by_kind
                        .entry(kind.as_str())
                        .or_default()
                        .entry(code.as_str())
                        .or_default();
                    *count = count.saturating_add(1);
                }
            }
            entries.push(entry);
            if entries.len() > 256 {
                entries.remove(0);
            }
        }
    }

    /// Remove a stopped relay subscription's telemetry entry.
    pub(crate) fn remove_relay_telemetry(
        &self,
        project_id: &str,
        route: &str,
        peer_fp: Option<&str>,
    ) {
        if let Ok(mut guard) = self.relay_telemetry.lock() {
            guard.retain(|e| {
                !(e.project_id == project_id && e.route == route && e.peer_fp.as_deref() == peer_fp)
            });
        }
    }

    /// Effective transport state accounting for live dynamic/embedded relays
    /// when no global `PEERPACT_RELAY_URL` is configured.
    #[must_use]
    pub(crate) fn effective_transport_state(&self) -> (TransportState, Option<TransportKind>) {
        if self.kill_switch.is_engaged() {
            return (TransportState::OfflineOutbox, None);
        }
        let (state, kind) = self.transport_state();
        if state == TransportState::OfflineOutbox {
            let any_live_relay = self.relay_telemetry.lock().ok().is_some_and(|guard| {
                guard
                    .iter()
                    .any(|e| matches!(e.mode.as_str(), "ws" | "wss" | "http_drain"))
            });
            if any_live_relay {
                return (
                    TransportState::from_kind(TransportKind::RelayWsHttp),
                    Some(TransportKind::RelayWsHttp),
                );
            }
        } else if state == TransportState::from_kind(TransportKind::RelayWsHttp) {
            let all_relays_down = self.relay_telemetry.lock().ok().is_some_and(|guard| {
                !guard.is_empty()
                    && !guard
                        .iter()
                        .any(|e| matches!(e.mode.as_str(), "ws" | "wss" | "http_drain"))
            });
            if all_relays_down {
                return (TransportState::OfflineOutbox, None);
            }
        }
        (state, kind)
    }

    pub(crate) fn project_relay_is_offline(&self, project_id: &str) -> bool {
        self.relay_telemetry.lock().ok().is_some_and(|guard| {
            let mut saw_project = false;
            let mut any_live = false;
            for entry in guard.iter().filter(|e| e.project_id == project_id) {
                saw_project = true;
                if matches!(entry.mode.as_str(), "ws" | "wss" | "http_drain") {
                    any_live = true;
                }
            }
            saw_project && !any_live
        })
    }

    pub(crate) async fn project_transport_summary(&self, project_id: &str) -> serde_json::Value {
        use crate::project_transport_policy::DeploymentMode;
        match crate::project_transport_policy::load_runtime(&self.store, project_id).await {
            Ok(None) => serde_json::json!({
                "project_id": project_id,
                "mode": "legacy_auto_route",
                "revision": serde_json::Value::Null,
                "approved_relays": [],
            }),
            Ok(Some(policy)) => {
                let mode = match policy.deployment() {
                    DeploymentMode::P2pOnly => "p2p_only",
                    DeploymentMode::ServerOnly { .. } => "server_only",
                    DeploymentMode::Hybrid { .. } => "hybrid",
                };
                let server_base = policy.deployment().server_base();
                let approved_relays: Vec<&str> = server_base.into_iter().collect();
                serde_json::json!({
                    "project_id": project_id,
                    "mode": mode,
                    "revision": policy.revision(),
                    "server_base": server_base,
                    "approved_relays": approved_relays,
                })
            }
            Err(_) => serde_json::json!({
                "project_id": project_id,
                "mode": "policy_error",
                "revision": serde_json::Value::Null,
                "approved_relays": [],
            }),
        }
    }

    /// Resolve granular active route label (`direct_tcp`, `peer_relay`,
    /// `shared_relay`, `local_ingress`, or `offline_outbox`) for `(project_id, peer_fp)`.
    #[must_use]
    pub(crate) fn peer_route(&self, project_id: &str, peer_fp: &str) -> &'static str {
        let transport_path = self.peer_transport_path(project_id, peer_fp);
        if transport_path == "offline_outbox" {
            return "offline_outbox";
        }
        if let Some(sink) = self.sink() {
            if let Some(route) = sink.peer_route(peer_fp) {
                return match route {
                    "direct_tcp" | "peer_relay" | "shared_relay" | "local_ingress" => route,
                    "relay_ws_http" => {
                        if self.peer_relay_url_cached(peer_fp).is_some() {
                            "peer_relay"
                        } else {
                            "shared_relay"
                        }
                    }
                    _ => "offline_outbox",
                };
            }
        }
        match transport_path {
            "direct_tcp" => "direct_tcp",
            "relay_ws_http" => {
                if self.peer_relay_url_cached(peer_fp).is_some() {
                    "peer_relay"
                } else {
                    "shared_relay"
                }
            }
            _ => "offline_outbox",
        }
    }

    async fn pending_for_project(&self, project: Option<&str>) -> i64 {
        match project {
            Some(pid) => sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM outbox WHERE acked_at IS NULL AND project_id = ?",
            )
            .bind(pid)
            .fetch_one(self.store.pool())
            .await
            .unwrap_or(0),
            None => self.store.pending_count().await.unwrap_or(0),
        }
    }

    /// Connection report scoped to an optional project. Peers are limited to the
    /// authorized established/pinned session project(s) — never leaking raw URLs,
    /// IPs, or secrets.
    pub async fn connection_report(&self, project_id: Option<&str>) -> serde_json::Value {
        use sqlx::Row;
        let project_filter = project_id.map(str::trim).filter(|s| !s.is_empty());
        let (state, kind) = self.effective_transport_state();
        let pending = self.pending_for_project(project_filter).await;
        let now = peerpact_store::now_ms();
        let mut policy_cache: std::collections::HashMap<String, serde_json::Value> =
            std::collections::HashMap::new();
        let scoped_policy = match project_filter {
            Some(pid) => {
                let summary = self.project_transport_summary(pid).await;
                policy_cache.insert(pid.to_owned(), summary.clone());
                Some(summary)
            }
            None => None,
        };
        let mut peers = Vec::new();
        let mut scoped_peer_fps = HashSet::new();
        let rows = if let Some(pid) = project_filter {
            sqlx::query(
                "SELECT project_id, fingerprint, display_name, trust_state FROM peers
                 WHERE project_id = ? ORDER BY fingerprint",
            )
            .bind(pid)
            .fetch_all(self.store.pool())
            .await
        } else {
            sqlx::query(
                "SELECT project_id, fingerprint, display_name, trust_state FROM peers
                 ORDER BY project_id, fingerprint",
            )
            .fetch_all(self.store.pool())
            .await
        };
        let rows = match rows {
            Ok(rows) => rows,
            Err(_) => return serde_json::json!({"project_id": project_filter, "peers": []}),
        };
        let endpoints = self.list_peer_endpoints().await.unwrap_or_default();
        let online_list = self.display_online_sessions();
        let peers_online = online_list
            .iter()
            .filter(|(_, pid)| project_filter.is_none_or(|filter| filter == pid))
            .count();
        for row in rows {
            let Ok(row_pid) = row.try_get::<String, _>("project_id") else {
                continue;
            };
            let Ok(fp) = row.try_get::<String, _>("fingerprint") else {
                continue;
            };
            let Ok(trust) = row.try_get::<String, _>("trust_state") else {
                continue;
            };
            let fp_low = fp.to_ascii_lowercase();
            scoped_peer_fps.insert(fp_low.clone());
            let is_online = online_list
                .iter()
                .any(|(f, p)| f.eq_ignore_ascii_case(&fp) && p == &row_pid);
            let (presence_state, last_verified_at_ms) = self.verified_presence(&row_pid, &fp);
            let (transport_path, route) =
                self.policy_fenced_transport_and_route(&row_pid, &fp).await;
            let endpoint_configured = self.peer.direct_sink.has_endpoint(&fp)
                || endpoints.iter().any(|(f, _)| f.eq_ignore_ascii_case(&fp));
            let peer_pending: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM outbox
                 WHERE acked_at IS NULL AND project_id = ? AND LOWER(peer_fp) = LOWER(?)",
            )
            .bind(&row_pid)
            .bind(&fp)
            .fetch_one(self.store.pool())
            .await
            .unwrap_or(0);
            let last_probe_key = format!("probe.last.{row_pid}.{fp_low}");
            let last_probe = self
                .store
                .get_local(&last_probe_key)
                .await
                .ok()
                .flatten()
                .and_then(|v| serde_json::from_str::<serde_json::Value>(&v).ok());
            let last_voucher_at_ms = self
                .store
                .get_local(&format!("peer_relay.{fp_low}.last_voucher_at_ms"))
                .await
                .ok()
                .flatten()
                .and_then(|v| v.trim().parse::<i64>().ok());
            let peer_policy = if let Some(existing) = policy_cache.get(&row_pid) {
                existing.clone()
            } else {
                let summary = self.project_transport_summary(&row_pid).await;
                policy_cache.insert(row_pid.clone(), summary.clone());
                summary
            };
            peers.push(serde_json::json!({
                "project_id": row_pid,
                "fingerprint": fp,
                "display_name": row.try_get::<String, _>("display_name").unwrap_or_default(),
                "trust_state": trust,
                "online": is_online,
                "presence_mode":if crate::peer::server::hosted_ws_only(){"authenticated"}else{"legacy"},
                "presence_state":presence_state,"last_verified_at_ms":last_verified_at_ms,
                "transport_path": transport_path,
                "route": route,
                "transport_mode": peer_policy["mode"],
                "policy_revision": peer_policy["revision"],
                "approved_relays": peer_policy["approved_relays"],
                "endpoint_configured": endpoint_configured,
                "relay_configured": self.peer_relay_url_cached(&fp).is_some(),
                "outbox_pending": usize::try_from(peer_pending.max(0)).unwrap_or(0),
                "last_voucher_at_ms": last_voucher_at_ms,
                "last_probe_status": last_probe.as_ref().and_then(|v| v.get("status").and_then(|v| v.as_u64())),
                "last_probe_latency_ms": last_probe.as_ref().and_then(|v| v.get("latency_ms").and_then(|v| v.as_u64())),
                "last_probe_detail": last_probe.as_ref().and_then(|v| v.get("detail").and_then(|v| v.as_str())),
                "last_probe_at_ms": last_probe.as_ref().and_then(|v| v.get("at_ms").and_then(|v| v.as_i64())),
            }));
        }
        // Per-relay health counters (no raw URLs, no IPs, no secrets).
        let relays: Vec<serde_json::Value> = self
            .relay_telemetry
            .lock()
            .ok()
            .map(|guard| {
                guard
                    .iter()
                    .filter(|e| project_filter.is_none_or(|pid| e.project_id == pid))
                    .map(|e| {
                        serde_json::json!({
                            "project_id": e.project_id,
                            "route": e.route,
                            "peer_fp": e.peer_fp,
                            "mode": e.mode,
                            "ws_frames": e.ws_frames,
                            "drain_requests": e.drain_requests,
                            "failures": e.failures,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let cooldowns: Vec<serde_json::Value> = self
            .sink()
            .map(|sink| {
                sink.active_cooldowns()
                    .into_iter()
                    .filter(|(fp, _, _, _)| {
                        project_filter.is_none() || scoped_peer_fps.contains(fp)
                    })
                    .map(|(fp, route, last_error, retry_in_ms)| {
                        serde_json::json!({
                            "peer_fp": fp,
                            "route": route,
                            "last_error": last_error,
                            "retry_in_ms": retry_in_ms,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let relay_inbound_evidence: Vec<_> = self
            .relay_inbound_evidence
            .lock()
            .ok()
            .map(|entries| {
                entries
                    .iter()
                    .filter(|e| project_filter.is_none_or(|pid| e.project_id == pid))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let recent_delivery_evidence: Vec<_> = self
            .recent_flow_events(project_filter)
            .into_iter()
            .rev()
            .filter(|ev| ev.delivery_evidence.is_some())
            .take(64)
            .collect();
        let scoped_offline_server_only = project_filter.is_some_and(|pid| {
            self.project_relay_is_offline(pid)
                && scoped_policy
                    .as_ref()
                    .and_then(|p| p.get("mode").and_then(serde_json::Value::as_str))
                    == Some("server_only")
        });
        let report_transport_state = if scoped_offline_server_only {
            "offline_outbox"
        } else {
            transport_name(state)
        };
        serde_json::json!({
            "project_id": project_filter,
            "transport_state": report_transport_state,
            "transport_policy": scoped_policy,
            "relay_inbound_evidence": relay_inbound_evidence,
            "recent_delivery_evidence": recent_delivery_evidence,
            "delivery_evidence_scope": "node_local_observations_not_end_to_end_receipts",
            "online_semantics": "established_session_transport_status_not_message_delivery",
            "relay_inbound_evidence_scope": "node_local_attempts_since_start_not_unique_messages",
            "relay_receive_policy": if crate::peer::server::relay_poll_only() { "http_poll_only" } else { "ws_preferred" },
            "transport_kind": kind.map(TransportKind::as_str),
            "peers_online": peers_online,
            "outbox_pending": pending,
            "peers": peers,
            "relays": relays,
            "cooldowns": cooldowns,
            "checked_at_ms": now,
        })
    }

    pub(crate) async fn local_display_name(&self) -> Option<String> {
        self.store
            .get_local("alias")
            .await
            .ok()
            .flatten()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }

    pub(crate) async fn local_github_username(&self) -> Option<String> {
        self.store
            .get_local("local_github_username")
            .await
            .ok()
            .flatten()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }

    /// Resolve a human-readable display name for `fp` in `project_id`, falling back to `fp`.
    pub async fn resolve_display_name(&self, project_id: &str, fp: &str) -> String {
        if fp.eq_ignore_ascii_case(&self.device_fp) {
            return self
                .local_display_name()
                .await
                .unwrap_or_else(|| self.device_fp.clone());
        }
        if let Ok(Some(name)) = sqlx::query_scalar::<_, String>(
            "SELECT display_name FROM peers
             WHERE project_id = ? AND LOWER(fingerprint) = LOWER(?) AND trust_state != 'revoked'
             LIMIT 1",
        )
        .bind(project_id)
        .bind(fp)
        .fetch_optional(self.store.pool())
        .await
        {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
        if let Ok(Some(name)) = sqlx::query_scalar::<_, String>(
            "SELECT display_name FROM peers
             WHERE LOWER(fingerprint) = LOWER(?) AND trust_state != 'revoked'
             ORDER BY last_seen_at DESC LIMIT 1",
        )
        .bind(fp)
        .fetch_optional(self.store.pool())
        .await
        {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
        fp.to_owned()
    }

    /// The workspace root, read fresh from the lock.
    ///
    /// A clone rather than a guard: every caller would otherwise hold a read lock
    /// across an await, and a writer waiting behind it would stall the runtime.
    #[must_use]
    pub fn workspace_root(&self) -> Option<PathBuf> {
        self.workspace_root
            .read()
            .ok()
            .and_then(|guard| guard.clone())
    }

    /// Resolve a Git operation once against an explicit durable project binding.
    /// A missing project is accepted only with a single binding (or the legacy
    /// unbound default startup workspace). The guard prevents rebind mid-call.
    pub(crate) async fn git_scope(
        &self,
        project: Option<&str>,
    ) -> Result<GitWorkspaceScope, peerpact_proto::ProtoError> {
        let guard = Arc::clone(&self.git_scope_gate).read_owned().await;
        self.git_scope_with_guard(project, guard).await
    }

    pub(crate) async fn try_git_scope_for_status(
        &self,
        project: &str,
    ) -> Result<GitWorkspaceScope, peerpact_proto::ProtoError> {
        let guard = Arc::clone(&self.git_scope_gate)
            .try_read_owned()
            .map_err(|_| {
                peerpact_proto::ProtoError::new(ErrorCode::RateLimited, "workspace binding is busy")
            })?;
        self.git_scope_with_guard(Some(project), guard).await
    }

    async fn git_scope_with_guard(
        &self,
        project: Option<&str>,
        guard: tokio::sync::OwnedRwLockReadGuard<()>,
    ) -> Result<GitWorkspaceScope, peerpact_proto::ProtoError> {
        use peerpact_proto::ProtoError;
        let requested = project.map(str::trim);
        if requested == Some("") {
            return Err(ProtoError::new(
                ErrorCode::ConsentRequired,
                "project_id must not be empty",
            ));
        }
        let bindings: Vec<(String, String)> = sqlx::query_as(
            "SELECT project_id, abs_root FROM workspace_bindings WHERE device_fp = ? AND is_default = 1 ORDER BY project_id",
        ).bind(&self.device_fp).fetch_all(self.store.pool()).await.map_err(|e| ProtoError::new(ErrorCode::HashMismatch, format!("cannot read workspace binding: {e}")))?;
        let (project_id, root) = if bindings.is_empty() && requested.is_none_or(|p| p == "default")
        {
            (
                "default".to_owned(),
                self.workspace_root().ok_or_else(|| {
                    ProtoError::new(ErrorCode::NotPaired, "no workspace is bound")
                })?,
            )
        } else {
            let mut candidates = bindings
                .iter()
                .filter(|(p, _)| requested.is_none_or(|r| r == p));
            let (p, r) = candidates.next().ok_or_else(|| {
                ProtoError::new(
                    ErrorCode::ConsentRequired,
                    "no local workspace binding for project; bind explicitly",
                )
            })?;
            if candidates.next().is_some() {
                return Err(ProtoError::new(
                    ErrorCode::ConsentRequired,
                    "ambiguous workspace binding; specify exact project_id",
                ));
            }
            (p.clone(), PathBuf::from(r))
        };
        let root = root.canonicalize().map_err(|_| {
            ProtoError::new(ErrorCode::PathEscape, "bound workspace no longer resolves")
        })?;
        if !root.is_dir() {
            return Err(ProtoError::new(
                ErrorCode::PathEscape,
                "bound workspace is not a directory",
            ));
        }
        // A binding inside a larger Git checkout is not authority to mutate
        // the parent repo. Bind the actual repository/worktree root instead.
        let top = git_collab::run_git(&root, &["rev-parse", "--show-toplevel"])?;
        if top.status_ok {
            let resolved_top = PathBuf::from(String::from_utf8_lossy(&top.stdout).trim())
                .canonicalize()
                .ok();
            if resolved_top.as_deref() != Some(root.as_path()) {
                return Err(ProtoError::new(
                    ErrorCode::ConsentRequired,
                    "Git workspace must bind the actual repository/worktree root",
                ));
            }
        }
        Ok(GitWorkspaceScope {
            project_id,
            root,
            _guard: guard,
        })
    }

    /// Return the shared asynchronous mutex for a canonical workspace.
    ///
    /// MCP Git calls and HTTP harness operations must hold this lock across the
    /// complete mutation sequence, including any `spawn_blocking` work.
    #[must_use]
    pub fn git_workspace_lock(&self, root: &Path) -> Arc<tokio::sync::Mutex<()>> {
        let canonical = crate::worktree_lease::LeaseRegistry::common_dir(root)
            .map(PathBuf::from)
            .unwrap_or_else(|_| root.canonicalize().unwrap_or_else(|_| root.to_path_buf()));
        #[cfg(windows)]
        let canonical = PathBuf::from(canonical.as_os_str().to_ascii_lowercase());
        let mut locks = match self.git_workspace_locks.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        Arc::clone(
            locks
                .entry(canonical)
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    /// Whether automatic transitive mesh discovery is enabled for `project_id`.
    /// Missing settings preserve the enabled default; storage failures fail closed.
    #[must_use]
    pub async fn auto_mesh_enabled(&self, project_id: &str) -> bool {
        fn parse(raw: &str) -> Option<bool> {
            match raw.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" | "enabled" => Some(true),
                "0" | "false" | "no" | "off" | "disabled" => Some(false),
                _ => None,
            }
        }

        let project_id = project_id.trim();
        if !project_id.is_empty() && project_id != "default" {
            match self
                .store
                .get_local(&format!("mesh.auto_mesh.{project_id}"))
                .await
            {
                Ok(Some(raw)) => return parse(&raw).unwrap_or(false),
                Ok(None) => {}
                Err(_) => return false,
            }
        }
        match self.store.get_local("mesh.auto_mesh").await {
            Ok(Some(raw)) => parse(&raw).unwrap_or(false),
            Ok(None) => true,
            Err(_) => false,
        }
    }

    pub(crate) async fn harness_git_permission_mode(
        &self,
        project_id: &str,
    ) -> Result<String, peerpact_proto::ProtoError> {
        let mut candidates = Vec::new();
        if project_id != "default" {
            candidates.push(format!("harness.permissions.{project_id}"));
        }
        candidates.push("harness.permissions".to_owned());

        for key in candidates {
            let raw = self.store.get_local(&key).await.map_err(|err| {
                peerpact_proto::ProtoError::new(
                    ErrorCode::HashMismatch,
                    format!("cannot read harness permissions: {err}"),
                )
            })?;
            let Some(raw) = raw else { continue };
            let value: Value = serde_json::from_str(&raw).map_err(|err| {
                peerpact_proto::ProtoError::new(
                    ErrorCode::HashMismatch,
                    format!("invalid harness permissions: {err}"),
                )
            })?;
            return Ok(value
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("auto")
                .to_owned());
        }
        Ok("auto".to_owned())
    }

    /// Enforce harness permissions before a direct Git or harness mutation.
    ///
    /// In `strict_lease` mode, supplied paths must each have a live lease held by
    /// this device. Operations without a path list require at least one live local
    /// lease in the project. Missing settings retain the historical `auto` mode.
    ///
    /// # Errors
    ///
    /// Returns `ConsentRequired` with `harness_read_only` or
    /// `strict_lease_required`, `LeaseHeld` for a conflicting lease, or
    /// `HashMismatch` when permission/lease state cannot be read.
    pub async fn enforce_git_mutation_permissions(
        &self,
        project_id: Option<&str>,
        rel_paths: &[String],
    ) -> Result<(), peerpact_proto::ProtoError> {
        let root = self.workspace_root();
        self.enforce_git_permissions_at(project_id.unwrap_or("default"), root.as_deref(), rel_paths)
            .await
    }

    pub(crate) async fn enforce_git_permissions_at(
        &self,
        project_id: &str,
        root: Option<&Path>,
        rel_paths: &[String],
    ) -> Result<(), peerpact_proto::ProtoError> {
        let mode = self.harness_git_permission_mode(project_id).await?;

        if mode == "read_only" {
            return Err(peerpact_proto::ProtoError::new(
                ErrorCode::ConsentRequired,
                "harness_read_only: Git mutations are disabled",
            ));
        }
        if mode != "strict_lease" {
            return Ok(());
        }

        let now = peerpact_store::now_ms();
        if rel_paths.is_empty() {
            let holders = sqlx::query_scalar::<_, String>(
                "SELECT holder_fp FROM file_leases
                 WHERE project_id = ? AND expires_at > ?",
            )
            .bind(project_id)
            .bind(now)
            .fetch_all(self.store.pool())
            .await
            .map_err(|err| {
                peerpact_proto::ProtoError::new(
                    ErrorCode::HashMismatch,
                    format!("cannot verify strict_lease state: {err}"),
                )
            })?;
            if holders.iter().any(|holder| holder == &self.device_fp) {
                return Ok(());
            }
            return Err(peerpact_proto::ProtoError::new(
                ErrorCode::ConsentRequired,
                "strict_lease_required: an active local lease is required",
            ));
        }

        for raw_path in rel_paths {
            let canonical = Self::canonical_lease_path_at(root, raw_path)?;
            let lease = self
                .store
                .lease_get(project_id, &canonical)
                .await
                .map_err(|err| {
                    peerpact_proto::ProtoError::new(
                        ErrorCode::HashMismatch,
                        format!("cannot verify strict_lease state: {err}"),
                    )
                })?;
            match lease {
                Some(lease) if lease.expires_at > now && lease.holder_fp == self.device_fp => {}
                Some(lease) if lease.expires_at > now => {
                    return Err(peerpact_proto::ProtoError::new(
                        ErrorCode::LeaseHeld,
                        format!(
                            "strict_lease_required: {canonical} is held by {}",
                            lease.holder_fp
                        ),
                    ));
                }
                _ => {
                    return Err(peerpact_proto::ProtoError::new(
                        ErrorCode::ConsentRequired,
                        format!(
                            "strict_lease_required: an active local lease is required for {canonical}"
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Validate `raw` against workspace path policy (when bound) and return its
    /// canonical forward-slash lease key.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::PathEscape`], [`ErrorCode::PathConflict`],
    /// [`ErrorCode::SymlinkRefused`], or [`ErrorCode::ConsentRequired`] when
    /// `raw` violates workspace or protocol lease-key policy.
    pub fn canonical_lease_path(&self, raw: &str) -> Result<String, peerpact_proto::ProtoError> {
        let root = self.workspace_root();
        Self::canonical_lease_path_at(root.as_deref(), raw)
    }

    pub(crate) fn canonical_lease_path_at(
        root: Option<&Path>,
        raw: &str,
    ) -> Result<String, peerpact_proto::ProtoError> {
        if let Some(root) = root {
            let target = validate_rel_path(root, raw)?;
            let rel_resolved = target.strip_prefix(root).map_err(|_| {
                peerpact_proto::ProtoError::new(
                    ErrorCode::PathEscape,
                    "path escaped workspace root",
                )
            })?;
            let cfg = load_config(root).unwrap_or_default();
            let rel_posix = rel_resolved
                .components()
                .filter_map(|component| match component {
                    Component::Normal(seg) => Some(seg.to_string_lossy()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("/");
            if peerpact_sync::is_git_internal_path(rel_resolved)
                || peerpact_sync::is_secret_path(rel_resolved, &cfg)
                || cfg.is_excluded(&rel_posix)
            {
                return Err(peerpact_proto::ProtoError::new(
                    ErrorCode::ConsentRequired,
                    format!("{rel_posix} is blocked by workspace path policy"),
                ));
            }
        }
        peerpact_proto::canonical_lease_key(raw)
    }

    /// The workspace root persisted in `workspace_bindings`, if it still exists.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query fails.
    pub async fn load_persisted_workspace(&self) -> Result<Option<PathBuf>, StoreError> {
        let row: Option<(String,)> = sqlx::query_as(
            "SELECT abs_root FROM workspace_bindings
             WHERE device_fp = ? AND is_default = 1
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(&self.device_fp)
        .fetch_optional(self.store.pool())
        .await?;
        Ok(row
            .map(|(root,)| PathBuf::from(root))
            .filter(|path| path.is_dir()))
    }

    /// Replace the workspace root.
    ///
    /// Called by `peerpact_workspace_bind` and by startup, so every handler that
    /// consults the root sees the same value without a restart.
    pub fn set_workspace_root(&self, root: Option<PathBuf>) {
        if let Ok(mut guard) = self.workspace_root.write() {
            *guard = root;
        }
    }

    /// Install the outbound transport.
    pub fn set_sink(&self, sink: Arc<dyn FrameSink>) {
        if let Ok(mut guard) = self.peer.sink.lock() {
            *guard = Some(sink);
        }
        if let Ok(mut cooldowns) = self.peer.outbox_retry_until_ms.lock() {
            cooldowns.clear();
        }
        self.peer.outbox_reset_backoff.store(true, Ordering::SeqCst);
    }

    /// The installed outbound transport, if any.
    #[must_use]
    pub fn sink(&self) -> Option<Arc<dyn FrameSink>> {
        self.peer.sink.lock().ok().and_then(|guard| guard.clone())
    }

    /// Record the transport state the surfaces reached.
    pub fn set_transport_state(&self, state: TransportState) {
        if let Ok(mut guard) = self.peer.transport.lock() {
            *guard = (state, state.kind());
        }
    }

    /// Mark the peer surface as listening.
    pub fn set_listening(&self, listening: bool) {
        self.peer.listening.store(listening, Ordering::SeqCst);
    }

    /// Whether the peer TCP listener is currently bound and listening.
    #[must_use]
    pub fn is_listening(&self) -> bool {
        self.peer.listening.load(Ordering::SeqCst)
    }

    /// The transport state and the path behind it.
    #[must_use]
    pub fn transport_state(&self) -> (TransportState, Option<TransportKind>) {
        self.peer
            .transport
            .lock()
            .map(|guard| *guard)
            .unwrap_or((TransportState::OfflineOutbox, None))
    }

    /// Whether `peer_fp` is currently unreachable due to a failed outbound
    /// delivery attempt or an open transport circuit breaker.
    #[must_use]
    pub(crate) fn is_peer_delivery_offline(&self, peer_fp: &str) -> bool {
        let key = peer_fp.trim().to_ascii_lowercase();
        if key.is_empty() {
            return false;
        }
        let failed = self
            .peer
            .delivery_failed_peers
            .lock()
            .ok()
            .is_some_and(|set| set.contains(&key));
        if failed {
            return true;
        }
        self.sink()
            .is_some_and(|sink| sink.is_peer_circuit_open(&key))
    }

    /// Resolve the non-blocking active transport path label for `(project_id, peer_fp)`.
    #[must_use]
    pub fn peer_transport_path(&self, project_id: &str, peer_fp: &str) -> &'static str {
        if self.kill_switch.is_engaged() {
            return "offline_outbox";
        }
        let established_for_project = self
            .peer
            .state
            .lock()
            .ok()
            .and_then(|state| {
                state
                    .sessions
                    .get(peer_fp)
                    .or_else(|| {
                        state
                            .sessions
                            .iter()
                            .find(|(fp, _)| fp.eq_ignore_ascii_case(peer_fp))
                            .map(|(_, s)| s)
                    })
                    .map(|s| s.state == SessionState::Established && s.project_id == project_id)
            })
            .unwrap_or(false);
        if !established_for_project || self.is_peer_delivery_offline(peer_fp) {
            return "offline_outbox";
        }
        if let Some(sink) = self.sink() {
            return sink
                .peer_transport_path(peer_fp)
                .unwrap_or("offline_outbox");
        }
        if self.peer.direct_sink.has_endpoint(peer_fp) {
            return "direct_tcp";
        }
        match self.transport_state().0 {
            TransportState::TunnelWsHttp => "direct_tcp",
            TransportState::RelayWsHttp => "relay_ws_http",
            TransportState::OfflineOutbox => "offline_outbox",
        }
    }

    fn fence_display_path(
        policy: &crate::project_transport_policy::ProjectTransportPolicy,
        project_id: &str,
        transport: &'static str,
        configured_relay_url: Option<&str>,
        has_relay_token: bool,
    ) -> (&'static str, &'static str) {
        use crate::project_transport_policy::{DeploymentMode, ResolvedPath};
        let approved_shared_relay = has_relay_token
            && configured_relay_url.is_some_and(|url| {
                policy
                    .require_path(
                        project_id,
                        policy.revision(),
                        ResolvedPath::Relay { local_base: url },
                    )
                    .is_ok()
            });
        match policy.deployment() {
            DeploymentMode::P2pOnly => {
                if transport == "direct_tcp" {
                    ("direct_tcp", "direct_tcp")
                } else {
                    ("offline_outbox", "offline_outbox")
                }
            }
            DeploymentMode::ServerOnly { .. } => {
                if transport != "offline_outbox" && approved_shared_relay {
                    ("relay_ws_http", "shared_relay")
                } else {
                    ("offline_outbox", "offline_outbox")
                }
            }
            DeploymentMode::Hybrid { .. } => {
                if transport == "direct_tcp" {
                    ("direct_tcp", "direct_tcp")
                } else if transport == "relay_ws_http" && approved_shared_relay {
                    ("relay_ws_http", "shared_relay")
                } else {
                    ("offline_outbox", "offline_outbox")
                }
            }
        }
    }

    pub(crate) async fn policy_fenced_transport_and_route(
        &self,
        project_id: &str,
        peer_fp: &str,
    ) -> (&'static str, &'static str) {
        let mut transport = self.peer_transport_path(project_id, peer_fp);
        let mut route = self.peer_route(project_id, peer_fp);
        let relay_offline = self.project_relay_is_offline(project_id);
        if transport == "relay_ws_http" && relay_offline {
            transport = "offline_outbox";
            route = "offline_outbox";
        }
        match crate::project_transport_policy::load_runtime(&self.store, project_id).await {
            Ok(None) => (transport, route),
            Err(_) => ("offline_outbox", "offline_outbox"),
            Ok(Some(policy)) => {
                if matches!(
                    policy.deployment(),
                    crate::project_transport_policy::DeploymentMode::ServerOnly { .. }
                ) && relay_offline
                {
                    return ("offline_outbox", "offline_outbox");
                }
                let relay_url = std::env::var("PEERPACT_RELAY_URL").ok();
                let has_relay_token = std::env::var("PEERPACT_RELAY_TOKEN")
                    .ok()
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|t| !t.is_empty());
                Self::fence_display_path(
                    &policy,
                    project_id,
                    transport,
                    relay_url.as_deref().map(str::trim),
                    has_relay_token,
                )
            }
        }
    }

    /// Record one structural [`FlowEvent`] into the bounded in-memory ring buffer.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_flow_event(
        &self,
        project_id: &str,
        kind: &str,
        from_fp: &str,
        to_fp: Option<&str>,
        channel: Option<&str>,
        summary: &str,
        ref_id: Option<&str>,
        transport_path: &str,
        tags: Vec<String>,
    ) {
        let delivery_evidence = match kind {
            "frame_queued" => Some(DeliveryEvidence::LocalQueued),
            "frame_deferred" => Some(DeliveryEvidence::DeferredLocal),
            "frame_denied" => Some(DeliveryEvidence::RecipientRejectedLocal),
            _ => None,
        };
        self.record_flow_event_with_evidence(
            project_id,
            kind,
            from_fp,
            to_fp,
            channel,
            summary,
            ref_id,
            transport_path,
            tags,
            delivery_evidence,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn record_flow_event_with_evidence(
        &self,
        project_id: &str,
        kind: &str,
        from_fp: &str,
        to_fp: Option<&str>,
        channel: Option<&str>,
        summary: &str,
        ref_id: Option<&str>,
        transport_path: &str,
        tags: Vec<String>,
        delivery_evidence: Option<DeliveryEvidence>,
    ) {
        let seq_u64 = self.peer.flow_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let seq = i64::try_from(seq_u64).unwrap_or(i64::MAX);
        let ts_ms = peerpact_store::now_ms();
        let ev = FlowEvent {
            id: format!("flow:{seq}"),
            seq,
            ts_ms,
            project_id: project_id.to_owned(),
            kind: kind.to_owned(),
            from_fp: from_fp.to_owned(),
            to_fp: to_fp.map(str::to_owned),
            channel: channel.map(str::to_owned),
            summary: summary.to_owned(),
            delivery_evidence,
            ref_id: ref_id.map(str::to_owned),
            transport_path: transport_path.to_owned(),
            tags,
        };
        if let Ok(mut guard) = self.peer.flow_events.lock() {
            while guard.len() >= FLOW_RING_CAPACITY {
                guard.pop_front();
            }
            guard.push_back(ev);
        }
        if kind == "frame_sent"
            && matches!(
                delivery_evidence,
                Some(
                    DeliveryEvidence::RelayAccepted
                        | DeliveryEvidence::PeerAckUnverified
                        | DeliveryEvidence::RecipientPersistedLocal
                )
            )
        {
            let _ui_ev = self.notify_ui(
                project_id,
                "board",
                "board.delivery",
                ref_id.map(str::to_owned),
                false,
                None,
            );
        }
    }

    /// Snapshot structural [`FlowEvent`]s from the ring buffer, optionally scoped by `project_filter`.
    #[must_use]
    pub fn recent_flow_events(&self, project_filter: Option<&str>) -> Vec<FlowEvent> {
        let filter = project_filter.map(str::trim).filter(|s| !s.is_empty());
        let Ok(guard) = self.peer.flow_events.lock() else {
            return Vec::new();
        };
        guard
            .iter()
            .filter(|ev| filter.is_none_or(|pid| ev.project_id == pid))
            .cloned()
            .collect()
    }

    pub(crate) fn mem_last_seen_at(&self, project_id: &str, peer_fp: &str) -> Option<i64> {
        let key = (project_id.to_owned(), peer_fp.to_ascii_lowercase());
        self.peer
            .last_seen_ms
            .lock()
            .ok()
            .and_then(|map| map.get(&key).copied())
    }

    pub(crate) fn hosted_wss_ready(&self, project: &str) -> bool {
        self.relay_telemetry.lock().is_ok_and(|entries| {
            entries.iter().any(|e| {
                e.project_id == project
                    && e.route == "shared_relay"
                    && e.peer_fp.is_none()
                    && e.mode == "wss"
            })
        })
    }

    pub(crate) async fn restore_verified_presence(&self) {
        let Ok(rows)=sqlx::query_as::<_,(String,String)>("SELECT k,v FROM local_device WHERE k LIKE 'verified-seen.v1.%' ORDER BY CAST(v AS INTEGER) DESC LIMIT 1024").fetch_all(self.store.pool()).await else{return;};
        if let Ok(mut map) = self.peer.verified_seen_ms.lock() {
            for (key, raw) in rows {
                if let Ok(at) = raw.parse::<i64>() {
                    if at >= 0 {
                        map.insert(key, at);
                    }
                }
            }
        }
    }

    pub(crate) fn verified_presence(
        &self,
        project: &str,
        peer: &str,
    ) -> (&'static str, Option<i64>) {
        let Some(pin) = self
            .live_peer_session_status(peer)
            .filter(|s| s.has_session && !s.revoked && s.project_id == project)
        else {
            return ("unknown", None);
        };
        let key = crate::adaptive_probe::verified_key(project, &pin.identity.signing_key);
        let now = peerpact_store::now_ms();
        let at = self
            .peer
            .verified_seen_ms
            .lock()
            .ok()
            .and_then(|m| m.get(&key).copied())
            .filter(|at| *at >= 0 && *at <= now);
        (crate::adaptive_probe::presence_state(at, now), at)
    }

    pub(crate) fn display_online_sessions(&self) -> Vec<(String, String)> {
        let sessions = self.online_sessions();
        if !crate::peer::server::hosted_ws_only() {
            return sessions;
        }
        sessions
            .into_iter()
            .filter(|(fp, project)| self.verified_presence(project, fp).0 == "recent")
            .collect()
    }

    pub(crate) async fn touch_peer_last_seen(&self, project_id: &str, peer_fp: &str) {
        let now = peerpact_store::now_ms();
        let key = (project_id.to_owned(), peer_fp.to_ascii_lowercase());
        let verified_key = self
            .live_peer_session_status(peer_fp)
            .filter(|s| s.has_session && !s.revoked && s.project_id == project_id)
            .map(|s| crate::adaptive_probe::verified_key(project_id, &s.identity.signing_key));
        if let Some(ref vk) = verified_key {
            if let Ok(mut map) = self.peer.verified_seen_ms.lock() {
                if map.len() > 1024 {
                    map.clear();
                }
                map.insert(vk.clone(), now);
            }
        }
        if let Ok(mut map) = self.peer.last_seen_ms.lock() {
            if map.len() > 1024 {
                map.clear();
            }
            map.insert(key.clone(), now);
        }
        let should_write_db = {
            let Ok(mut db_map) = self.peer.last_seen_db_ms.lock() else {
                return;
            };
            let prev = db_map.get(&key).copied();
            if prev.is_none_or(|ts| now.saturating_sub(ts) >= 5_000) {
                if db_map.len() > 1024 {
                    db_map.clear();
                }
                db_map.insert(key, now);
                true
            } else {
                false
            }
        };
        if should_write_db {
            if let Some(vk) = verified_key {
                if let Err(err) = self.store.set_local(&vk, &now.to_string()).await {
                    tracing::debug!(error=%err,"authenticated peer presence persistence deferred");
                }
            }
            let _updated = sqlx::query(
                "UPDATE peers SET last_seen_at = ?
                 WHERE project_id = ? AND LOWER(fingerprint) = LOWER(?)",
            )
            .bind(now)
            .bind(project_id)
            .bind(peer_fp)
            .execute(self.store.pool())
            .await;
        }
    }

    /// The peers with an established session that are not delivery-offline.
    #[must_use]
    pub fn peers_online(&self) -> usize {
        self.display_online_sessions().len()
    }

    /// The project each live session belongs to, keyed by peer fingerprint.
    ///
    /// `peerpact_peer_list` needs this to say which project a peer is online *for*: a
    /// node can be paired with the same person in two projects, and a bare
    /// `peers_online` count would not tell an operator which of them is live.
    #[must_use]
    pub fn online_sessions(&self) -> Vec<(String, String)> {
        if self.kill_switch.is_engaged() {
            return Vec::new();
        }
        let candidates: Vec<(String, String)> = self
            .peer
            .state
            .lock()
            .map(|state| {
                state
                    .sessions
                    .iter()
                    .filter(|(_, session)| session.state == SessionState::Established)
                    .map(|(fingerprint, session)| (fingerprint.clone(), session.project_id.clone()))
                    .collect()
            })
            .unwrap_or_default();
        candidates
            .into_iter()
            .filter(|(fp, _)| !self.is_peer_delivery_offline(fp))
            .collect()
    }

    /// The project a boost session belongs to, or `default` when it is unknown.
    ///
    /// A boost frame carries its project so the receiver can file the conclusion
    /// under the right one. The id is the only thing a tool call names, so the
    /// project has to be read back out of the row that the update just touched —
    /// and a missing row must not turn a successful state change into an error,
    /// hence the default rather than a `Result`.
    pub async fn project_of_boost(&self, boost_id: &str) -> String {
        let row = sqlx::query("SELECT project_id FROM boost_sessions WHERE boost_id = ?")
            .bind(boost_id)
            .fetch_optional(self.store.pool())
            .await;
        match row {
            Ok(Some(row)) => {
                use sqlx::Row;
                row.try_get::<String, _>("project_id")
                    .unwrap_or_else(|_| "default".to_owned())
            }
            _ => "default".to_owned(),
        }
    }

    /// The project the node is currently talking about.
    ///
    /// With no live session there is nothing to infer from, and a frame still has
    /// to name a project to be sealed, so the default project is used. This is a
    /// best-effort label, not an authorisation: the receiver only applies a frame
    /// when the sender is paired for that project.
    #[must_use]
    pub fn active_project(&self) -> String {
        self.peer
            .state
            .lock()
            .ok()
            .and_then(|state| {
                state
                    .sessions
                    .values()
                    .find(|session| session.state == SessionState::Established)
                    .map(|session| session.project_id.clone())
            })
            .unwrap_or_else(|| "default".to_owned())
    }

    /// Dispatch one tool call by name.
    #[must_use]
    pub async fn call(&self, name: &str, args: &Value) -> Value {
        let Some(spec) = mcp::find(name) else {
            return mcp::err(
                ErrorCode::VersionUnsupported,
                format!("no such tool: {name}"),
            );
        };

        for required in spec.required {
            let present = args
                .get(*required)
                .map(|value| !value.is_null())
                .unwrap_or(false)
                || args
                    .get("args")
                    .and_then(|extra| extra.get(*required))
                    .map(|value| !value.is_null())
                    .unwrap_or(false);
            if !present {
                return mcp::err_with_hint(
                    ErrorCode::ConsentRequired,
                    format!("{} requires '{required}'", spec.name),
                    format!("call {} with {required} set", spec.name),
                );
            }
        }

        let result = match name {
            "peerpact_status" => self.status(args).await,
            "peerpact_pair_create" => self.pair_create(args).await,
            "peerpact_pair_join" => self.pair_join(args).await,
            "peerpact_pair_approve" => self.pair_approve(args).await,
            "peerpact_pair_revoke" => self.pair_revoke(args).await,
            "peerpact_peer_list" => self.peer_list(args).await,
            "peerpact_board_post" => self.board_post(args).await,
            "peerpact_board_read" => self.board_read(args).await,
            "peerpact_board_search" => self.board_search(args).await,
            "peerpact_channel_list" => self.channel_list(args).await,
            "peerpact_channel_join" => self.channel_join(args).await,
            "peerpact_wait" => self.wait(args).await,
            "peerpact_inbox" => self.inbox(args).await,
            "peerpact_task_propose" => self.task_propose(args).await,
            "peerpact_task_accept" => self.task_transition(args, "accepted").await,
            "peerpact_task_decline" => self.task_transition(args, "declined").await,
            "peerpact_task_update" => self.task_update(args).await,
            "peerpact_task_submit" => self.task_transition(args, "submitted").await,
            "peerpact_task_verify" => self.task_transition(args, "verified").await,
            "peerpact_boost_request" => self.boost_request(args).await,
            "peerpact_boost_round" => self.boost_round(args).await,
            "peerpact_boost_conclude" => self.boost_conclude(args).await,
            "peerpact_artifact_transfer" => crate::artifact_transfer::tool(self, args).await,
            "peerpact_file_send" => self.file_send(args).await,
            "peerpact_file_fetch" => self.file_fetch(args),
            "peerpact_blob_list" => self.blob_list(),
            "peerpact_blob_verify" => self.blob_verify(args),
            "peerpact_workspace_bind" => self.workspace_bind(args).await,
            "peerpact_workspace_status" => self.workspace_status().await,
            "peerpact_sync_now" => self.sync_now().await,
            "peerpact_lease_acquire" => self.lease_acquire(args).await,
            "peerpact_lease_release" => self.lease_release(args).await,
            "peerpact_conflict_list" => self.conflict_list(),
            "peerpact_conflict_resolve" => self.conflict_resolve(args),
            "peerpact_env_doctor" => self.env_doctor(args).await,
            "peerpact_env_bootstrap" => self.env_bootstrap(args).await,
            "peerpact_telemetry_report" => self.telemetry_report(args).await,
            "peerpact_diagnostics" => self.diagnostics().await,
            "peerpact_audit_tail" => self.audit_tail(args).await,
            "peerpact_kill_switch" => self.kill_switch(args).await,
            "peerpact_probe" => self.probe(args).await,
            "peerpact_connection_report" => {
                self.connection_report(str_arg(args, "project_id").map(|s| s.trim()))
                    .await
            }
            "peerpact_reconnect_peer" => {
                let peer_fp = str_arg(args, "peer_fp").unwrap_or_default().to_owned();
                let project_id = str_arg(args, "project_id");
                let timeout_ms = value_arg(args, "timeout_ms")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(5000);
                match self
                    .reconnect_peer(&peer_fp, project_id.map(|s| s.trim()), timeout_ms)
                    .await
                {
                    Ok(value) => value,
                    Err(code) => mcp::err(code, "reconnect failed"),
                }
            }
            "peerpact_update_peer_route" => {
                let peer_fp = str_arg(args, "peer_fp").unwrap_or_default().to_owned();
                let endpoint = str_arg(args, "endpoint").map(|s| s.trim());
                let relay_url = str_arg(args, "relay_url").map(|s| s.trim());
                // Distinguish absent vs null: endpoint/relay_url missing -> None; present null -> Some(None); present value -> Some(Some(v)).
                let endpoint = match args.get("endpoint") {
                    Some(Value::Null) => Some(None),
                    Some(_) => endpoint.map(Some),
                    None => None,
                };
                let relay_url = match args.get("relay_url") {
                    Some(Value::Null) => Some(None),
                    Some(_) => relay_url.map(Some),
                    None => None,
                };
                match self.update_peer_route(&peer_fp, endpoint, relay_url).await {
                    Ok(value) => value,
                    Err(code) => mcp::err(code, "update route failed"),
                }
            }
            "peerpact_announce_tunnel_url" => {
                let url = str_arg(args, "effective_url")
                    .unwrap_or_default()
                    .to_owned();
                let count = self.announce_tunnel_url(&url).await;
                mcp::ok(json!({"subscribed_peers": count}))
            }
            "peerpact_unregister_peer_relay" => {
                let peer_fp = str_arg(args, "peer_fp").unwrap_or_default().to_owned();
                self.unregister_peer_relay(&peer_fp);
                mcp::ok(
                    json!({"peer_fp": peer_fp.trim().to_ascii_lowercase(), "unregistered": true}),
                )
            }
            "peerpact_goal_create" => self.goal_create_tool(args).await,
            "peerpact_goal_list" => self.goal_list_tool(args).await,
            "peerpact_workflow_run" => self.workflow_run_tool(args).await,
            "peerpact_workflow_status" => self.workflow_status_tool(args).await,
            "peerpact_git_status" => self.git_status_tool(args).await,
            "peerpact_git_diff" => self.git_diff_tool(args).await,
            "peerpact_git_branch" => self.git_branch_tool(args).await,
            "peerpact_git_commit" => self.git_commit_tool(args).await,
            "peerpact_git_sync" => self.git_sync_tool(args).await,
            "peerpact_auth_export" => self.auth_export_tool(args).await,
            "peerpact_auth_import" => self.auth_import_tool(args).await,
            _ => mcp::err(
                ErrorCode::VersionUnsupported,
                format!("tool {name} is declared but not implemented"),
            ),
        };
        if mcp::is_ok(&result) {
            if let Some(panel) = local_mutation_panel(name) {
                let project_id = str_arg(args, "project_id")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("default");
                let _ui_event = self.notify_ui(project_id, panel, name, None, false, None);
            }
        }
        result
    }

    async fn status(&self, args: &Value) -> Value {
        let project_id = str_arg(args, "project_id")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default");
        let local_tags = crate::member_tags::load_local_member_tags(&self.store, project_id)
            .await
            .map(|r| r.tags)
            .unwrap_or_default();
        let engaged = self.kill_switch.is_engaged();
        let (state, kind) = self.effective_transport_state();
        mcp::ok(json!({
            "device_fp": self.device_fp,
            "project_id": project_id,
            "local_tags": local_tags,
            "killed": engaged,
            "transport": kind.map(TransportKind::as_str),
            "transport_state": transport_name(state),
            "peers_online": self.peers_online(),
            "workspace_bound": self.workspace_root().is_some(),
            "listening": self.peer.listening.load(Ordering::SeqCst),
            "dropped_events": self.events.dropped_events(),
            "ports": {
                "mcp": self.ports.mcp_addr(),
                "peer": self.ports.peer_bind_addr().ok().map(|addr| addr.to_string()),
                "metrics": self.ports.metrics_addr(),
            },
            "tools": TOOLS.len(),
            "limits": {
                "msg_per_min_per_peer": MSG_PER_MIN_PER_PEER,
                "msg_per_hour_per_project": MSG_PER_HOUR_PER_PROJECT,
            },
        }))
    }

    async fn pair_create(&self, args: &Value) -> Value {
        let Ok(_call) = self.peer.pairing_call.try_lock() else {
            return mcp::err(
                ErrorCode::PathConflict,
                "another pairing call is in progress",
            );
        };
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        let role = str_arg(args, "role").unwrap_or("observer").to_owned();
        if !matches!(role.as_str(), "owner" | "collaborator" | "observer") {
            return mcp::err(
                ErrorCode::PathConflict,
                format!("unknown role {role}; expected owner, collaborator or observer"),
            );
        }
        let code = PairCode::generate();
        let now = peerpact_store::now_ms();
        let expires_at =
            now.saturating_add((peerpact_crypto::PAIR_CODE_TTL_S as i64).saturating_mul(1000));

        // The host does not know the joiner's fingerprint yet — that is the whole
        // point of a first pairing — so a zero fingerprint stands in. The real one
        // replaces it in the transcript the moment the joiner's request arrives.
        let pending = match PendingPairing::start_host(
            code.as_str(),
            &project_id,
            &self.identity,
            &Fingerprint::from_bytes([0u8; peerpact_crypto::FINGERPRINT_BYTES]),
            now,
        ) {
            Ok(pending) => pending,
            Err(code) => return mcp::err(code, "could not start a pairing exchange"),
        };
        let own_share = match pending.own_share() {
            Ok(share) => hex::encode(share),
            Err(code) => return mcp::err(code, "could not read the SPAKE2 share"),
        };

        let session = PairingSession {
            code: code.as_str().to_owned(),
            project_id: project_id.clone(),
            expires_at_ms: expires_at,
            attempts: 0,
            max_attempts: u32::from(peerpact_crypto::PAIR_MAX_ATTEMPTS),
            github: None,
            peer_fp: None,
        };
        let mut body = session.summary();
        if let Ok(mut state) = self.peer.state.lock() {
            state.codes.prune(now);
            state.codes.insert(session);
            state
                .code_roles
                .insert(code.as_str().to_owned(), role.clone());
            state.pending = Some(pending);
            state.next_role = role.clone();
            state.host_request = None;
        }
        if let Err(err) = self.clear_local_key(KEY_PAIR_HOST_REQUEST).await {
            return store_error(err);
        }
        if let Err(err) = self.persist_host_sessions().await {
            return store_error(err);
        }
        self.notify_relay_projects();
        if let Some(object) = body.as_object_mut() {
            object.insert("host_fp".to_owned(), Value::String(self.device_fp.clone()));
            object.insert("spake2_share".to_owned(), Value::String(own_share));
            object.insert("role".to_owned(), Value::String(role));
            object.insert(
                "identity".to_owned(),
                serde_json::to_value(self.public_identity()).unwrap_or(Value::Null),
            );
            object.insert(
                "note".to_owned(),
                Value::String(
                    "read the code out of band; the joiner runs peerpact_pair_join and sends \
                     its PairingRequest over the relay, and this node answers automatically"
                        .to_owned(),
                ),
            );
        }
        mcp::ok(body)
    }

    async fn pair_join_round(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let raw = str_arg(args, "code").unwrap_or_default();
        let code = match code_from_str(raw) {
            Ok(code) => code,
            Err(err) => {
                return mcp::err_with_hint(
                    ErrorCode::NotPaired,
                    err,
                    "re-read the six-character code from the other peer",
                );
            }
        };
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();

        // Two shapes share this tool. Without `response` it is the joiner's *first*
        // round: it starts the exchange and reports the share the host needs. With
        // `response` — passed explicitly, or deposited by the relay client while the
        // tool was not running — it is the second round: the host has answered, and
        // this completes the exchange. Splitting them is what lets the tool work with
        // no assumption about which side can reach the other.
        let deposited = || {
            self.peer
                .state
                .lock()
                .ok()
                .and_then(|state| state.pairing_response.clone())
        };
        let answered: Option<PairingResponse> = match str_arg(args, "response") {
            Some(raw) => match serde_json::from_str(raw) {
                Ok(response) => Some(response),
                Err(_) => {
                    return mcp::err(
                        ErrorCode::HashMismatch,
                        "the host's response is not a pairing response",
                    );
                }
            },
            None if value_arg(args, "host_fp").is_some() => None,
            None => deposited(),
        };
        let Some(response) = answered else {
            let now = peerpact_store::now_ms();
            let mut pending = match PendingPairing::start_joiner(
                code.as_str(),
                &project_id,
                &self.identity,
                &Fingerprint::from_bytes([0u8; peerpact_crypto::FINGERPRINT_BYTES]),
                now,
            ) {
                Ok(pending) => pending,
                Err(code) => return mcp::err(code, "could not start a pairing exchange"),
            };
            let own_share = match pending.own_share() {
                Ok(share) => hex::encode(share),
                Err(code) => return mcp::err(code, "could not read the SPAKE2 share"),
            };
            let display_name = self.local_display_name().await;
            let request = PairingRequest {
                project_id: project_id.clone(),
                spake2_share: own_share.clone(),
                identity: self.public_identity(),
                github_username: str_arg(args, "github_username").map(str::to_owned),
                repo: str_arg(args, "repo").map(str::to_owned),
                display_name,
            };
            let _ = &mut pending;
            if let Ok(mut state) = self.peer.state.lock() {
                state.pending = Some(pending);
            }
            self.notify_relay_projects();
            return mcp::ok(json!({
                "code": code.as_str(),
                "code_len": peerpact_crypto::PAIR_CODE_LEN,
                "project_id": project_id,
                "request": request,
                "state": "awaiting_host_answer",
                "note": "send `request` to the host over the relay (or call peerpact_pair_join \
                         again once the host's PairingResponse arrives)",
            }));
        };

        // The second round must reuse the exchange the first round started. A SPAKE2
        // share is not reusable, and the transcript binds this side's own share: a
        // fresh exchange would carry a different share and the host's signature —
        // made over the share it actually received — would not verify here. The
        // pending object is taken out of the lock and put back, so a failed round two
        // leaves the exchange intact for a retry.
        if response.project_id != project_id {
            return mcp::err(
                ErrorCode::NotPaired,
                "pairing response belongs to another project",
            );
        }
        let membership_guard = self.auth_membership_lock.lock().await;
        if let Err(code) = self
            .verify_legacy_pair_scope(&response.project_id, &response.identity)
            .await
        {
            return mcp::err(
                code,
                "peer identity or project conflicts with an existing pairing",
            );
        }
        if let Err(code) = crate::roster::enforce_re_admission_allowed(
            &self.store,
            &response.project_id,
            &response.identity,
        )
        .await
        {
            return mcp::err(code, "project membership policy refused peer re-admission");
        }
        let mut pending = match self.peer.state.lock() {
            Ok(mut state) => match state.pending.take() {
                Some(active)
                    if active.code != code.as_str()
                        || active.project_id != project_id
                        || active.side != crate::peer::pairing::Spake2Side::Joiner =>
                {
                    state.pending = Some(active);
                    return mcp::err(
                        ErrorCode::NotPaired,
                        "the response does not match this join",
                    );
                }
                Some(pending) => pending,
                None => {
                    return mcp::err_with_hint(
                        ErrorCode::NotPaired,
                        "no live pairing exchange is in flight on this node",
                        "run `peerpact-node serve` so the daemon holds the live SPAKE2 state, or restart pairing with a fresh code",
                    );
                }
            },
            Err(_) => {
                return mcp::err(ErrorCode::NotPaired, "the pairing state is poisoned");
            }
        };
        let now = peerpact_store::now_ms();
        match crate::peer::exchange::joiner_complete(&mut pending, &self.identity, &response, now) {
            Ok((proof, session, peer)) => {
                if let Ok(mut state) = self.peer.state.lock() {
                    // The exchange is spent: `finish` consumed it, and keeping it would
                    // let a stale share be offered again. The host's answer is spent too,
                    // or a second call would replay it against nothing.
                    state.pending = None;
                    state.pairing_response = None;
                }
                if let Err(err) = self.clear_local_key(KEY_PAIR_JOINER_RESPONSE).await {
                    tracing::warn!(error = %err, "failed to clear persisted joiner response");
                }
                let peer_fp = peer.fingerprint.to_hex();
                let (persisted_extra_snaps, persisted_was_revoked) = self
                    .load_persisted_session_snapshots_for_reconcile(&peer_fp, &response.project_id)
                    .await;
                self.install_session(&peer, &response.project_id, &response.role, session)
                    .await;
                if let Err(code) = self.save_peer_session(&peer_fp).await {
                    tracing::warn!(
                        code = code.as_str(),
                        peer = %peer_fp,
                        "failed to persist joiner peer session"
                    );
                }
                self.reconcile_replaced_session_outbox_with_extra(
                    &response.project_id,
                    &peer_fp,
                    &persisted_extra_snaps,
                    persisted_was_revoked,
                )
                .await;
                self.record_peer(
                    &response.project_id,
                    &peer,
                    "pending",
                    &response.role,
                    response.display_name.as_deref(),
                    response.github.username.as_deref(),
                )
                .await;
                drop(membership_guard);
                // Hand the proof to the host now, over whatever sink is installed. The
                // tool result still carries it, because a caller with no sink (a test, a
                // shell on a machine with no relay) must be able to deliver it by hand.
                let proof_queued = match (self.sink(), serde_json::to_vec(&proof)) {
                    (Some(sink), Ok(body)) if self.kill_switch.guard().is_ok() => {
                        if value_arg(args, "host_fp").is_some() {
                            sink.submit_pairing(&response.project_id, &peer_fp, &body)
                                .await
                                .is_ok()
                        } else {
                            sink.submit(&response.project_id, &peer_fp, &body)
                                .await
                                .is_ok()
                        }
                    }
                    _ => false,
                };
                if self.kill_switch.guard().is_ok() {
                    let _synced = self
                        .sync_local_member_tags_to(&response.project_id, &peer_fp)
                        .await;
                }
                let _audit = self
                    .store
                    .audit(
                        "user",
                        "pair.join",
                        Some(&peer.fingerprint.to_hex()),
                        AuditResult::Ok,
                        None,
                    )
                    .await;
                mcp::ok(json!({
                    "fingerprint": peer.fingerprint.to_hex(),
                    "role": response.role,
                    "trust_state": "pending",
                    "proof": proof,
                    "proof_queued": proof_queued,
                    "github": response.github,
                    "note": if proof_queued { "confirmation queued for the host" } else { "deliver the proof to host_pair_complete to finish" },
                }))
            }
            Err(code) => {
                if let Ok(mut state) = self.peer.state.lock() {
                    state.pairing_response = None;
                }
                let _cleared = self.clear_local_key(KEY_PAIR_JOINER_RESPONSE).await;
                if let Err(err) = self
                    .store
                    .audit(
                        "user",
                        "pair.join",
                        Some(&response.identity.fingerprint.to_hex()),
                        AuditResult::Denied,
                        Some(&json!({ "code": code.as_str() }).to_string()),
                    )
                    .await
                {
                    tracing::warn!(error = %err, "failed to record pair_join denial audit");
                }
                mcp::err_with_hint(
                    code,
                    "the host's response did not complete the exchange",
                    "re-check the code: a wrong one fails the signature, never silently",
                )
            }
        }
    }

    async fn pair_approve(&self, args: &Value) -> Value {
        let _membership_guard = self.auth_membership_lock.lock().await;
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let fingerprint = str_arg(args, "fingerprint").unwrap_or_default().to_owned();
        let role = str_arg(args, "role").unwrap_or("observer").to_owned();
        if !matches!(role.as_str(), "owner" | "collaborator" | "observer") {
            return mcp::err(
                ErrorCode::PathConflict,
                format!("unknown role {role}; expected owner, collaborator or observer"),
            );
        }
        if fingerprint.len() != peerpact_crypto::FINGERPRINT_HEX_LEN {
            return mcp::err(
                ErrorCode::NotPaired,
                format!(
                    "a fingerprint is {} hex characters",
                    peerpact_crypto::FINGERPRINT_HEX_LEN
                ),
            );
        }
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();

        let fp = match Fingerprint::parse(&fingerprint) {
            Ok(fp) => fp.to_hex(),
            Err(_) => return mcp::err(ErrorCode::NotPaired, "invalid fingerprint"),
        };
        // Take the same peer mutation lock as inbound authorization. This
        // serializes durable role changes with opening and applying frames.
        let _peer_access = self.peer_mutation_access_async(&fp).await;
        let rows = match self.durable_peer_rows(&fp).await {
            Ok(rows) => rows,
            Err(code) => return mcp::err(code, "cannot read peer membership"),
        };
        if rows.is_empty() {
            return mcp::err_with_hint(
                ErrorCode::NotPaired,
                format!("no pending peer {fingerprint}"),
                "call peerpact_peer_list to see the fingerprints waiting for approval",
            );
        }
        let [(stored_project, _, pubkey, trust)] = rows.as_slice() else {
            return mcp::err(
                ErrorCode::ConsentRequired,
                "ambiguous peer project membership",
            );
        };
        if stored_project != &project_id || trust == "revoked" {
            return mcp::err(
                ErrorCode::ConsentRequired,
                "peer is not eligible in this project",
            );
        }
        let matches = |id: &PublicIdentity, project: &str| {
            project == project_id
                && id.fingerprint.to_hex() == fp
                && verified_peer_signing_key(id)
                    .is_ok_and(|key| key.as_slice() == pubkey.as_slice())
        };
        let live = self.live_peer_session_status(&fp);
        let durable = match self.durable_session_identity(&fp).await {
            Ok(durable) => durable,
            Err(code) => return mcp::err(code, "cannot validate durable peer session"),
        };
        if live
            .as_ref()
            .is_some_and(|s| s.revoked || !matches(&s.identity, &s.project_id))
            || durable.as_ref().is_some_and(|(id, p)| !matches(id, p))
            || live
                .as_ref()
                .zip(durable.as_ref())
                .is_some_and(|(s, (id, _))| s.identity != *id)
            || (live.is_none() && durable.is_none())
        {
            return mcp::err(
                ErrorCode::ConsentRequired,
                "peer session conflicts with this project",
            );
        }
        let update = sqlx::query(
            "UPDATE peers SET trust_state = 'pinned', role = ?
             WHERE LOWER(fingerprint) = ? AND project_id = ? AND trust_state <> 'revoked'",
        )
        .bind(&role)
        .bind(&fp)
        .bind(&project_id)
        .execute(self.store.pool())
        .await;
        let rows = match update {
            Ok(result) => result.rows_affected(),
            Err(err) => return store_error(StoreError::Sqlx(err)),
        };
        if rows != 1 {
            return mcp::err(
                ErrorCode::ConsentRequired,
                "peer membership changed during approval",
            );
        }
        if let Ok(mut state) = self.peer.state.lock() {
            if let Some(session) = state.find_session_mut(&fp) {
                // The preflight above ran under the peer mutation lock.
                session.role = role.clone();
            }
        }
        if let Err(code) = self.save_peer_session(&fp).await {
            return mcp::err(code, "could not persist approved peer session");
        }

        // The trusted-peer list lives in the workspace, so it is only written when
        // there is a workspace to write it into.
        let mut trusted_file = Value::Null;
        if let Some(root) = self.workspace_root() {
            let path = root.join(".peerpact").join("trusted-peers.toml");
            let body = format!(
                "# Written by peerpact_pair_approve. One [[peer]] per approved fingerprint.\n\
                 [[peer]]\n\
                 fingerprint = \"{fingerprint}\"\n\
                 role = \"{role}\"\n\
                 project_id = \"{project_id}\"\n"
            );
            if let Some(parent) = path.parent() {
                if let Err(err) = std::fs::create_dir_all(parent) {
                    return mcp::err(
                        ErrorCode::PathEscape,
                        format!("cannot create {}: {err}", parent.display()),
                    );
                }
            }
            match std::fs::write(&path, body) {
                Ok(()) => trusted_file = json!(path.display().to_string()),
                Err(err) => {
                    return mcp::err(
                        ErrorCode::PathEscape,
                        format!("cannot write {}: {err}", path.display()),
                    );
                }
            }
        }

        if let Err(err) = self
            .store
            .audit(
                "user",
                "pair.approve",
                Some(&fingerprint),
                AuditResult::Ok,
                Some(&format!("{{\"role\":\"{role}\"}}")),
            )
            .await
        {
            return store_error(err);
        }
        mcp::ok(json!({
            "fingerprint": fingerprint,
            "role": role,
            "approved": true,
            "trusted_peers_file": trusted_file,
        }))
    }

    pub(crate) async fn pin_project_authority_tool(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let project_id = str_arg(args, "project_id").unwrap_or("default");
        let authority: PublicIdentity = match args.get("authority") {
            Some(val) => match serde_json::from_value(val.clone()) {
                Ok(id) => id,
                Err(_) => {
                    return mcp::err(ErrorCode::ConsentRequired, "invalid authority identity");
                }
            },
            None => self.public_identity(),
        };
        match crate::roster::pin_project_authority(
            &self.store,
            project_id,
            &authority,
            peerpact_store::now_ms(),
        )
        .await
        {
            Ok(pin) => {
                let _ui = self.notify_ui(
                    project_id,
                    "peers",
                    "peerpact_pin_project_authority",
                    None,
                    false,
                    None,
                );
                mcp::ok(serde_json::to_value(pin).unwrap_or(Value::Null))
            }
            Err(code) => mcp::err(code, "failed to pin project membership authority"),
        }
    }

    pub(crate) async fn apply_membership_record_tool(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let record_val = args.get("record").unwrap_or(args);
        let record: peerpact_crypto::membership::SignedMembershipRecord =
            match serde_json::from_value(record_val.clone()) {
                Ok(rec) => rec,
                Err(_) => {
                    return mcp::err(
                        ErrorCode::ConsentRequired,
                        "invalid signed membership record",
                    );
                }
            };
        let project_id = record.project_id.clone();
        match crate::roster::apply_node_membership_record(self, &record).await {
            Ok(outcome) => {
                let _ui = self.notify_ui(
                    &project_id,
                    "peers",
                    "peerpact_apply_membership_record",
                    None,
                    false,
                    None,
                );
                mcp::ok(serde_json::to_value(outcome).unwrap_or(Value::Null))
            }
            Err(code) => mcp::err(code, "failed to apply signed membership record"),
        }
    }

    pub(crate) async fn list_project_memberships_tool(&self, args: &Value) -> Value {
        let project_id = str_arg(args, "project_id").unwrap_or("default");
        match crate::roster::list_project_memberships(&self.store, project_id).await {
            Ok(memberships) => mcp::ok(json!({
                "project_id": project_id,
                "memberships": memberships,
            })),
            Err(code) => mcp::err(code, "failed to list project memberships"),
        }
    }

    pub(crate) async fn revoke_local_trust_tool(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let project_id = str_arg(args, "project_id").unwrap_or("default");
        let Some(peer_fp) = str_arg(args, "peer_fp").or_else(|| str_arg(args, "fingerprint"))
        else {
            return mcp::err(
                ErrorCode::ConsentRequired,
                "peer_fp or fingerprint is required",
            );
        };
        match crate::roster::revoke_local_trust(self, project_id, peer_fp).await {
            Ok(status) => {
                let _ui = self.notify_ui(
                    project_id,
                    "peers",
                    "peerpact_revoke_local_trust",
                    None,
                    false,
                    None,
                );
                mcp::ok(json!({
                    "membership": status,
                    "local_revocation_only": true,
                    "project_wide_ejection": false,
                }))
            }
            Err(code) => mcp::err(code, "failed to revoke local peer trust"),
        }
    }

    async fn pair_revoke(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let raw_fp = str_arg(args, "fingerprint").unwrap_or_default();
        let fp_trimmed = raw_fp.trim();
        let fp_canonical = fp_trimmed.to_ascii_lowercase();
        let requested_project = str_arg(args, "project_id")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let delegated_project = if let Some(pid) = requested_project {
            Some(pid)
        } else if !fp_canonical.is_empty() {
            sqlx::query_scalar::<_, String>(
                "SELECT project_id FROM peers WHERE LOWER(fingerprint) = LOWER(?) LIMIT 2",
            )
            .bind(fp_trimmed)
            .fetch_all(self.store.pool())
            .await
            .ok()
            .and_then(|rows| {
                if rows.len() == 1 {
                    rows.into_iter().next()
                } else {
                    None
                }
            })
        } else {
            None
        };
        let delegated_view = if let Some(ref pid) = delegated_project {
            if !fp_canonical.is_empty() {
                crate::roster::revoke_local_trust(self, pid, fp_trimmed)
                    .await
                    .ok()
            } else {
                None
            }
        } else {
            None
        };

        let _membership_guard = self.auth_membership_lock.lock().await;
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let update = if fp_canonical.is_empty() {
            sqlx::query("UPDATE peers SET trust_state = 'revoked' WHERE fingerprint = ?")
                .bind("")
                .execute(self.store.pool())
                .await
        } else {
            sqlx::query(
                "UPDATE peers SET trust_state = 'revoked' WHERE LOWER(fingerprint) = LOWER(?)",
            )
            .bind(fp_trimmed)
            .execute(self.store.pool())
            .await
        };
        match update {
            Ok(result) => {
                let inbound_lock = self.inbound_peer_lock(&fp_canonical);
                let _inbound_guard = inbound_lock.lock().await;
                // Dropping the session is what makes the revocation real: a peer whose
                // cipher was kept could still send a frame that opens.
                let matched_keys: Vec<String> = if fp_canonical.is_empty() {
                    Vec::new()
                } else if let Ok(mut state) = self.peer.state.lock() {
                    state.bump_session_revision(&fp_canonical);
                    let mut keys = Vec::new();
                    for (k, session) in &mut state.sessions {
                        if k.eq_ignore_ascii_case(fp_trimmed) {
                            session.state = SessionState::Revoked;
                            session.session = None;
                            session.previous_sessions.clear();
                            session.candidate_sessions.clear();
                            session.unconfirmed_candidate_spec = None;
                            session.probe_rollback = None;
                            session.rotated_by_reply = false;
                            session.pending_outbox_reseal_snapshots.clear();
                            session.pending_outbox_purge_revoked = false;
                            session.session_epoch = session.session_epoch.saturating_add(1);
                            keys.push(k.clone());
                        }
                    }
                    let pending_keys: Vec<(String, String)> = state
                        .pending_hello
                        .keys()
                        .filter(|(fp, _)| fp.eq_ignore_ascii_case(fp_trimmed))
                        .cloned()
                        .collect();
                    let mut removed_waiters = Vec::new();
                    for pk in pending_keys {
                        if let Some(removed) = state.pending_hello.remove(&pk) {
                            removed_waiters.push(removed.waiter_id);
                        }
                    }
                    for wid in removed_waiters {
                        state.hello_waiters.remove(&wid);
                    }
                    keys
                } else {
                    Vec::new()
                };
                if let Ok(mut cooldowns) = self.peer.outbox_retry_until_ms.lock() {
                    cooldowns.retain(|k, _| !k.trim().eq_ignore_ascii_case(fp_trimmed));
                }
                if let Ok(mut failed) = self.peer.delivery_failed_peers.lock() {
                    failed.retain(|k| !k.trim().eq_ignore_ascii_case(fp_trimmed));
                }
                if !fp_canonical.is_empty() {
                    crate::manual_auth::retire_export_salts_for_peer(self, &fp_canonical).await;
                    if let Ok(keys) = sqlx::query_scalar::<_, String>(
                        "SELECT k FROM local_device WHERE k LIKE 'auth_unconfirmed_peer_salts.%'",
                    )
                    .fetch_all(self.store.pool())
                    .await
                    {
                        for k in keys {
                            if k.rsplit_once('.')
                                .is_some_and(|(_, fp)| fp.eq_ignore_ascii_case(&fp_canonical))
                            {
                                let _del = sqlx::query("DELETE FROM local_device WHERE k = ?")
                                    .bind(&k)
                                    .execute(self.store.pool())
                                    .await;
                            }
                        }
                    }
                }
                for key in &matched_keys {
                    if let Err(code) = self.save_peer_session(key).await {
                        tracing::warn!(
                            code = code.as_str(),
                            peer = %key,
                            "failed to persist revoked peer session"
                        );
                    }
                }
                if !fp_canonical.is_empty() && !matched_keys.iter().any(|k| k == &fp_canonical) {
                    if let Some(first_key) = matched_keys.first() {
                        if let Ok(Some(raw)) =
                            self.store.get_local(&format!("session.{first_key}")).await
                        {
                            if let Err(err) = self
                                .store
                                .set_local(&format!("session.{fp_canonical}"), &raw)
                                .await
                            {
                                tracing::warn!(
                                    error = %err,
                                    peer = %fp_canonical,
                                    "failed to persist canonical revoked peer session"
                                );
                            }
                        }
                    } else if let Err(code) = self.save_peer_session(&fp_canonical).await {
                        tracing::warn!(
                            code = code.as_str(),
                            peer = %fp_canonical,
                            "failed to persist revoked peer session"
                        );
                    }
                }
                // Rotate the content key by re-wrapping it under fresh bytes, which
                // invalidates every frame sealed under the old one.
                let rotated = sqlx::query(
                    "UPDATE projects SET content_key_wrapped = randomblob(32), updated_at = ?",
                )
                .bind(peerpact_store::now_ms())
                .execute(self.store.pool())
                .await;
                let _audit = self
                    .store
                    .audit(
                        "user",
                        "pair.revoke",
                        Some(&fp_canonical),
                        AuditResult::Ok,
                        None,
                    )
                    .await;
                match rotated {
                    Ok(rotated) => mcp::ok(json!({
                        "fingerprint": fp_canonical,
                        "revoked_rows": if delegated_view.is_some() {
                            result.rows_affected().max(1)
                        } else {
                            result.rows_affected()
                        },
                        "content_key_rotated": rotated.rows_affected() > 0,
                        "local_revocation_only": true,
                        "project_wide_ejection": false,
                        "membership": delegated_view,
                    })),
                    Err(err) => store_error(StoreError::Sqlx(err)),
                }
            }
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    /// Share the same durable logger and in-memory ring across all node handles.
    pub(crate) async fn ops_logger(&self) -> Result<&OpsLogger, OpsLogError> {
        self.peer
            .ops_logger
            .get_or_try_init(|| OpsLogger::new(self.store.clone()))
            .await
    }

    /// Deliver one authenticated reply. Unmatched or late acks are logged by the receiver.
    pub(crate) fn complete_probe(
        &self,
        project_id: &str,
        author_fp: &str,
        probe_id: &str,
        status: u16,
        detail: &str,
    ) -> bool {
        let detail = sanitize_probe_log_field(detail, 512);
        let key = (
            project_id.to_owned(),
            author_fp.to_ascii_lowercase(),
            probe_id.to_owned(),
        );
        let Ok(mut state) = self.peer.state.lock() else {
            return false;
        };
        let senders = state.probe_waiters.remove(&key);
        let mut completed = false;
        if let Some(senders) = senders {
            for sender in senders {
                completed |= sender.send((status, detail.clone())).is_ok();
            }
        }
        let lookup_pending = state
            .probe_lookups
            .get(&(project_id.to_owned(), author_fp.to_ascii_lowercase()))
            .is_some_and(|count| *count > 0);
        let now = peerpact_store::now_ms();
        state
            .delivered_probe_acks
            .retain(|_, at_ms| now.saturating_sub(*at_ms) <= COMPLETED_PROBE_ACK_TTL_MS);
        let previously_delivered = state.delivered_probe_acks.contains_key(&key);
        if completed {
            if state.delivered_probe_acks.len() >= COMPLETED_PROBE_ACK_CAP {
                let oldest = state
                    .delivered_probe_acks
                    .iter()
                    .min_by_key(|(_, at_ms)| *at_ms)
                    .map(|(key, _)| key.clone());
                if let Some(oldest) = oldest {
                    state.delivered_probe_acks.remove(&oldest);
                }
            }
            state.delivered_probe_acks.insert(key.clone(), now);
        }
        if !previously_delivered && (!completed || lookup_pending) {
            state.completed_probe_acks.retain(|_, (at_ms, _, _)| {
                now.saturating_sub(*at_ms) <= COMPLETED_PROBE_ACK_TTL_MS
            });
            if state.completed_probe_acks.len() >= COMPLETED_PROBE_ACK_CAP {
                let oldest = state
                    .completed_probe_acks
                    .iter()
                    .min_by_key(|(_, (at_ms, _, _))| *at_ms)
                    .map(|(key, _)| key.clone());
                if let Some(oldest) = oldest {
                    state.completed_probe_acks.remove(&oldest);
                }
            }
            state
                .completed_probe_acks
                .insert(key, (now, status, detail));
        }
        completed
    }

    async fn probe(&self, args: &Value) -> Value {
        let to = str_arg(args, "to").map(str::trim);
        let project = str_arg(args, "project_id").map(str::trim);
        let timeout = value_arg(args, "timeout_ms").map_or(Some(5000), |v| v.as_u64());
        let valid = args.is_object()
            && args.get("args").is_none_or(Value::is_object)
            && ["to", "project_id"].iter().all(|key| {
                value_arg(args, key).is_none_or(|v| {
                    v.as_str().is_some_and(|s| {
                        !s.trim().is_empty()
                            && s.chars().count() <= 128
                            && !s.contains(char::is_control)
                    })
                })
            })
            && timeout.is_some_and(|ms| (1..=60_000).contains(&ms));
        let project_id = project.unwrap_or("default");
        if !valid {
            return mcp::ok(json!({
                "project_id": project_id,
                "probes": [{
                    "project_id": project_id, "to": to, "probe_id": null, "status": 400,
                    "detail": "Expected nonempty string to/project_id (<=128 chars) and integer timeout_ms in 1..=60000",
                    "latency_ms": 0,
                }],
            }));
        }

        // A fleet check includes pinned rows only. An explicit target also reports
        // revoked/pending pairings instead of silently omitting their diagnostics.
        let rows = sqlx::query_as::<_, (String, String, String)>(
            "SELECT project_id, fingerprint, trust_state FROM peers
             WHERE (?1 IS NULL OR project_id = ?1)
               AND ((?2 IS NULL AND trust_state = 'pinned') OR LOWER(fingerprint) = LOWER(?2))
             ORDER BY project_id, fingerprint",
        )
        .bind(project)
        .bind(to)
        .fetch_all(self.store.pool())
        .await;
        let mut targets = match rows {
            Ok(rows) => rows,
            Err(err) => return store_error(StoreError::Sqlx(err)),
        };
        if let Some(fp) = to.filter(|_| targets.is_empty()) {
            // An unknown target must return 404, not an empty successful sweep.
            targets.push((project_id.to_owned(), fp.to_owned(), "unknown".to_owned()));
        }

        // Wait in parallel with a bounded fleet-wide fanout. Preserve deterministic
        // project/peer ordering while one unreachable peer cannot delay all others.
        let mut pending = tokio::task::JoinSet::new();
        let mut probes = vec![Value::Null; targets.len()];
        let timeout = std::time::Duration::from_millis(timeout.unwrap_or(5000));
        let fanout = Arc::new(tokio::sync::Semaphore::new(16));
        for (i, (pid, fp, trust)) in targets.into_iter().enumerate() {
            let permit = match Arc::clone(&fanout).acquire_owned().await {
                Ok(permit) => permit,
                Err(err) => {
                    return mcp::err(
                        ErrorCode::HashMismatch,
                        format!("probe scheduler closed: {err}"),
                    );
                }
            };
            let node = self.clone();
            pending.spawn(async move {
                let row = node.probe_one(&pid, &fp, &trust, timeout).await;
                drop(permit);
                (i, row)
            });
        }
        while let Some(result) = pending.join_next().await {
            match result {
                Ok((index, row)) => probes[index] = row,
                Err(err) => return mcp::err(ErrorCode::HashMismatch, err.to_string()),
            }
        }
        mcp::ok(json!({"project_id": project_id, "probes": probes}))
    }

    async fn probe_one(
        &self,
        project_id: &str,
        to: &str,
        trust: &str,
        timeout: std::time::Duration,
    ) -> Value {
        let start = tokio::time::Instant::now();
        let sent_at_ms = peerpact_store::now_ms();
        let seq = self.local_id_seq.fetch_add(1, Ordering::Relaxed);
        let requester = sanitize_probe_log_field(&self.device_fp, 64);
        let mut probe_id = format!("{requester}-{sent_at_ms}-{seq}");
        let result = self
            .exchange_probe(project_id, to, trust, &mut probe_id, sent_at_ms, timeout)
            .await;
        let latency_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (source, status, detail) = match result {
            Ok(Some((status, detail))) => ("ack from", status, detail),
            Ok(None) => ("to", 408, "timeout".to_owned()),
            Err(code) => ("to", probe_error_status(code), code.as_str().to_owned()),
        };
        let detail = sanitize_probe_log_field(&detail, 512);
        let last = json!({
            "status": status, "at_ms": peerpact_store::now_ms(),
            "detail": detail, "latency_ms": latency_ms,
        });
        let key = format!("probe.last.{project_id}.{}", to.trim().to_ascii_lowercase());
        if let Err(err) = self.store.set_local(&key, &last.to_string()).await {
            tracing::warn!(error = %err, "failed to persist last peer probe");
        }
        let safe_to = sanitize_probe_log_field(to, 128);
        let safe_probe_id = sanitize_probe_log_field(&probe_id, 160);
        let entry = NewOpsLogEntry {
            subsystem: OpsSubsystem::Probe,
            level: match status {
                200..=299 => OpsLogLevel::Info,
                400..=499 => OpsLogLevel::Warn,
                _ => OpsLogLevel::Error,
            },
            message: format!(
                "probe {source} {safe_to} probe_id={safe_probe_id} status={status} detail={detail} latency_ms={latency_ms}"
            ),
            latency_ms: Some(latency_ms),
        };
        let logged = match self.ops_logger().await {
            Ok(logger) => logger.log(entry).await,
            Err(err) => Err(err),
        };
        if let Err(err) = logged {
            tracing::warn!(error = %err, "failed to log peer probe");
        }
        json!({
            "project_id": project_id, "to": to, "probe_id": probe_id,
            "status": status, "detail": detail, "latency_ms": latency_ms,
        })
    }

    async fn find_pending_probe_locked(
        &self,
        _enqueue_guard: &tokio::sync::MutexGuard<'_, ()>,
        project_id: &str,
        to: &str,
    ) -> Result<Option<(String, String, i64)>, ErrorCode> {
        use sqlx::Row;

        let rows = sqlx::query(
            "SELECT msg_id, frame_blob, attempts FROM outbox
             WHERE acked_at IS NULL AND project_id = ? AND LOWER(peer_fp) = LOWER(?)
             ORDER BY rowid ASC",
        )
        .bind(project_id)
        .bind(to)
        .fetch_all(self.store.pool())
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;
        let metadata = self
            .peer
            .outbox_meta
            .lock()
            .map_err(|_| ErrorCode::NotPaired)?;
        let probe_ids = metadata
            .iter()
            .filter(|(_, meta)| meta.kind == "probe")
            .filter_map(|(msg_id, meta)| {
                meta.ref_id
                    .as_ref()
                    .map(|probe_id| (msg_id.clone(), probe_id.clone()))
            })
            .collect::<HashMap<_, _>>();
        drop(metadata);
        let snapshots = self
            .peer
            .state
            .lock()
            .map_err(|_| ErrorCode::NotPaired)?
            .find_session(to)
            .map(|session| {
                let mut snapshots = Vec::new();
                if let Some(current) = &session.session {
                    snapshots.push(current.snapshot());
                }
                if let Some(rollback) = &session.probe_rollback {
                    snapshots.push(rollback.snapshot.clone());
                }
                for previous in &session.previous_sessions {
                    snapshots.push(previous.session.snapshot());
                }
                for candidate in &session.candidate_sessions {
                    snapshots.push(candidate.session.snapshot());
                }
                snapshots.extend(session.pending_outbox_reseal_snapshots.iter().cloned());
                snapshots
            })
            .unwrap_or_default();
        let own_pub = self.public_identity();
        for row in rows {
            let msg_id = row
                .try_get::<String, _>("msg_id")
                .map_err(|_| ErrorCode::HashMismatch)?;
            let attempts = row
                .try_get::<i64, _>("attempts")
                .map_err(|_| ErrorCode::HashMismatch)?;
            if let Some(probe_id) = probe_ids.get(&msg_id) {
                return Ok(Some((msg_id, probe_id.clone(), attempts)));
            }
            let blob = row
                .try_get::<Vec<u8>, _>("frame_blob")
                .map_err(|_| ErrorCode::HashMismatch)?;
            let Ok(sealed) = serde_json::from_slice::<SealedFrame>(&blob) else {
                continue;
            };
            for snapshot in &snapshots {
                if let Some(PeerFrame::Probe { probe_id, .. }) =
                    crate::peer::frame::recover_own_sealed_frame(snapshot, &own_pub, &sealed)
                {
                    return Ok(Some((msg_id, probe_id, attempts)));
                }
            }
        }
        Ok(None)
    }

    /// A reused probe row retains every failed attempt. Its old count cannot
    /// establish that this invocation (which explicitly reopens the retry)
    /// observed a failure. The baseline comes from the pending-row lookup
    /// before resetting its backoff and clearing the old last-error slot.
    async fn probe_failure_since(
        &self,
        msg_id: &str,
        initial_attempts: i64,
    ) -> Result<Option<ErrorCode>, ErrorCode> {
        // A last-error slot is published before record_attempt settles. Its
        // presence alone cannot finish the call: a later invocation could
        // otherwise count the previous call's still-pending durable increment
        // as its own failure. Reconcile the settled attempt watermark first.
        // Concurrent callers may clear the shared slot but still observe the
        // new durable failure. An unchanged count proves no fresh failure.
        let attempts = sqlx::query_scalar::<_, i64>(
            "SELECT attempts FROM outbox
             WHERE msg_id = ? AND acked_at IS NULL LIMIT 1",
        )
        .bind(msg_id)
        .fetch_optional(self.store.pool())
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;
        if !attempts.is_some_and(|attempts| attempts > initial_attempts) {
            return Ok(None);
        }
        let code = self
            .peer
            .outbox_last_error
            .lock()
            .ok()
            .and_then(|errors| errors.get(msg_id).copied())
            .unwrap_or(ErrorCode::NotPaired);
        if code == ErrorCode::RateLimited {
            tracing::debug!(
                probe_stage = "recipient_or_transport_deferred",
                attempt_before = initial_attempts,
                attempt_after = attempts.unwrap_or(initial_attempts),
                "probe rate limited after durable send attempt"
            );
        }
        Ok(Some(code))
    }

    async fn exchange_probe(
        &self,
        project_id: &str,
        to: &str,
        trust: &str,
        probe_id: &mut String,
        sent_at_ms: i64,
        timeout: std::time::Duration,
    ) -> Result<Option<(u16, String)>, ErrorCode> {
        self.kill_switch.guard()?;
        match trust {
            "revoked" => return Err(ErrorCode::PeerRevoked),
            "pending" => return Err(ErrorCode::NotPaired),
            _ => self.ensure_unicast_session(project_id, to)?,
        }
        let mut waiter = ProbeWaiter {
            peer: &self.peer,
            key: (
                project_id.to_owned(),
                to.to_ascii_lowercase(),
                probe_id.to_owned(),
            ),
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let (msg_id, initial_attempts) = {
            let guard = self.peer.outbox_enqueue_lock.lock().await;
            self.kill_switch.guard()?;
            let lookup = ProbeLookupGuard::new(&self.peer, project_id, to)?;
            let existing = self
                .find_pending_probe_locked(&guard, project_id, to)
                .await?;
            if let Some((_, existing_probe_id, _)) = &existing {
                waiter.key.2 = existing_probe_id.clone();
            }
            probe_id.clone_from(&waiter.key.2);
            // Cache lookup and subscription share one state lock with ack
            // completion, closing the lookup-to-subscribe early-ack window.
            let early_ack = {
                let mut state = self.peer.state.lock().map_err(|_| ErrorCode::NotPaired)?;
                let now = peerpact_store::now_ms();
                state.completed_probe_acks.retain(|_, (at_ms, _, _)| {
                    now.saturating_sub(*at_ms) <= COMPLETED_PROBE_ACK_TTL_MS
                });
                let early_ack = if let Some((_, status, detail)) =
                    state.completed_probe_acks.get(&waiter.key)
                {
                    Some((*status, detail.clone()))
                } else {
                    state
                        .probe_waiters
                        .entry(waiter.key.clone())
                        .or_default()
                        .push(tx);
                    None
                };
                lookup.finish(&mut state);
                early_ack
            };
            if let Some(ack) = early_ack {
                return Ok(Some(ack));
            }
            let (msg_id, initial_attempts) =
                if let Some((msg_id, _existing_probe_id, attempts)) = existing {
                    // Reuse the durable frame and its AEAD counter. Retrying must never
                    // seal another probe while this one remains unacknowledged.
                    sqlx::query(
                        "UPDATE outbox SET next_attempt_at = ?
                     WHERE msg_id = ? AND acked_at IS NULL",
                    )
                    .bind(peerpact_store::now_ms())
                    .bind(&msg_id)
                    .execute(self.store.pool())
                    .await
                    .map_err(|_| ErrorCode::HashMismatch)?;
                    if let Ok(mut errors) = self.peer.outbox_last_error.lock() {
                        errors.remove(&msg_id);
                    }
                    let peer_key = to.trim().to_ascii_lowercase();
                    if let Ok(mut cooldowns) = self.peer.outbox_retry_until_ms.lock() {
                        cooldowns.remove(&peer_key);
                    }
                    if let Ok(mut failed) = self.peer.delivery_failed_peers.lock() {
                        failed.remove(&peer_key);
                    }
                    (msg_id, attempts)
                } else {
                    let frame = PeerFrame::Probe {
                        project_id: project_id.to_owned(),
                        probe_id: waiter.key.2.clone(),
                        reply_requested: true,
                        sent_at_ms,
                        route_set: crate::route_set::local_bound_declaration(self, project_id, to)
                            .await,
                    };
                    let msg_id = self
                        .enqueue_frame_to_locked(&guard, project_id, to, &frame)
                        .await?
                        .ok_or(ErrorCode::NotPaired)?;
                    (msg_id, 0)
                };
            (msg_id, initial_attempts)
        };
        // A timeout must not cancel a flush in the middle of another row's send.
        // The durable outbox preserves frame counter order even for late replies.
        let node = self.clone();
        let flush = tokio::spawn(async move { node.flush_outbox().await });
        let reply = async {
            tokio::pin!(rx);
            tokio::select! {
                biased;
                ack = &mut rx => return ack.map_err(|_| ErrorCode::NotPaired),
                flushed = flush => { flushed.map_err(|_| ErrorCode::HashMismatch)?; }
            }
            if let Some(code) = self.probe_failure_since(&msg_id, initial_attempts).await? {
                return Err(code);
            }
            rx.await.map_err(|_| ErrorCode::NotPaired)
        };
        match tokio::time::timeout(timeout, reply).await {
            Ok(result) => result.map(Some),
            Err(_elapsed) => {
                // A concurrent flush may finish its failure bookkeeping only
                // after this caller's own flush returned. Reconcile once more at
                // the deadline instead of hiding a durable delivery failure.
                match self.probe_failure_since(&msg_id, initial_attempts).await? {
                    Some(code) => Err(code),
                    None => Ok(None),
                }
            }
        }
    }

    async fn peer_list(&self, args: &Value) -> Value {
        use sqlx::Row;

        let filter_project = str_arg(args, "project_id")
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let set_tags = match strict_string_vec_arg(args, "set_tags") {
            Ok(v) => v,
            Err(err) => return mcp::err(err.code, err.detail),
        };
        let add_tags = match strict_string_vec_arg(args, "add_tags") {
            Ok(v) => v,
            Err(err) => return mcp::err(err.code, err.detail),
        };
        let remove_tags = match strict_string_vec_arg(args, "remove_tags") {
            Ok(v) => v,
            Err(err) => return mcp::err(err.code, err.detail),
        };
        let target_fp = str_arg(args, "target_fp")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let updated_outcome = if set_tags.is_some() || add_tags.is_some() || remove_tags.is_some() {
            let params = crate::member_tags::MemberTagsUpdateParams {
                project_id: filter_project.map(str::to_owned),
                fingerprint: target_fp,
                tags: set_tags,
                add: add_tags,
                remove: remove_tags,
                sync: None,
            };
            match self.update_member_tags(params).await {
                Ok(outcome) => Some(outcome),
                Err(err) => return mcp::err(err.code, err.detail),
            }
        } else {
            None
        };

        let tag_filter = str_arg(args, "tag")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let include_self = bool_arg(args, "include_self").unwrap_or(false);

        let rows = if let Some(pid) = filter_project {
            sqlx::query(
                "SELECT fingerprint, display_name, role, trust_state, os_arch, github_username,
                        project_id, paired_at, last_seen_at,
                        COALESCE(probe.v, default_probe.v, legacy_probe.v) AS last_probe
                 FROM peers
                 LEFT JOIN local_device probe
                   ON probe.k = 'probe.last.' || project_id || '.' || LOWER(fingerprint)
                 LEFT JOIN local_device default_probe
                   ON default_probe.k = 'probe.last.default.' || LOWER(fingerprint)
                 LEFT JOIN local_device legacy_probe
                   ON legacy_probe.k = 'probe.last.' || LOWER(fingerprint)
                 WHERE project_id = ? ORDER BY fingerprint",
            )
            .bind(pid)
            .fetch_all(self.store.pool())
            .await
        } else {
            sqlx::query(
                "SELECT fingerprint, display_name, role, trust_state, os_arch, github_username,
                        project_id, paired_at, last_seen_at,
                        COALESCE(probe.v, default_probe.v, legacy_probe.v) AS last_probe
                 FROM peers
                 LEFT JOIN local_device probe
                   ON probe.k = 'probe.last.' || project_id || '.' || LOWER(fingerprint)
                 LEFT JOIN local_device default_probe
                   ON default_probe.k = 'probe.last.default.' || LOWER(fingerprint)
                 LEFT JOIN local_device legacy_probe
                   ON legacy_probe.k = 'probe.last.' || LOWER(fingerprint)
                 ORDER BY fingerprint",
            )
            .fetch_all(self.store.pool())
            .await
        };

        let rows = match rows {
            Ok(rows) => rows,
            Err(err) => return store_error(StoreError::Sqlx(err)),
        };

        let online_sessions: HashSet<(String, String)> = self
            .display_online_sessions()
            .into_iter()
            .filter(|(_, pid)| filter_project.is_none_or(|filter| filter == pid))
            .map(|(fp, pid)| (fp.to_ascii_lowercase(), pid))
            .collect();
        let online = online_sessions.len();
        let now = peerpact_store::now_ms();
        let stall_cutoff = now.saturating_sub(crate::workflow::STALL_IDLE_MS);

        let all_peer_tags = crate::member_tags::load_all_peer_member_tags(&self.store)
            .await
            .unwrap_or_default();
        let endpoint_map: HashMap<String, String> = self
            .list_peer_endpoints()
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|(fp, ep)| (fp.to_ascii_lowercase(), ep))
            .collect();

        let mut active_tasks_by_key: HashMap<(String, String), usize> = HashMap::new();
        let mut stalled_by_key: HashMap<(String, String), bool> = HashMap::new();
        if let Ok(task_rows) = if let Some(pid) = filter_project {
            sqlx::query(
                "SELECT project_id, assignee_fp, state, updated_at FROM tasks WHERE project_id = ?",
            )
            .bind(pid)
            .fetch_all(self.store.pool())
            .await
        } else {
            sqlx::query("SELECT project_id, assignee_fp, state, updated_at FROM tasks")
                .fetch_all(self.store.pool())
                .await
        } {
            for r in task_rows {
                let pid: String = r.try_get("project_id").unwrap_or_default();
                let assignee: Option<String> = r.try_get("assignee_fp").ok().flatten();
                let st: String = r.try_get("state").unwrap_or_default();
                let updated_at: i64 = r.try_get("updated_at").unwrap_or(0);
                if let Some(fp) = assignee {
                    let key = (pid, fp.to_ascii_lowercase());
                    if st == "active" {
                        *active_tasks_by_key.entry(key.clone()).or_insert(0) += 1;
                    }
                    if matches!(st.as_str(), "proposed" | "accepted" | "active" | "blocked")
                        && updated_at < stall_cutoff
                    {
                        stalled_by_key.insert(key, true);
                    }
                }
            }
        }

        let mut active_leases_by_key: HashMap<(String, String), usize> = HashMap::new();
        if let Ok(lease_rows) = if let Some(pid) = filter_project {
            sqlx::query(
                "SELECT project_id, holder_fp FROM file_leases WHERE project_id = ? AND expires_at > ?",
            )
            .bind(pid)
            .bind(now)
            .fetch_all(self.store.pool())
            .await
        } else {
            sqlx::query("SELECT project_id, holder_fp FROM file_leases WHERE expires_at > ?")
                .bind(now)
                .fetch_all(self.store.pool())
                .await
        } {
            for r in lease_rows {
                let pid: String = r.try_get("project_id").unwrap_or_default();
                let fp: String = r.try_get("holder_fp").unwrap_or_default();
                *active_leases_by_key
                    .entry((pid, fp.to_ascii_lowercase()))
                    .or_insert(0) += 1;
            }
        }

        let mut outbox_by_key: HashMap<(String, String), usize> = HashMap::new();
        if let Ok(outbox_rows) = if let Some(pid) = filter_project {
            sqlx::query(
                "SELECT project_id, peer_fp, COUNT(*) AS cnt FROM outbox
                 WHERE project_id = ? AND acked_at IS NULL AND peer_fp IS NOT NULL
                 GROUP BY project_id, peer_fp",
            )
            .bind(pid)
            .fetch_all(self.store.pool())
            .await
        } else {
            sqlx::query(
                "SELECT project_id, peer_fp, COUNT(*) AS cnt FROM outbox
                 WHERE acked_at IS NULL AND peer_fp IS NOT NULL
                 GROUP BY project_id, peer_fp",
            )
            .fetch_all(self.store.pool())
            .await
        } {
            for r in outbox_rows {
                let pid: String = r.try_get("project_id").unwrap_or_default();
                let fp: String = r.try_get("peer_fp").unwrap_or_default();
                let cnt: i64 = r.try_get("cnt").unwrap_or(0);
                *outbox_by_key
                    .entry((pid, fp.to_ascii_lowercase()))
                    .or_insert(0) += usize::try_from(cnt.max(0)).unwrap_or(0);
            }
        }

        let mut channels_by_key: HashMap<(String, String), Vec<String>> = HashMap::new();
        if let Ok(ch_rows) = if let Some(pid) = filter_project {
            sqlx::query(
                "SELECT DISTINCT project_id, author_fp, channel_id FROM messages
                 WHERE project_id = ? ORDER BY channel_id",
            )
            .bind(pid)
            .fetch_all(self.store.pool())
            .await
        } else {
            sqlx::query(
                "SELECT DISTINCT project_id, author_fp, channel_id FROM messages ORDER BY channel_id",
            )
            .fetch_all(self.store.pool())
            .await
        } {
            for r in ch_rows {
                let pid: String = r.try_get("project_id").unwrap_or_default();
                let fp: String = r.try_get("author_fp").unwrap_or_default();
                let ch_id: String = r.try_get("channel_id").unwrap_or_default();
                let bare = ch_id
                    .strip_prefix(&format!("{pid}:"))
                    .unwrap_or(&ch_id)
                    .to_owned();
                if !bare.is_empty() {
                    let list = channels_by_key
                        .entry((pid, fp.to_ascii_lowercase()))
                        .or_default();
                    if !list.contains(&bare) {
                        list.push(bare);
                    }
                }
            }
        }

        let mut peers = Vec::with_capacity(rows.len());
        for row in rows {
            let fingerprint: String = match row.try_get("fingerprint") {
                Ok(value) => value,
                Err(err) => return store_error(StoreError::Sqlx(err)),
            };
            let display_name: String = row.try_get("display_name").unwrap_or_default();
            let role: String = row.try_get("role").unwrap_or_default();
            let trust_state: String = row.try_get("trust_state").unwrap_or_default();
            let os_arch: String = row.try_get("os_arch").unwrap_or_default();
            let github_username: Option<String> = row.try_get("github_username").ok().flatten();
            let project_id: String = row.try_get("project_id").unwrap_or_default();
            let paired_at: i64 = row.try_get("paired_at").unwrap_or(0);
            let db_last_seen: Option<i64> = row.try_get("last_seen_at").ok().flatten();
            let last_probe = row
                .try_get::<String, _>("last_probe")
                .ok()
                .and_then(|v| serde_json::from_str::<Value>(&v).ok())
                .unwrap_or(Value::Null);

            let fp_low = fingerprint.to_ascii_lowercase();
            let proj_fp = (project_id.clone(), fp_low.clone());
            let tag_rec = all_peer_tags.get(&proj_fp).cloned().unwrap_or_default();
            let merged_tags =
                crate::member_tags::merge_member_tags(&tag_rec.self_tags, &tag_rec.local_tags);
            if let Some(ref want_tag) = tag_filter {
                if !merged_tags.iter().any(|t| t == want_tag) {
                    continue;
                }
            }

            let is_online = online_sessions.contains(&(fp_low.clone(), project_id.clone()));
            let (presence_state, last_verified_at_ms) =
                self.verified_presence(&project_id, &fingerprint);
            let active_tasks_count = active_tasks_by_key.get(&proj_fp).copied().unwrap_or(0);
            let active_leases_count = active_leases_by_key.get(&proj_fp).copied().unwrap_or(0);
            let outbox_pending = outbox_by_key.get(&proj_fp).copied().unwrap_or(0);
            let stalled = stalled_by_key.get(&proj_fp).copied().unwrap_or(false);
            let activity_state = if !is_online {
                "offline"
            } else if active_tasks_count > 0 || active_leases_count > 0 {
                "working"
            } else {
                "waiting"
            };
            let endpoint = endpoint_map.get(&fp_low).cloned();
            let channels = channels_by_key.get(&proj_fp).cloned().unwrap_or_default();
            let (transport_path, _route) = self
                .policy_fenced_transport_and_route(&project_id, &fingerprint)
                .await;
            let mem_seen = self.mem_last_seen_at(&project_id, &fingerprint);
            let last_seen_at = match (db_last_seen, mem_seen) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };

            peers.push(json!({
                "fingerprint": fingerprint,
                "display_name": display_name,
                "role": role,
                "trust_state": trust_state,
                "os_arch": os_arch,
                "github_username": github_username,
                "project_id": project_id,
                "online": is_online,
                "presence_mode":if crate::peer::server::hosted_ws_only(){"authenticated"}else{"legacy"},
                "presence_state":presence_state,"last_verified_at_ms":last_verified_at_ms,
                "activity_state": activity_state,
                "tags": merged_tags,
                "self_tags": tag_rec.self_tags,
                "local_tags": tag_rec.local_tags,
                "paired_at": paired_at,
                "last_seen_at": last_seen_at,
                "last_probe_status": last_probe["status"],
                "last_probe_at_ms": last_probe["at_ms"],
                "last_probe_detail": last_probe["detail"],
                "last_probe_latency_ms": last_probe["latency_ms"],
                "endpoint": endpoint,
                "channels": channels,
                "outbox_pending": outbox_pending,
                "active_tasks_count": active_tasks_count,
                "active_leases_count": active_leases_count,
                "transport_path": transport_path,
                "stalled": stalled,
            }));
        }

        let mut payload = serde_json::Map::new();
        payload.insert("peers".to_owned(), Value::Array(peers));
        payload.insert("peers_online".to_owned(), json!(online));
        if let Some(updated) = updated_outcome {
            payload.insert(
                "updated".to_owned(),
                serde_json::to_value(updated).unwrap_or(Value::Null),
            );
        }
        if include_self {
            let self_project = filter_project
                .map(str::to_owned)
                .unwrap_or_else(|| self.active_project());
            let self_low = self.device_fp.to_ascii_lowercase();
            let self_tags = crate::member_tags::load_local_member_tags(&self.store, &self_project)
                .await
                .map(|r| r.tags)
                .unwrap_or_default();
            let mut self_ch_set: std::collections::BTreeSet<String> = channels_by_key
                .get(&(self_project.clone(), self_low.clone()))
                .into_iter()
                .flatten()
                .cloned()
                .collect();
            if let Ok(sub_rows_raw) = sqlx::query(
                "SELECT k, v FROM local_device WHERE k LIKE 'channel_sub.%' OR k LIKE 'channel_sub_v2.%'",
            )
            .fetch_all(self.store.pool())
            .await
            {
                let sub_rows: Vec<(String, String)> = sub_rows_raw
                    .into_iter()
                    .filter_map(|r| {
                        let k = r.try_get::<String, _>("k").ok()?;
                        let v = r.try_get::<String, _>("v").ok()?;
                        Some((k, v))
                    })
                    .collect();
                let raw_channel_pairs: Vec<(String, String)> =
                    sqlx::query("SELECT project_id, name FROM channels")
                        .fetch_all(self.store.pool())
                        .await
                        .unwrap_or_default()
                        .into_iter()
                        .filter_map(|r| {
                            let pid = r.try_get::<String, _>("project_id").ok()?;
                            let name = r.try_get::<String, _>("name").ok()?;
                            Some((pid, name))
                        })
                        .collect();
                let db_known_projects: Vec<String> =
                    sqlx::query_scalar::<_, String>("SELECT project_id FROM projects")
                        .fetch_all(self.store.pool())
                        .await
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|pid| !pid.trim().is_empty())
                        .collect();
                let legacy_tails: Vec<&str> = sub_rows
                    .iter()
                    .filter_map(|(k, _)| k.strip_prefix("channel_sub."))
                    .collect();
                let channel_pairs = crate::graph::augment_channel_pairs_from_known_projects(
                    &raw_channel_pairs,
                    &db_known_projects,
                    &legacy_tails,
                );
                let mut known_projects = db_known_projects;
                if !self_project.is_empty() && !known_projects.contains(&self_project) {
                    known_projects.push(self_project.clone());
                }
                self_ch_set.extend(crate::graph::resolve_subscribed_channels(
                    &sub_rows,
                    &channel_pairs,
                    &known_projects,
                    Some(&self_project),
                ));
            }
            let self_key = (self_project.clone(), self_low);
            let self_active_tasks = active_tasks_by_key.get(&self_key).copied().unwrap_or(0);
            let self_active_leases = active_leases_by_key.get(&self_key).copied().unwrap_or(0);
            let self_stalled = stalled_by_key.get(&self_key).copied().unwrap_or(false);
            let self_activity = if self_active_tasks > 0 || self_active_leases > 0 {
                "working"
            } else {
                "waiting"
            };
            let (ts_state, _) = self.transport_state();
            payload.insert(
                "self_node".to_owned(),
                json!({
                    "fingerprint": self.device_fp,
                    "display_name": self.local_display_name().await.unwrap_or_else(|| self.device_fp.clone()),
                    "role": self.local_role_for_project(&self_project).await,
                    "os_arch": host_os_arch(),
                    "github_username": self.local_github_username().await,
                    "project_id": self_project,
                    "tags": self_tags,
                    "channels": self_ch_set.into_iter().collect::<Vec<_>>(),
                    "transport_state": transport_name(ts_state),
                    "listening": self.is_listening(),
                    "workspace_root": self.workspace_root().map(|p| p.display().to_string()),
                    "activity_state": self_activity,
                    "outbox_pending": 0,
                    "active_tasks_count": self_active_tasks,
                    "active_leases_count": self_active_leases,
                    "stalled": self_stalled,
                }),
            );
        }
        mcp::ok(Value::Object(payload))
    }

    async fn board_post(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        // Only omission means broadcast. A malformed recipient must never turn
        // a private agent message into a project-wide post.
        let to = match value_arg(args, "to") {
            None => None,
            Some(raw) => {
                let Some(fp) = raw.as_str().and_then(|s| Fingerprint::parse(s.trim()).ok()) else {
                    return mcp::err(ErrorCode::NotPaired, "invalid target peer fingerprint");
                };
                let target = fp.to_hex();
                if let Err(code) = self.ensure_unicast_session(&project_id, &target) {
                    return mcp::err(
                        code,
                        format!("peer {target} is not paired for project {project_id}"),
                    );
                }
                Some(target)
            }
        };
        let channel = str_arg(args, "channel").unwrap_or("general").to_owned();
        let channel_id = format!("{project_id}:{channel}");
        let text = str_arg(args, "text").unwrap_or_default().to_owned();

        if let Err(limited) =
            self.rate_limiter
                .admit(&self.device_fp, &project_id, peerpact_store::now_ms())
        {
            if limited.kind == crate::rate_limit::LimitKind::PerProjectHour {
                // The per-project limit is the one the spec says must also raise
                // task_stalled: a whole project going quiet is a stall, not just
                // one noisy peer.
                // The audit row is best-effort: the caller is already being
                // refused, and a failure to record the refusal must not turn a
                // rate limit into a store error.
                let _audit_outcome = self
                    .store
                    .audit(
                        "system",
                        "rate_limit.project_hour",
                        Some(&project_id),
                        AuditResult::Denied,
                        None,
                    )
                    .await;
            }
            return mcp::err_with_hint(
                ErrorCode::RateLimited,
                format!(
                    "{} limit {} reached; window resets at {}",
                    limited.kind.as_str(),
                    limited.limit,
                    limited.window_resets_at
                ),
                "back off; do not resend immediately",
            );
        }

        if text.is_empty() {
            return mcp::err(ErrorCode::ConsentRequired, "text is required");
        }
        if text.len() > 65_536 {
            return mcp::err_with_hint(
                ErrorCode::VersionUnsupported,
                format!("message is {} bytes, limit 65536", text.len()),
                "split the message or attach a file",
            );
        }

        let auto_redact = bool_arg(args, "auto_redact").unwrap_or(false);
        let egress_mode = if auto_redact {
            EgressMode::AutoRedact
        } else {
            EgressMode::FailClosed
        };
        let egress = match egress_guard::inspect_and_redact(&text, egress_mode) {
            Ok(outcome) => outcome,
            Err(violation) => {
                let detail = json!({
                    "project_id": project_id,
                    "channel": channel,
                    "kinds": violation.kinds,
                })
                .to_string();
                let _audit_outcome = self
                    .store
                    .audit(
                        "user",
                        "board.post.secret_denied",
                        Some(&channel_id),
                        AuditResult::Denied,
                        Some(&detail),
                    )
                    .await;
                return mcp::err_with_hint(
                    ErrorCode::ConsentRequired,
                    format!(
                        "live secret detected ({}); remove it or retry with auto_redact=true",
                        violation.kinds.join(", ")
                    ),
                    "retry with auto_redact=true to scrub secrets automatically",
                );
            }
        };
        let text = egress.text;
        if text.len() > 65_536 {
            return mcp::err_with_hint(
                ErrorCode::VersionUnsupported,
                format!(
                    "message is {} bytes after redaction, limit 65536",
                    text.len()
                ),
                "split the message or attach a file",
            );
        }
        let mut total_redacted_count = egress.redacted_count;
        let mut all_redacted_kinds = egress.redacted_kinds;

        let tags = string_vec_arg(args, "tags").unwrap_or_default();
        if let Err(err) = validate_tags(&tags) {
            return mcp::err(err.code, err.detail);
        }
        let mut markers = match parse_markers_arg(args) {
            Ok(m) => m,
            Err(err) => return mcp::err(err.code, err.detail),
        };
        let observe_graph = match value_arg(args, "observe_graph") {
            None => None,
            Some(Value::Bool(value)) => Some(value),
            Some(_) => {
                return mcp::err(
                    ErrorCode::ConsentRequired,
                    "observe_graph must be a boolean",
                )
            }
        };
        let explicit_mentions = string_vec_arg(args, "mentions").unwrap_or_default();
        let wake_target =
            match value_arg(args, "wake_target") {
                None => None,
                Some(raw) => match raw
                    .as_str()
                    .ok_or(ErrorCode::ConsentRequired)
                    .and_then(|key| {
                        crate::direct_wake::target_for(self, &project_id, to.as_deref(), key)
                    }) {
                    Ok(target) => Some(target),
                    Err(code) => return mcp::err(
                        code,
                        "wake_target requires exact @full signing key and project-scoped unicast",
                    ),
                },
            };
        let ref_seq = i64_arg(args, "ref_seq");
        let ref_msg_id = match ref_seq {
            Some(parent) => match sqlx::query_scalar::<_, String>(
                "SELECT msg_id FROM messages WHERE project_id = ? AND channel_id = ?
                 AND seq = ? AND kind = 'board' ORDER BY rowid DESC LIMIT 1",
            )
            .bind(&project_id)
            .bind(&channel_id)
            .bind(parent)
            .fetch_optional(self.store.pool())
            .await
            {
                Ok(Some(id)) => Some(id),
                Ok(None) if to.is_some() => {
                    return mcp::err(
                        ErrorCode::ConsentRequired,
                        "reply parent not found in this channel",
                    );
                }
                Ok(None) => None,
                Err(err) => return store_error(err.into()),
            },
            None => None,
        };
        let explicit_thread_id = str_arg(args, "thread_id")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        // Managed conversation threads are a reserved global app namespace.
        // Never send them as project-wide broadcast or inherit across unrelated replies.
        let parent_thread = if let Some(parent_seq) = ref_seq {
            self.resolve_thread_id_for_ref_seq(&project_id, &channel_id, parent_seq)
                .await
        } else {
            None
        };
        let managed = crate::conversation::reserved_thread(explicit_thread_id.as_deref())
            || crate::conversation::reserved_thread(parent_thread.as_deref());
        let conversation_guard = if managed {
            // Explicit managed wake requires this sender to opt into the
            // trusted-wake profile as well as ordinary conversation authority.
            if wake_target.is_some() && !crate::direct_wake::enabled(self) {
                return mcp::err(
                    ErrorCode::ConsentRequired,
                    "managed direct wake is disabled",
                );
            }
            if ref_seq.is_some()
                && (parent_thread.is_none()
                    || explicit_thread_id
                        .as_ref()
                        .is_some_and(|id| parent_thread.as_ref() != Some(id)))
            {
                return mcp::err(
                    ErrorCode::ConsentRequired,
                    "conversation reply must match its parent thread",
                );
            }
            let Some(conversation) = parent_thread.as_deref().or(explicit_thread_id.as_deref())
            else {
                return mcp::err(ErrorCode::ConsentRequired, "conversation identity missing");
            };
            let Some(recipient) = to.as_deref() else {
                return mcp::err(
                    ErrorCode::ConsentRequired,
                    "conversation posts require explicit participant recipient",
                );
            };
            match crate::conversation::authorize_board_peer(
                self,
                &project_id,
                conversation,
                recipient,
            )
            .await
            {
                Ok(guard) => Some(guard),
                Err(code) => return mcp::err(code, "conversation participant not authorized"),
            }
        } else {
            None
        };
        let board_auth_guard = if !managed {
            let guard = self.auth_membership_lock.lock().await;
            if let Some(ref target_fp) = to {
                if let Err(code) =
                    crate::roster::enforce_node_peer_fp_boundary(self, &project_id, target_fp).await
                {
                    return mcp::err(code, format!("unicast delivery to {target_fp} denied"));
                }
                let sealable = match self.peer.state.lock() {
                    Ok(state) => match state.find_session(target_fp) {
                        Some(session) if session.state == SessionState::Revoked => {
                            Err(ErrorCode::PeerRevoked)
                        }
                        Some(session)
                            if session.state == SessionState::Established
                                && session.project_id == project_id
                                && session.session.is_some() =>
                        {
                            Ok(())
                        }
                        _ => Err(ErrorCode::NotPaired),
                    },
                    Err(_) => Err(ErrorCode::NotPaired),
                };
                if let Err(code) = sealable {
                    return mcp::err(code, format!("unicast delivery to {target_fp} failed"));
                }
            } else if let Err(code) = crate::roster::enforce_identity_membership(
                &self.store,
                &project_id,
                &self.public_identity(),
            )
            .await
            {
                return mcp::err(code, "local project membership is not active");
            }
            Some(guard)
        } else {
            None
        };
        let thread_id = parent_thread.or(explicit_thread_id);
        // Managed conversation metadata is private by default. Project-wide
        // sharing or a caller-supplied marker is not conversation consent.
        crate::graph_observation::prepare_markers(
            self,
            &project_id,
            to.is_some(),
            if managed { Some(false) } else { observe_graph },
            &mut markers,
        )
        .await;
        // Two-phase attachment validation: verify paths, secrets, hashes, and
        // the 64 KiB total inline budget before persisting any blob or message.
        struct PreparedAttachment {
            bytes: Vec<u8>,
            mime: Option<String>,
            rel_path: Option<String>,
        }
        let mut prepared_attachments: Vec<PreparedAttachment> = Vec::new();
        if let Some(raw_att_val) = value_arg(args, "attachments").filter(|v| !v.is_null()) {
            let Some(att_arr) = raw_att_val.as_array() else {
                return mcp::err(ErrorCode::ConsentRequired, "attachments must be an array");
            };
            if att_arr.len() > MAX_BOARD_ATTACHMENTS {
                return mcp::err_with_hint(
                    ErrorCode::VersionUnsupported,
                    "attachments exceed the item limit",
                    "reduce the attachment count",
                );
            }
            let mut total_inline_bytes = 0usize;
            let mut total_redacted_inline_bytes = 0usize;
            for item in att_arr {
                let Some(obj) = item.as_object() else {
                    return mcp::err(
                        ErrorCode::ConsentRequired,
                        "each attachment must be a JSON object",
                    );
                };
                let mime = obj
                    .get("mime")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let rel_path = match obj
                    .get("rel_path")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(rp) => match peerpact_proto::canonical_lease_key(rp) {
                        Ok(canon) => Some(canon),
                        Err(err) => return mcp::err(err.code, err.detail),
                    },
                    None => None,
                };
                let explicit_hash = obj
                    .get("hash")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());

                let remaining = INLINE_BLOB_LIMIT.saturating_sub(total_inline_bytes);
                let oversized = || {
                    mcp::err_with_hint(
                        ErrorCode::VersionUnsupported,
                        format!(
                            "inline attachments exceed the {INLINE_BLOB_LIMIT}-byte (64 KiB) source limit"
                        ),
                        "reduce attachment size to <= 64 KiB total",
                    )
                };
                let mut bytes = if let Some(utf8) = obj.get("content_utf8").and_then(Value::as_str)
                {
                    if utf8.len() > remaining {
                        return oversized();
                    }
                    utf8.as_bytes().to_vec()
                } else if let Some(hex_str) = obj.get("bytes_hex").and_then(Value::as_str) {
                    if hex_str.len() > remaining.saturating_mul(2) {
                        return oversized();
                    }
                    match hex::decode(hex_str) {
                        Ok(decoded) => decoded,
                        Err(err) => {
                            return mcp::err(
                                ErrorCode::HashMismatch,
                                format!("invalid attachment bytes_hex: {err}"),
                            );
                        }
                    }
                } else if let Some(hash_str) = explicit_hash {
                    if !is_valid_blake3_hex(hash_str) {
                        return mcp::err(
                            ErrorCode::HashMismatch,
                            "attachment hash must be a 64-character BLAKE3 hex digest",
                        );
                    }
                    // Bound the read itself, not just a metadata check: a blob
                    // may grow concurrently after its metadata was observed.
                    use std::io::Read as _;
                    let hash_lower = hash_str.to_ascii_lowercase();
                    let file = match std::fs::File::open(self.blobs.path_for(&hash_lower)) {
                        Ok(file) => file,
                        Err(err) => {
                            return mcp::err(
                                ErrorCode::HashMismatch,
                                format!("cannot read attachment blob {hash_lower}: {err}"),
                            );
                        }
                    };
                    let bound = u64::try_from(remaining)
                        .unwrap_or(u64::MAX)
                        .saturating_add(1);
                    let mut blob_bytes = Vec::new();
                    if let Err(err) = file.take(bound).read_to_end(&mut blob_bytes) {
                        return mcp::err(
                            ErrorCode::HashMismatch,
                            format!("cannot read attachment blob {hash_lower}: {err}"),
                        );
                    }
                    if blob_bytes.len() > remaining {
                        return oversized();
                    }
                    blob_bytes
                } else {
                    return mcp::err(
                        ErrorCode::ConsentRequired,
                        "attachment requires content_utf8, bytes_hex, or hash",
                    );
                };
                total_inline_bytes = total_inline_bytes.saturating_add(bytes.len());

                // Caller hashes bind the original bytes. Redaction may change
                // the digest; the final digest is computed when storing below.
                let actual_hash = blake3::hash(&bytes).to_hex().to_string();
                if let Some(expected_hash) = explicit_hash {
                    if !actual_hash.eq_ignore_ascii_case(expected_hash) {
                        return mcp::err(
                            ErrorCode::HashMismatch,
                            format!(
                                "attachment hash {expected_hash} does not match content digest {actual_hash}"
                            ),
                        );
                    }
                }

                // Every encoding passes the scanner. Lossy decoding exposes
                // ASCII secrets inside binary blobs, but binary bytes are never
                // rewritten: a secret in non-UTF-8 data fails closed instead.
                let valid_utf8 = std::str::from_utf8(&bytes).is_ok();
                let mode = if valid_utf8 {
                    egress_mode
                } else {
                    EgressMode::FailClosed
                };
                let att_egress = match egress_guard::inspect_and_redact(
                    &String::from_utf8_lossy(&bytes),
                    mode,
                ) {
                    Ok(outcome) => outcome,
                    Err(violation) => {
                        let detail = json!({
                            "project_id": project_id,
                            "channel": channel,
                            "attachment": rel_path,
                            "kinds": violation.kinds,
                        })
                        .to_string();
                        let _audit_outcome = self
                            .store
                            .audit(
                                "user",
                                "board.post.secret_denied",
                                Some(&channel_id),
                                AuditResult::Denied,
                                Some(&detail),
                            )
                            .await;
                        return mcp::err_with_hint(
                            ErrorCode::ConsentRequired,
                            format!(
                                "live secret detected ({}); remove it from the attachment before retrying",
                                violation.kinds.join(", ")
                            ),
                            "use auto_redact=true for UTF-8 text, or scrub binary attachment secrets locally",
                        );
                    }
                };
                if valid_utf8 && att_egress.redacted_count > 0 {
                    bytes = att_egress.text.into_bytes();
                }
                total_redacted_inline_bytes =
                    total_redacted_inline_bytes.saturating_add(bytes.len());
                if total_redacted_inline_bytes > INLINE_BLOB_LIMIT {
                    return oversized();
                }
                total_redacted_count =
                    total_redacted_count.saturating_add(att_egress.redacted_count);
                for kind in att_egress.redacted_kinds {
                    if !all_redacted_kinds.contains(&kind) {
                        all_redacted_kinds.push(kind);
                    }
                }
                prepared_attachments.push(PreparedAttachment {
                    bytes,
                    mime,
                    rel_path,
                });
            }
        }

        let mut frame_attachments: Vec<BoardAttachment> =
            Vec::with_capacity(prepared_attachments.len());
        let mut attachment_metas: Vec<Value> = Vec::with_capacity(prepared_attachments.len());
        for att in prepared_attachments {
            let stored_hash = match self.blobs.put(&att.bytes) {
                Ok(h) => h,
                Err(err) => return mcp::err(err.code, err.detail),
            };
            let size_bytes = u64::try_from(att.bytes.len()).unwrap_or(u64::MAX);
            if let Err(err) = self
                .record_artifact_blob(
                    &stored_hash,
                    size_bytes,
                    att.mime.as_deref(),
                    att.rel_path.as_deref(),
                    true,
                )
                .await
            {
                return store_error(err);
            }
            attachment_metas.push(attachment_meta_json(
                &stored_hash,
                size_bytes,
                att.mime.as_deref(),
                att.rel_path.as_deref(),
            ));
            frame_attachments.push(BoardAttachment {
                hash: stored_hash,
                size_bytes,
                mime: att.mime,
                rel_path: att.rel_path,
                bytes_hex: Some(hex::encode(&att.bytes)),
            });
        }

        if let Err(err) = self.ensure_project_and_channel(&project_id, &channel).await {
            return store_error(err);
        }

        let mut mentions = self
            .extract_and_resolve_mentions(&project_id, &text, &explicit_mentions)
            .await;
        let is_handoff = is_auto_handoff_capsule(&markers, &tags);
        let hop_count = if is_handoff {
            mentions.retain(|m| !m.eq_ignore_ascii_case("@all"));
            Some(i64_arg(args, "hop_count").unwrap_or(1).clamp(0, 1))
        } else {
            None
        };
        let seq = match self.store.next_seq(&project_id, &channel_id).await {
            Ok(seq) => seq,
            Err(err) => return store_error(err),
        };
        let seq_i64 = i64::try_from(seq).unwrap_or(i64::MAX);
        let mut body_obj = serde_json::Map::new();
        body_obj.insert("type".to_owned(), json!("board"));
        body_obj.insert("text".to_owned(), json!(text));
        body_obj.insert("mentions".to_owned(), json!(mentions));
        if !tags.is_empty() {
            body_obj.insert("tags".to_owned(), json!(tags));
        }
        if !markers.is_empty() {
            body_obj.insert("markers".to_owned(), json!(markers));
        }
        if let Some(ref tid) = thread_id {
            body_obj.insert("thread_id".to_owned(), json!(tid));
        }
        if let Some(ref target_fp) = to {
            body_obj.insert("to_fp".to_owned(), json!(target_fp));
        }
        if !attachment_metas.is_empty() {
            body_obj.insert("attachments".to_owned(), json!(attachment_metas));
        }
        if let Some(hc) = hop_count {
            body_obj.insert("hop_count".to_owned(), json!(hc));
            body_obj.insert("max_hops".to_owned(), json!(1));
        }
        if total_redacted_count > 0 {
            body_obj.insert("redacted".to_owned(), json!(true));
            body_obj.insert("redacted_count".to_owned(), json!(total_redacted_count));
            body_obj.insert("redacted_kinds".to_owned(), json!(all_redacted_kinds));
        }
        let body = Value::Object(body_obj).to_string();
        // Sequence numbers are per channel. Two concurrent first posts can
        // share a timestamp, but their ids must remain globally distinct.
        let channel_hash = blake3::hash(channel_id.as_bytes()).to_hex();
        let msg_id = format!(
            "{}-{}-{}-{seq}",
            self.device_fp,
            peerpact_store::now_ms(),
            &channel_hash[..16]
        );

        if let Err(err) = crate::graph_observation::insert_local(
            self,
            &NewMessage {
                msg_id: &msg_id,
                project_id: &project_id,
                channel_id: &channel_id,
                seq: Some(seq_i64),
                author_fp: &self.device_fp,
                kind: "board",
                body_json: &body,
                ref_seq,
                created_at: peerpact_store::now_ms(),
            },
            to.as_deref(),
            &markers,
        )
        .await
        {
            return store_error(err);
        }
        let audit_detail = if total_redacted_count > 0 {
            Some(
                json!({
                    "redacted_count": total_redacted_count,
                    "redacted_kinds": all_redacted_kinds,
                })
                .to_string(),
            )
        } else {
            None
        };
        if let Err(err) = self
            .store
            .audit(
                "user",
                "board.post",
                Some(&msg_id),
                AuditResult::Ok,
                audit_detail.as_deref(),
            )
            .await
        {
            return store_error(err);
        }

        // Seal and queue for every established peer. A failure here is not a tool
        // failure: the message is already durable locally, and the frame stays in the
        // outbox until its peer acknowledges it. Reporting an error would make a local
        // post fail because a remote peer is offline, which inverts the point of the
        // outbox.
        let frame = PeerFrame::Board {
            project_id: project_id.clone(),
            channel: channel.clone(),
            msg_id: msg_id.clone(),
            text: text.clone(),
            seq: Some(seq_i64),
            mentions: mentions.clone(),
            tags,
            markers,
            ref_seq,
            ref_msg_id,
            thread_id: thread_id.clone(),
            wake_target,
            attachments: frame_attachments,
        };
        if let Some(ref target_fp) = to {
            // Commit local Board and sealed outbox while membership is fenced,
            // then release the guard before any network flush.
            let queued = self.enqueue_frame_to(&project_id, target_fp, &frame).await;
            drop(conversation_guard);
            drop(board_auth_guard);
            match queued {
                Ok(true) => {
                    let _flushed = self.flush_outbox().await;
                }
                Ok(false) => {}
                Err(code) => {
                    return mcp::err(code, format!("unicast delivery to {target_fp} failed"))
                }
            }
        } else {
            let queued = self.enqueue_frame(&project_id, &frame).await;
            drop(board_auth_guard);
            match queued {
                Ok(n) if n > 0 => {
                    let _flushed = self.flush_outbox().await;
                }
                Ok(_) => {}
                Err(code) => {
                    tracing::debug!(code = code.as_str(), "board frame stayed in the outbox");
                }
            }
        }

        // A positive tool result establishes local persistence only.
        // Remote observation must not be inferred from queue acceptance.
        let recent: Vec<_> = self
            .recent_flow_events(Some(&project_id))
            .into_iter()
            .rev()
            .filter(|ev| {
                ev.from_fp.eq_ignore_ascii_case(&self.device_fp)
                    && ev.ref_id.as_deref() == Some(msg_id.as_str())
                    && ev.channel.as_deref() == Some(channel.as_str())
                    && (ev.summary.starts_with("board ") || ev.summary.starts_with("board:"))
                    && ev.delivery_evidence.is_some()
            })
            .take(64)
            .collect();
        let mut resp = serde_json::Map::new();
        resp.insert("local_persisted".to_owned(), json!(true));
        resp.insert("remote_delivery_verified".to_owned(), json!(false));
        resp.insert("remote_delivery_status".to_owned(), json!("unknown"));
        resp.insert("recent_delivery_evidence".to_owned(), json!(recent));
        resp.insert("msg_id".to_owned(), json!(msg_id));
        resp.insert("seq".to_owned(), json!(seq_i64));
        resp.insert("channel".to_owned(), json!(channel));
        resp.insert("project_id".to_owned(), json!(project_id));
        resp.insert("mentions".to_owned(), json!(mentions));
        resp.insert("thread_id".to_owned(), json!(thread_id));
        resp.insert("redacted".to_owned(), json!(total_redacted_count > 0));
        resp.insert("redacted_count".to_owned(), json!(total_redacted_count));
        resp.insert("redacted_kinds".to_owned(), json!(all_redacted_kinds));
        if !attachment_metas.is_empty() {
            resp.insert("attachments".to_owned(), json!(attachment_metas));
        }
        if let Some(hc) = hop_count {
            resp.insert("hop_count".to_owned(), json!(hc));
            resp.insert("max_hops".to_owned(), json!(1));
        }
        mcp::ok(Value::Object(resp))
    }

    async fn board_read(&self, args: &Value) -> Value {
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        let channel = str_arg(args, "channel").unwrap_or("general").to_owned();
        let channel_id = format!("{project_id}:{channel}");
        let since_seq = i64_arg(args, "since_seq").unwrap_or(0);
        let limit = i64_arg(args, "limit").unwrap_or(50).clamp(1, 500);
        let seqs = i64_vec_arg(args, "seqs");
        let thread_id = str_arg(args, "thread_id")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let ref_seq = i64_arg(args, "ref_seq");
        let tag = str_arg(args, "tag")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let marker = str_arg(args, "marker")
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if seqs.is_none()
            && thread_id.is_none()
            && ref_seq.is_none()
            && tag.is_none()
            && marker.is_none()
        {
            return match self
                .store
                .messages_since(&project_id, &channel_id, since_seq, limit)
                .await
            {
                Ok(messages) => {
                    let items: Vec<Value> = messages
                        .into_iter()
                        .map(|message| {
                            let mut obj = serde_json::Map::new();
                            obj.insert("msg_id".to_owned(), json!(message.msg_id));
                            obj.insert("seq".to_owned(), json!(message.seq));
                            obj.insert("author_fp".to_owned(), json!(message.author_fp));
                            obj.insert("kind".to_owned(), json!(message.kind));
                            obj.insert("body".to_owned(), json!(message.body_json));
                            if message.author_fp != self.device_fp {
                                let text = extract_board_text(&message.body_json);
                                obj.insert(
                                    "framed_body".to_owned(),
                                    json!(wrap_peer_content(&message.author_fp, &text)),
                                );
                            }
                            obj.insert("ref_seq".to_owned(), json!(message.ref_seq));
                            obj.insert("created_at".to_owned(), json!(message.created_at));
                            Value::Object(obj)
                        })
                        .collect();
                    mcp::ok(json!({"messages": items, "channel": channel}))
                }
                Err(err) => store_error(err),
            };
        }

        if let Some(ref list) = seqs {
            if list.is_empty() {
                return mcp::ok(json!({"messages": [], "channel": channel}));
            }
        }

        let thread_root_num = thread_id.and_then(|tid| tid.parse::<i64>().ok());
        let mut qb = if let Some(root_num) = thread_root_num {
            let mut b = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
                "WITH RECURSIVE thread_msgs(seq) AS (
                   SELECT seq FROM messages
                   WHERE project_id = ",
            );
            b.push_bind(&project_id);
            b.push(" AND channel_id = ");
            b.push_bind(&channel_id);
            b.push(" AND seq = ");
            b.push_bind(root_num);
            b.push(
                " UNION ALL
                   SELECT m.seq FROM messages m
                   JOIN thread_msgs t ON m.ref_seq = t.seq
                   WHERE m.project_id = ",
            );
            b.push_bind(&project_id);
            b.push(" AND m.channel_id = ");
            b.push_bind(&channel_id);
            b.push(
                " )
                  SELECT msg_id, seq, author_fp, kind, body_json, ref_seq, created_at
                  FROM messages WHERE project_id = ",
            );
            b
        } else {
            sqlx::QueryBuilder::<sqlx::Sqlite>::new(
                "SELECT msg_id, seq, author_fp, kind, body_json, ref_seq, created_at
                 FROM messages WHERE project_id = ",
            )
        };
        qb.push_bind(&project_id);
        qb.push(" AND channel_id = ");
        qb.push_bind(&channel_id);
        qb.push(" AND seq IS NOT NULL AND seq > ");
        qb.push_bind(since_seq);

        if let Some(ref list) = seqs {
            qb.push(" AND seq IN (");
            let mut sep = qb.separated(", ");
            for s in list {
                sep.push_bind(*s);
            }
            qb.push(")");
        }
        if let Some(r) = ref_seq {
            qb.push(" AND ref_seq = ");
            qb.push_bind(r);
        }
        if let Some(t) = tag {
            qb.push(
                " AND CASE WHEN json_valid(body_json) AND json_type(body_json, '$.tags') = 'array'
                  THEN EXISTS (SELECT 1 FROM json_each(body_json, '$.tags') WHERE value = ",
            );
            qb.push_bind(t);
            qb.push(") ELSE 0 END = 1");
        }
        if let Some(m) = marker {
            qb.push(
                " AND CASE WHEN json_valid(body_json) AND json_type(body_json, '$.markers') = 'array'
                  THEN EXISTS (
                    SELECT 1 FROM json_each(body_json, '$.markers')
                    WHERE CASE WHEN json_type(value) = 'object' THEN json_extract(value, '$.kind') ELSE value END = ",
            );
            qb.push_bind(m);
            qb.push(") ELSE 0 END = 1");
        }
        if let Some(tid) = thread_id {
            if thread_root_num.is_some() {
                qb.push(
                    " AND (seq IN (SELECT seq FROM thread_msgs)
                      OR CASE WHEN json_valid(body_json) THEN json_extract(body_json, '$.thread_id') END = ",
                );
                qb.push_bind(tid);
                qb.push(")");
            } else {
                qb.push(" AND CASE WHEN json_valid(body_json) THEN json_extract(body_json, '$.thread_id') END = ");
                qb.push_bind(tid);
            }
        }
        qb.push(" ORDER BY seq ASC LIMIT ");
        qb.push_bind(limit);

        match qb.build().fetch_all(self.store.pool()).await {
            Ok(rows) => {
                use sqlx::Row;
                let mut items = Vec::with_capacity(rows.len());
                for row in rows {
                    let author_fp = row.try_get::<String, _>("author_fp").unwrap_or_default();
                    let body_json = row.try_get::<String, _>("body_json").unwrap_or_default();
                    let mut obj = serde_json::Map::new();
                    obj.insert(
                        "msg_id".to_owned(),
                        json!(row.try_get::<String, _>("msg_id").unwrap_or_default()),
                    );
                    obj.insert(
                        "seq".to_owned(),
                        json!(row.try_get::<Option<i64>, _>("seq").ok().flatten()),
                    );
                    obj.insert("author_fp".to_owned(), json!(author_fp));
                    obj.insert(
                        "kind".to_owned(),
                        json!(row.try_get::<String, _>("kind").unwrap_or_default()),
                    );
                    obj.insert("body".to_owned(), json!(body_json));
                    if author_fp != self.device_fp {
                        let text = extract_board_text(&body_json);
                        obj.insert(
                            "framed_body".to_owned(),
                            json!(wrap_peer_content(&author_fp, &text)),
                        );
                    }
                    obj.insert(
                        "ref_seq".to_owned(),
                        json!(row.try_get::<Option<i64>, _>("ref_seq").ok().flatten()),
                    );
                    obj.insert(
                        "created_at".to_owned(),
                        json!(row.try_get::<i64, _>("created_at").unwrap_or(0)),
                    );
                    items.push(Value::Object(obj));
                }
                mcp::ok(json!({"messages": items, "channel": channel}))
            }
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    async fn board_search(&self, args: &Value) -> Value {
        let query = str_arg(args, "query").unwrap_or_default();
        if query.is_empty() {
            return mcp::err(ErrorCode::ConsentRequired, "query is required");
        }
        let project_id = str_arg(args, "project_id")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default");
        let channel = str_arg(args, "channel")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let author_fp = str_arg(args, "author_fp")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let tag = str_arg(args, "tag")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let marker = str_arg(args, "marker")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let thread_id = str_arg(args, "thread_id")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let limit = i64_arg(args, "limit").unwrap_or(50).clamp(1, 500);
        // Bind the pattern; never interpolate it into SQL. The escape characters
        // are the ones SQLite's LIKE honours.
        let pattern = format!(
            "%{}%",
            query
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        );
        let channel_id = channel.map(|ch| format!("{project_id}:{ch}"));
        let thread_root_num = thread_id.and_then(|tid| tid.parse::<i64>().ok());

        let mut qb = if let Some(root_num) = thread_root_num {
            let mut b = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
                "WITH RECURSIVE thread_msgs(channel_id, seq) AS (
                   SELECT channel_id, seq FROM messages
                   WHERE project_id = ",
            );
            b.push_bind(project_id);
            b.push(" AND seq = ");
            b.push_bind(root_num);
            if let Some(ref cid) = channel_id {
                b.push(" AND channel_id = ");
                b.push_bind(cid.as_str());
            }
            b.push(
                " UNION ALL
                   SELECT m.channel_id, m.seq FROM messages m
                   JOIN thread_msgs t ON m.channel_id = t.channel_id AND m.ref_seq = t.seq
                   WHERE m.project_id = ",
            );
            b.push_bind(project_id);
            b.push(" ) SELECT msg_id, seq, author_fp, body_json FROM messages WHERE project_id = ");
            b
        } else {
            sqlx::QueryBuilder::<sqlx::Sqlite>::new(
                "SELECT msg_id, seq, author_fp, body_json FROM messages WHERE project_id = ",
            )
        };
        qb.push_bind(project_id);
        qb.push(" AND body_json LIKE ");
        qb.push_bind(pattern);
        qb.push(" ESCAPE '\\'");
        if let Some(ref cid) = channel_id {
            qb.push(" AND channel_id = ");
            qb.push_bind(cid.as_str());
        } else {
            qb.push(" AND kind = 'board'");
        }
        if let Some(author) = author_fp {
            qb.push(" AND author_fp = ");
            qb.push_bind(author);
        }
        if let Some(t) = tag {
            qb.push(
                " AND CASE WHEN json_valid(body_json) AND json_type(body_json, '$.tags') = 'array'
                  THEN EXISTS (SELECT 1 FROM json_each(body_json, '$.tags') WHERE value = ",
            );
            qb.push_bind(t);
            qb.push(") ELSE 0 END = 1");
        }
        if let Some(m) = marker {
            qb.push(
                " AND CASE WHEN json_valid(body_json) AND json_type(body_json, '$.markers') = 'array'
                  THEN EXISTS (
                    SELECT 1 FROM json_each(body_json, '$.markers')
                    WHERE CASE WHEN json_type(value) = 'object' THEN json_extract(value, '$.kind') ELSE value END = ",
            );
            qb.push_bind(m);
            qb.push(") ELSE 0 END = 1");
        }
        if let Some(tid) = thread_id {
            if thread_root_num.is_some() {
                qb.push(
                    " AND (EXISTS (SELECT 1 FROM thread_msgs t WHERE t.channel_id = messages.channel_id AND t.seq = messages.seq)
                      OR CASE WHEN json_valid(body_json) THEN json_extract(body_json, '$.thread_id') END = ",
                );
                qb.push_bind(tid);
                qb.push(")");
            } else {
                qb.push(" AND CASE WHEN json_valid(body_json) THEN json_extract(body_json, '$.thread_id') END = ");
                qb.push_bind(tid);
            }
        }
        qb.push(" ORDER BY seq DESC LIMIT ");
        qb.push_bind(limit);

        let rows = qb.build().fetch_all(self.store.pool()).await;
        match rows {
            Ok(rows) => {
                use sqlx::Row;
                let mut hits = Vec::with_capacity(rows.len());
                for row in rows {
                    let author_fp = row.try_get::<String, _>("author_fp").unwrap_or_default();
                    let body_json = row.try_get::<String, _>("body_json").unwrap_or_default();
                    let mut obj = serde_json::Map::new();
                    obj.insert(
                        "msg_id".to_owned(),
                        json!(row.try_get::<String, _>("msg_id").unwrap_or_default()),
                    );
                    obj.insert(
                        "seq".to_owned(),
                        json!(row.try_get::<Option<i64>, _>("seq").ok().flatten()),
                    );
                    obj.insert("author_fp".to_owned(), json!(author_fp));
                    obj.insert("body".to_owned(), json!(body_json));
                    if author_fp != self.device_fp {
                        let text = extract_board_text(&body_json);
                        obj.insert(
                            "framed_body".to_owned(),
                            json!(wrap_peer_content(&author_fp, &text)),
                        );
                    }
                    hits.push(Value::Object(obj));
                }
                mcp::ok(json!({"hits": hits}))
            }
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    async fn channel_list(&self, args: &Value) -> Value {
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        let rows = sqlx::query("SELECT name FROM channels WHERE project_id = ? ORDER BY name")
            .bind(&project_id)
            .fetch_all(self.store.pool())
            .await;
        match rows {
            Ok(rows) => {
                use sqlx::Row;
                let mut names = Vec::with_capacity(rows.len());
                for row in rows {
                    names.push(row.try_get::<String, _>("name").unwrap_or_default());
                }
                mcp::ok(json!({"channels": names}))
            }
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    async fn channel_join(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let project_id = str_arg(args, "project_id")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_owned();
        let channel = str_arg(args, "channel")
            .unwrap_or_default()
            .trim()
            .to_owned();
        if channel.is_empty() {
            return mcp::err(ErrorCode::ConsentRequired, "channel is required");
        }
        let action = str_arg(args, "action").unwrap_or("subscribe").trim();
        let sub_state = match action {
            "subscribe" => "subscribed",
            "unsubscribe" => "unsubscribed",
            "mute" => "muted",
            other => {
                return mcp::err(
                    ErrorCode::ConsentRequired,
                    format!("invalid channel_join action '{other}'; expected subscribe, unsubscribe, or mute"),
                );
            }
        };

        let raw_tail = format!("{project_id}.{channel}");
        let sub_key = format!("channel_sub.{raw_tail}");
        let sub_key_v2 = crate::graph::format_channel_sub_v2_key(&project_id, &channel);
        let channel_id = format!("{project_id}:{channel}");

        let mut conn = match self.store.pool().acquire().await {
            Ok(c) => c,
            Err(err) => return store_error(StoreError::from(err)),
        };
        if let Err(err) = sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await {
            return store_error(StoreError::from(err));
        }

        let tx_res: Result<(), StoreError> = async {
            use sqlx::Row;

            let existing_legacy: Option<String> =
                sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
                    .bind(&sub_key)
                    .fetch_optional(&mut *conn)
                    .await?;

            let v2_keys: Vec<String> =
                sqlx::query_scalar("SELECT k FROM local_device WHERE k LIKE 'channel_sub_v2.%'")
                    .fetch_all(&mut *conn)
                    .await?;
            let mut self_v2_existed = false;
            let mut has_v2_collision = false;
            for k in &v2_keys {
                if let Some((owner, ch)) = crate::graph::parse_channel_sub_v2_key(k) {
                    if owner == project_id && ch == channel {
                        self_v2_existed = true;
                    } else if format!("{owner}.{ch}") == raw_tail {
                        has_v2_collision = true;
                    }
                }
            }
            let any_v2_claims_raw_tail = self_v2_existed || has_v2_collision;

            let ch_rows = sqlx::query("SELECT project_id, name FROM channels")
                .fetch_all(&mut *conn)
                .await?;
            let raw_channel_pairs: Vec<(String, String)> = ch_rows
                .into_iter()
                .filter_map(|r| {
                    let pid = r.try_get::<String, _>("project_id").ok()?;
                    let name = r.try_get::<String, _>("name").ok()?;
                    Some((pid, name))
                })
                .collect();
            let db_known_projects: Vec<String> =
                sqlx::query_scalar::<_, String>("SELECT project_id FROM projects")
                    .fetch_all(&mut *conn)
                    .await?
                    .into_iter()
                    .filter(|pid| !pid.trim().is_empty())
                    .collect();
            let channel_pairs = crate::graph::augment_channel_pairs_from_known_projects(
                &raw_channel_pairs,
                &db_known_projects,
                &[raw_tail.as_str()],
            );
            let mut known_projects = db_known_projects.clone();
            if !known_projects.iter().any(|p| p.trim() == project_id) {
                known_projects.push(project_id.clone());
            }

            let has_schema_collision = channel_pairs.iter().any(|(pid, ch)| {
                let pid_t = pid.trim();
                let ch_t = ch.trim();
                !pid_t.is_empty()
                    && !ch_t.is_empty()
                    && format!("{pid_t}.{ch_t}") == raw_tail
                    && (pid_t != project_id || ch_t != channel)
            }) || db_known_projects.iter().any(|pid| {
                let pid_t = pid.trim();
                !pid_t.is_empty()
                    && pid_t != project_id
                    && raw_tail
                        .strip_prefix(pid_t)
                        .and_then(|s| s.strip_prefix('.'))
                        .is_some_and(|ch| !ch.trim().is_empty())
            });

            if let Some(ref legacy_val) = existing_legacy {
                if !any_v2_claims_raw_tail {
                    if let Some((legacy_owner, legacy_ch)) =
                        crate::graph::resolve_legacy_channel_sub_owner(
                            &raw_tail,
                            &channel_pairs,
                            &known_projects,
                            false,
                        )
                    {
                        if legacy_owner != project_id || legacy_ch != channel {
                            let owner_v2 =
                                crate::graph::format_channel_sub_v2_key(&legacy_owner, &legacy_ch);
                            sqlx::query(
                                "INSERT INTO local_device (k, v) VALUES (?, ?)
                                 ON CONFLICT(k) DO NOTHING",
                            )
                            .bind(owner_v2)
                            .bind(legacy_val.as_str())
                            .execute(&mut *conn)
                            .await?;
                        }
                    }
                }
            }

            preserve_channel_less_project_legacy_subs_tx(
                &mut conn,
                &project_id,
                Some(&channel),
                &raw_channel_pairs,
                &db_known_projects,
                &v2_keys,
            )
            .await?;

            let now = peerpact_store::now_ms();
            sqlx::query(
                "INSERT INTO projects (project_id, name, repo_url, last_seq, created_at, updated_at)
                 VALUES (?, ?, NULL, 0, ?, ?)
                 ON CONFLICT(project_id) DO UPDATE SET
                   name = excluded.name,
                   repo_url = excluded.repo_url,
                   updated_at = excluded.updated_at",
            )
            .bind(&project_id)
            .bind(&project_id)
            .bind(now)
            .bind(now)
            .execute(&mut *conn)
            .await?;
            sqlx::query(
                "INSERT INTO channels (channel_id, project_id, name, created_at)
                 VALUES (?, ?, ?, ?)
                 ON CONFLICT(project_id, name) DO NOTHING",
            )
            .bind(&channel_id)
            .bind(&project_id)
            .bind(&channel)
            .bind(now)
            .execute(&mut *conn)
            .await?;

            sqlx::query(
                "INSERT INTO local_device (k, v) VALUES (?, ?)
                 ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            )
            .bind(&sub_key_v2)
            .bind(sub_state)
            .execute(&mut *conn)
            .await?;

            if !has_v2_collision && !has_schema_collision {
                sqlx::query(
                    "INSERT INTO local_device (k, v) VALUES (?, ?)
                     ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                )
                .bind(&sub_key)
                .bind(sub_state)
                .execute(&mut *conn)
                .await?;
            } else if existing_legacy.is_some()
                && self_v2_existed
                && !has_v2_collision
                && has_schema_collision
            {
                sqlx::query("DELETE FROM local_device WHERE k = ?")
                    .bind(&sub_key)
                    .execute(&mut *conn)
                    .await?;
            }
            Ok(())
        }
        .await;

        match tx_res {
            Ok(()) => {
                if let Err(err) = sqlx::query("COMMIT").execute(&mut *conn).await {
                    return store_error(StoreError::from(err));
                }
            }
            Err(err) => {
                sqlx::query("ROLLBACK").execute(&mut *conn).await.ok();
                return store_error(err);
            }
        }

        mcp::ok(json!({
            "channel": channel,
            "project_id": project_id,
            "action": action,
            "subscribed": sub_state == "subscribed",
        }))
    }

    async fn wait(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let since_seq = i64_arg(args, "since_seq").unwrap_or(0);
        let timeout_s = i64_arg(args, "timeout_s").unwrap_or(240).clamp(0, 240);
        let timeout = std::time::Duration::from_secs(u64::try_from(timeout_s).unwrap_or(240));
        let filter = EventFilter::from_args(args);
        if timeout.is_zero() {
            // Poll one finite snapshot. An earlier unrelated event must not
            // hide an already queued mention behind a zero-length deadline.
            for event in self.events.pending(since_seq) {
                if self.event_matches_filter(&event, &filter).await {
                    return mcp::ok(json!({"event": event}));
                }
            }
            return mcp::ok(json!({"event": null}));
        }
        let deadline = tokio::time::Instant::now() + timeout;
        let mut scan_seq = since_seq;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let candidate = self.events.wait_for(scan_seq, remaining).await;
            let Some(event) = candidate else {
                return mcp::ok(json!({"event": null}));
            };
            scan_seq = scan_seq.max(event.seq);
            if self.event_matches_filter(&event, &filter).await {
                return mcp::ok(json!({"event": event}));
            }
            if tokio::time::Instant::now() >= deadline {
                return mcp::ok(json!({"event": null}));
            }
        }
    }

    async fn inbox(&self, args: &Value) -> Value {
        let since_seq = i64_arg(args, "since_seq").unwrap_or(0);
        let filter = EventFilter::from_args(args);
        let candidates = self.events.pending(since_seq);
        let mut events = Vec::with_capacity(candidates.len());
        for event in candidates {
            if self.event_matches_filter(&event, &filter).await {
                events.push(event);
            }
        }
        mcp::ok(json!({"events": events, "count": events.len()}))
    }

    async fn task_propose(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let Some(_workload_guard) = self.try_begin_workload() else {
            return mcp::err(
                ErrorCode::RateLimited,
                "an update is applying; new tasks are temporarily paused",
            );
        };
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        let title = str_arg(args, "title").unwrap_or_default().to_owned();
        if title.is_empty() {
            return mcp::err(ErrorCode::ConsentRequired, "title is required");
        }
        let assigned_to = str_arg(args, "assigned_to")
            .map(str::trim)
            .filter(|fp| !fp.is_empty())
            .map(str::to_owned);
        let unicast = bool_arg(args, "unicast").unwrap_or(false);
        if unicast {
            let Some(ref target_fp) = assigned_to else {
                return mcp::err(
                    ErrorCode::ConsentRequired,
                    "assigned_to is required when unicast is true",
                );
            };
            if let Err(code) = self.ensure_unicast_session(&project_id, target_fp) {
                return mcp::err(
                    code,
                    format!("peer {target_fp} is not paired for project {project_id}"),
                );
            }
        }
        let explicit_verifier = str_arg(args, "verifier_fp")
            .map(str::trim)
            .filter(|fp| !fp.is_empty())
            .map(str::to_owned);
        if let (Some(verifier), Some(assignee)) = (&explicit_verifier, &assigned_to) {
            if verifier == assignee {
                return mcp::err(
                    ErrorCode::ConsentRequired,
                    "verifier_fp must differ from assigned_to",
                );
            }
        }
        let verifier_fp: Option<String> = if let Some(verifier) = explicit_verifier {
            Some(verifier)
        } else {
            assigned_to
                .as_deref()
                .filter(|fp| *fp != self.device_fp.as_str())
                .map(|_| self.device_fp.clone())
        };
        let depends_on: Vec<String> = string_vec_arg(args, "depends_on")
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        for dep_id in &depends_on {
            let exists: Option<i64> = sqlx::query_scalar(
                "SELECT 1 FROM tasks WHERE project_id = ? AND task_id = ? LIMIT 1",
            )
            .bind(&project_id)
            .bind(dep_id)
            .fetch_optional(self.store.pool())
            .await
            .ok()
            .flatten();
            if exists.is_none() {
                return mcp::err(
                    ErrorCode::PathConflict,
                    format!("missing dependency '{dep_id}' in project '{project_id}'"),
                );
            }
        }
        if let Err(err) = self
            .store
            .upsert_project(&project_id, &project_id, None)
            .await
        {
            return store_error(err);
        }
        let id_seq = self.local_id_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let task_id = format!("{}-{}-{id_seq}", self.device_fp, peerpact_store::now_ms());
        let mut contract_map = serde_json::Map::new();
        contract_map.insert("task_id".to_owned(), json!(task_id));
        contract_map.insert("title".to_owned(), json!(title));
        contract_map.insert(
            "owned_paths".to_owned(),
            args.get("owned_paths").cloned().unwrap_or(json!([])),
        );
        contract_map.insert(
            "acceptance".to_owned(),
            args.get("acceptance").cloned().unwrap_or(json!([])),
        );
        if !depends_on.is_empty() {
            contract_map.insert("depends_on".to_owned(), json!(depends_on));
        }
        if let Some(ref assignee) = assigned_to {
            contract_map.insert("assigned_to".to_owned(), json!(assignee));
        }
        if let Some(ref verifier) = verifier_fp {
            contract_map.insert("verifier_fp".to_owned(), json!(verifier));
        }
        if let Some(role) = str_arg(args, "role")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            contract_map.insert("role".to_owned(), json!(role));
        }
        if let Some(group) = str_arg(args, "group")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            contract_map.insert("group".to_owned(), json!(group));
        }
        contract_map.insert("author_fp".to_owned(), json!(self.device_fp));
        let contract = Value::Object(contract_map).to_string();
        let now = peerpact_store::now_ms();
        let result = sqlx::query(
            "INSERT INTO tasks
               (task_id, project_id, title, contract_json, state, author_fp, assignee_fp,
                verifier_fp, created_at, updated_at)
             VALUES (?, ?, ?, ?, 'proposed', ?, ?, ?, ?, ?)",
        )
        .bind(&task_id)
        .bind(&project_id)
        .bind(&title)
        .bind(&contract)
        .bind(&self.device_fp)
        .bind(assigned_to.as_deref())
        .bind(verifier_fp.as_deref())
        .bind(now)
        .bind(now)
        .execute(self.store.pool())
        .await;
        match result {
            Ok(_) => {
                // Broadcast before the tool reports success: a peer that never learns
                // of a proposal cannot accept it, and the outbox is the durability that
                // makes this safe to do after the local row lands.
                let frame = PeerFrame::Task {
                    project_id: project_id.clone(),
                    task_id: task_id.clone(),
                    title: title.clone(),
                    state: "proposed".to_owned(),
                    contract_json: contract.clone(),
                };
                if unicast {
                    if let Some(ref target_fp) = assigned_to {
                        if let Err(code) = self.send_frame_to(&project_id, target_fp, &frame).await
                        {
                            return mcp::err(
                                code,
                                format!("unicast task delivery to {target_fp} failed"),
                            );
                        }
                    }
                } else if let Err(code) = self.send_frame(&project_id, &frame).await {
                    tracing::debug!(code = code.as_str(), "task frame stayed in the outbox");
                }
                mcp::ok(json!({"task_id": task_id, "state": "proposed"}))
            }
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    async fn task_update(&self, args: &Value) -> Value {
        let requested = str_arg(args, "state")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let target: &'static str = match requested {
            None | Some("active") => "active",
            Some("blocked") => "blocked",
            Some("proposed") => {
                return mcp::err(
                    ErrorCode::ConsentRequired,
                    "task_update cannot transition a task to 'proposed'",
                );
            }
            Some(other) => {
                return mcp::err(
                    ErrorCode::VersionUnsupported,
                    format!("task_update supports only 'active' or 'blocked', got '{other}'"),
                );
            }
        };
        self.task_transition(args, target).await
    }

    pub(crate) async fn unverified_blocking_deps(
        &self,
        project_id: &str,
        contract_json: &str,
    ) -> Result<Vec<String>, StoreError> {
        let Ok(val) = serde_json::from_str::<Value>(contract_json) else {
            return Ok(Vec::new());
        };
        let Some(deps) = val.get("depends_on").and_then(Value::as_array) else {
            return Ok(Vec::new());
        };
        let mut blocking = Vec::new();
        for dep in deps {
            let Some(dep_id) = dep.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            let dep_state: Option<String> =
                sqlx::query_scalar("SELECT state FROM tasks WHERE project_id = ? AND task_id = ?")
                    .bind(project_id)
                    .bind(dep_id)
                    .fetch_optional(self.store.pool())
                    .await?;
            if dep_state.as_deref() != Some("verified") {
                blocking.push(dep_id.to_owned());
            }
        }
        Ok(blocking)
    }

    pub(crate) async fn emit_ready_dependents(&self, project_id: &str, verified_task_id: &str) {
        let Ok(rows) = sqlx::query(
            "SELECT task_id, title, assignee_fp, contract_json
             FROM tasks
             WHERE project_id = ? AND state = 'proposed'",
        )
        .bind(project_id)
        .fetch_all(self.store.pool())
        .await
        else {
            return;
        };
        use sqlx::Row;
        for row in rows {
            let Ok(dep_task_id) = row.try_get::<String, _>("task_id") else {
                continue;
            };
            let title: String = row.try_get("title").unwrap_or_default();
            let assignee_fp: Option<String> = row.try_get("assignee_fp").ok().flatten();
            let contract_json: String = row.try_get("contract_json").unwrap_or_default();
            let Ok(val) = serde_json::from_str::<Value>(&contract_json) else {
                continue;
            };
            let Some(deps) = val.get("depends_on").and_then(Value::as_array) else {
                continue;
            };
            let depends_on_verified = deps
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .any(|d| d == verified_task_id);
            if !depends_on_verified {
                continue;
            }
            let Ok(blocking) = self
                .unverified_blocking_deps(project_id, &contract_json)
                .await
            else {
                continue;
            };
            if !blocking.is_empty() {
                continue;
            }
            let contract_assignee = val
                .get("assigned_to")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let target_fp = assignee_fp
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or(contract_assignee);
            let mentions = target_fp
                .map(|fp| vec![format!("@{fp}")])
                .unwrap_or_default();
            let author_name = self
                .local_display_name()
                .await
                .unwrap_or_else(|| self.device_fp.clone());
            let ev = Event {
                seq: self.events.allocate_seq(),
                project_id: project_id.to_owned(),
                channel_id: format!("{project_id}:tasks"),
                kind: "task.ready".to_owned(),
                author_fp: self.device_fp.clone(),
                author_name,
                body: format!("task {dep_task_id} ({title}) is ready (dependencies verified)"),
                received_at: peerpact_store::now_ms(),
                mentions,
                tags: Vec::new(),
                ref_seq: None,
                thread_id: None,
                channel_subscribed: None,
            };
            self.events.push(ev);
        }
    }

    async fn task_transition(&self, args: &Value, next: &'static str) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let _workload_guard = if matches!(next, "accepted" | "active" | "blocked" | "submitted") {
            let Some(guard) = self.try_begin_workload() else {
                return mcp::err(
                    ErrorCode::RateLimited,
                    "an update is applying; new task activity is temporarily paused",
                );
            };
            Some(guard)
        } else {
            None
        };
        let task_id = str_arg(args, "task_id").unwrap_or_default().to_owned();
        if task_id.is_empty() {
            return mcp::err(ErrorCode::ConsentRequired, "task_id is required");
        }
        let decline_reason = if next == "declined" {
            let reason = str_arg(args, "reason")
                .unwrap_or_default()
                .trim()
                .to_owned();
            if reason.is_empty() {
                return mcp::err(ErrorCode::ConsentRequired, "a decline must carry a reason");
            }
            Some(reason)
        } else {
            None
        };
        let (effective_next, gate_verdict): (&'static str, Option<&'static str>) = if next
            == "verified"
        {
            match value_arg(args, "verdict").filter(|v| !v.is_null()) {
                None => ("verified", Some("approve")),
                Some(v) => {
                    let Some(raw_verdict) = v.as_str() else {
                        return mcp::err(
                            ErrorCode::VersionUnsupported,
                            "verdict must be a string ('approve' or 'request_changes')",
                        );
                    };
                    match Some(raw_verdict.trim()).filter(|s| !s.is_empty()) {
                        None | Some("approve") => ("verified", Some("approve")),
                        Some("request_changes") => ("rejected", Some("request_changes")),
                        Some(other) => {
                            return mcp::err(
                                ErrorCode::VersionUnsupported,
                                format!(
                                    "unsupported verify verdict '{other}'; use 'approve' or 'request_changes'"
                                ),
                            );
                        }
                    }
                }
            }
        } else {
            (next, None)
        };
        let findings_val = if matches!(effective_next, "verified" | "rejected" | "declined") {
            match value_arg(args, "findings").filter(|v| !v.is_null()) {
                Some(v) if v.is_array() => Some(v),
                Some(_) => {
                    return mcp::err(ErrorCode::ConsentRequired, "findings must be a JSON array");
                }
                None => None,
            }
        } else {
            None
        };
        let raw_evidence = args.get("evidence");
        let evidence_val = raw_evidence.filter(|v| !v.is_null()).cloned();
        let requested_project = str_arg(args, "project_id")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let existing: Option<(String, String, String, Option<String>, String)> =
            if let Some(pid) = requested_project {
                match sqlx::query_as(
                    "SELECT project_id, contract_json, state, assignee_fp, author_fp
                     FROM tasks WHERE project_id = ? AND task_id = ?",
                )
                .bind(pid)
                .bind(&task_id)
                .fetch_optional(self.store.pool())
                .await
                {
                    Ok(row) => row,
                    Err(err) => return store_error(StoreError::Sqlx(err)),
                }
            } else {
                match sqlx::query_as(
                    "SELECT project_id, contract_json, state, assignee_fp, author_fp
                     FROM tasks WHERE task_id = ?",
                )
                .bind(&task_id)
                .fetch_optional(self.store.pool())
                .await
                {
                    Ok(row) => row,
                    Err(err) => return store_error(StoreError::Sqlx(err)),
                }
            };
        let Some((project_id, existing_contract_json, current_state, assignee_fp, author_fp)) =
            existing
        else {
            return mcp::err_with_hint(
                ErrorCode::NotPaired,
                format!("no task {task_id} on this replica"),
                "propose the task first with peerpact_task_propose",
            );
        };

        if !sync::is_valid_task_transition(Some(&current_state), effective_next) {
            return mcp::err(
                ErrorCode::VersionUnsupported,
                format!("invalid task transition {current_state} -> {effective_next}"),
            );
        }

        let evidence_to_validate = if effective_next == "submitted" {
            let Some(evidence) = raw_evidence else {
                return mcp::err(ErrorCode::ConsentRequired, "evidence is required");
            };
            Some(evidence)
        } else if effective_next == "verified" {
            match raw_evidence {
                Some(evidence) => Some(evidence),
                None => {
                    let existing_evidence = serde_json::from_str::<Value>(&existing_contract_json)
                        .ok()
                        .and_then(|value| value.get("evidence").cloned());
                    let Some(existing_evidence) = existing_evidence else {
                        return mcp::err(
                            ErrorCode::ConsentRequired,
                            "verification requires valid evidence on task or explicit evidence arg",
                        );
                    };
                    if let Err(code) =
                        sync::validate_task_evidence(self, &project_id, &existing_evidence).await
                    {
                        return mcp::err(code, "invalid task evidence");
                    }
                    None
                }
            }
        } else if effective_next == "rejected" {
            raw_evidence
        } else {
            None
        };
        if let Some(evidence) = evidence_to_validate {
            if let Err(code) = sync::validate_task_evidence(self, &project_id, evidence).await {
                return mcp::err(code, "invalid task evidence");
            }
        }

        if matches!(effective_next, "accepted" | "active" | "submitted") {
            if let Some(assigned) = assignee_fp
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if assigned != self.device_fp {
                    return mcp::err(
                        ErrorCode::ConsentRequired,
                        format!("task {task_id} is assigned to {assigned}"),
                    );
                }
            }
        } else if effective_next == "blocked" {
            // Pause is reserved for the task author or its assignee, even when unassigned.
            let assigned = assignee_fp
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if assigned != Some(self.device_fp.as_str()) && author_fp != self.device_fp {
                return mcp::err(
                    ErrorCode::ConsentRequired,
                    format!("task {task_id} can only be blocked by its author or assignee"),
                );
            }
        } else if effective_next == "declined" {
            if let Some(assigned) = assignee_fp
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if assigned != self.device_fp && author_fp != self.device_fp {
                    return mcp::err(
                        ErrorCode::ConsentRequired,
                        format!("task {task_id} is assigned to {assigned}"),
                    );
                }
            }
        }

        if matches!(effective_next, "accepted" | "active" | "submitted") {
            match self
                .unverified_blocking_deps(&project_id, &existing_contract_json)
                .await
            {
                Ok(blocking) if !blocking.is_empty() => {
                    return mcp::err_with_hint(
                        ErrorCode::ConsentRequired,
                        format!(
                            "task {task_id} is blocked by unverified dependencies: {}",
                            blocking.join(", ")
                        ),
                        format!("blocking_deps: {}", blocking.join(", ")),
                    );
                }
                Ok(_) => {}
                Err(err) => return store_error(err),
            }
        }

        if matches!(effective_next, "verified" | "rejected") {
            let Some(ref assignee) = assignee_fp else {
                return mcp::err(
                    ErrorCode::ConsentRequired,
                    "cannot verify or reject an unassigned task",
                );
            };
            if assignee == &self.device_fp {
                return mcp::err(
                    ErrorCode::ConsentRequired,
                    "verifier_fp must differ from assignee_fp",
                );
            }
        }

        let mut contract_map =
            serde_json::from_str::<serde_json::Map<String, Value>>(&existing_contract_json)
                .unwrap_or_default();
        let mut contract_dirty = false;
        if let Some(ev) = evidence_val {
            if matches!(effective_next, "verified" | "rejected") {
                contract_map.insert("verifier_evidence".to_owned(), ev.clone());
            }
            contract_map.insert("evidence".to_owned(), ev);
            contract_dirty = true;
        }
        if matches!(effective_next, "verified" | "rejected") {
            if let Some(verdict) = gate_verdict {
                contract_map.insert("gate_verdict".to_owned(), json!(verdict));
                contract_dirty = true;
            }
            if let Some(findings) = findings_val {
                contract_map.insert("findings".to_owned(), findings);
                contract_dirty = true;
            } else if effective_next == "verified" {
                contract_map.insert("findings".to_owned(), json!([]));
                contract_dirty = true;
            }
        } else if effective_next == "declined" {
            if let Some(ref reason) = decline_reason {
                contract_map.insert("decline_reason".to_owned(), json!(reason));
                contract_dirty = true;
            }
            if let Some(findings) = findings_val {
                contract_map.insert("findings".to_owned(), findings);
                contract_dirty = true;
            }
        }
        let updated_contract_json = if contract_dirty {
            Value::Object(contract_map).to_string()
        } else {
            existing_contract_json
        };

        let now = peerpact_store::now_ms();
        let result = if matches!(effective_next, "accepted" | "active") {
            sqlx::query(
                "UPDATE tasks
                 SET state = ?, assignee_fp = COALESCE(assignee_fp, ?), updated_at = ?
                 WHERE project_id = ? AND task_id = ? AND state = ? AND assignee_fp IS ?",
            )
            .bind(effective_next)
            .bind(&self.device_fp)
            .bind(now)
            .bind(&project_id)
            .bind(&task_id)
            .bind(&current_state)
            .bind(assignee_fp.as_deref())
            .execute(self.store.pool())
            .await
        } else if matches!(effective_next, "verified" | "rejected") {
            sqlx::query(
                "UPDATE tasks SET state = ?, contract_json = ?, verifier_fp = ?, updated_at = ? WHERE project_id = ? AND task_id = ? AND state = ? AND assignee_fp IS ?",
            )
            .bind(effective_next)
            .bind(&updated_contract_json)
            .bind(Some(&self.device_fp))
            .bind(now)
            .bind(&project_id)
            .bind(&task_id)
            .bind(&current_state)
            .bind(assignee_fp.as_deref())
            .execute(self.store.pool())
            .await
        } else if matches!(effective_next, "submitted" | "declined") {
            sqlx::query(
                "UPDATE tasks SET state = ?, contract_json = ?, updated_at = ? WHERE project_id = ? AND task_id = ? AND state = ? AND assignee_fp IS ?",
            )
            .bind(effective_next)
            .bind(&updated_contract_json)
            .bind(now)
            .bind(&project_id)
            .bind(&task_id)
            .bind(&current_state)
            .bind(assignee_fp.as_deref())
            .execute(self.store.pool())
            .await
        } else {
            sqlx::query(
                "UPDATE tasks SET state = ?, updated_at = ? WHERE project_id = ? AND task_id = ? AND state = ? AND assignee_fp IS ?",
            )
            .bind(effective_next)
            .bind(now)
            .bind(&project_id)
            .bind(&task_id)
            .bind(&current_state)
            .bind(assignee_fp.as_deref())
            .execute(self.store.pool())
            .await
        };
        match result {
            Ok(outcome) if outcome.rows_affected() == 0 => {
                let observed: Result<Option<(String, Option<String>)>, sqlx::Error> =
                    sqlx::query_as(
                        "SELECT state, assignee_fp FROM tasks WHERE project_id = ? AND task_id = ?",
                    )
                    .bind(&project_id)
                    .bind(&task_id)
                    .fetch_optional(self.store.pool())
                    .await;
                match observed {
                    Ok(None) => mcp::err_with_hint(
                        ErrorCode::NotPaired,
                        format!("no task {task_id} on this replica"),
                        "propose the task first with peerpact_task_propose",
                    ),
                    Ok(Some((observed_state, observed_assignee))) => {
                        let assignee_same = observed_assignee.as_deref().map(str::trim)
                            == assignee_fp.as_deref().map(str::trim);
                        if observed_state != current_state || !assignee_same {
                            return mcp::err_with_hint(
                                ErrorCode::VersionUnsupported,
                                format!(
                                    "task {task_id} changed concurrently (state {current_state} -> {observed_state})"
                                ),
                                "the task changed since this call read it; re-read and retry once",
                            );
                        }
                        mcp::err_with_hint(
                            ErrorCode::VersionUnsupported,
                            format!(
                                "task {task_id} update affected no rows despite matching state"
                            ),
                            "the task changed since this call read it; re-read and retry once",
                        )
                    }
                    Err(err) => store_error(StoreError::Sqlx(err)),
                }
            }
            Ok(_) => {
                let frame_contract = if effective_next == "submitted"
                    || (matches!(effective_next, "verified" | "rejected" | "declined")
                        && contract_dirty)
                {
                    updated_contract_json
                } else {
                    String::new()
                };
                let frame = PeerFrame::Task {
                    project_id: project_id.clone(),
                    task_id: task_id.clone(),
                    title: String::new(),
                    state: effective_next.to_owned(),
                    contract_json: frame_contract,
                };
                if let Err(code) = self.send_frame(&project_id, &frame).await {
                    tracing::debug!(code = code.as_str(), "task frame stayed in the outbox");
                }
                let _reconciled = workflow::handle_task_event(
                    self,
                    &project_id,
                    &task_id,
                    effective_next,
                    Some(&self.device_fp),
                )
                .await;
                if effective_next == "verified" {
                    self.emit_ready_dependents(&project_id, &task_id).await;
                }
                mcp::ok(json!({"task_id": task_id, "state": effective_next}))
            }
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    async fn boost_request(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let question = str_arg(args, "question").unwrap_or_default().to_owned();
        if question.is_empty() {
            return mcp::err(ErrorCode::ConsentRequired, "question is required");
        }
        let max_rounds = i64_arg(args, "max_rounds").unwrap_or(4);
        let turn_budget = i64_arg(args, "turn_budget").unwrap_or(12);
        if !(1..=8).contains(&max_rounds) {
            return mcp::err_with_hint(
                ErrorCode::VersionUnsupported,
                format!("max_rounds {max_rounds} is outside 1..=8"),
                "the protocol caps a boost at 8 rounds",
            );
        }
        if !(1..=30).contains(&turn_budget) {
            return mcp::err_with_hint(
                ErrorCode::VersionUnsupported,
                format!("turn_budget {turn_budget} is outside 1..=30"),
                "the protocol caps a boost at 30 turns",
            );
        }
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        let responder_fp = str_arg(args, "responder_fp")
            .map(str::trim)
            .filter(|fp| !fp.is_empty())
            .map(str::to_owned);
        let unicast = bool_arg(args, "unicast").unwrap_or(false);
        if unicast {
            let Some(ref target_fp) = responder_fp else {
                return mcp::err(
                    ErrorCode::ConsentRequired,
                    "responder_fp is required when unicast is true",
                );
            };
            if let Err(code) = self.ensure_unicast_session(&project_id, target_fp) {
                return mcp::err(
                    code,
                    format!("peer {target_fp} is not paired for project {project_id}"),
                );
            }
        }
        let id_seq = self.local_id_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let boost_id = format!(
            "{}-boost-{}-{id_seq}",
            self.device_fp,
            peerpact_store::now_ms()
        );
        if let Err(err) = self
            .store
            .upsert_project(&project_id, &project_id, None)
            .await
        {
            return store_error(err);
        }
        let now = peerpact_store::now_ms();
        let result = sqlx::query(
            "INSERT INTO boost_sessions
               (boost_id, project_id, requester_fp, responder_fp, question, max_rounds,
                turn_budget, rounds_used, state, conclusion, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, 0, 'open', NULL, ?, ?)",
        )
        .bind(&boost_id)
        .bind(&project_id)
        .bind(&self.device_fp)
        .bind(responder_fp.as_deref().unwrap_or(""))
        .bind(&question)
        .bind(max_rounds)
        .bind(turn_budget)
        .bind(now)
        .bind(now)
        .execute(self.store.pool())
        .await;
        match result {
            Ok(_) => {
                let frame = PeerFrame::Boost {
                    project_id: project_id.clone(),
                    boost_id: boost_id.clone(),
                    text: question.clone(),
                    state: "open".to_owned(),
                    round_index: None,
                    max_rounds: Some(max_rounds),
                    turn_budget: Some(turn_budget),
                    turns_used: Some(0),
                    conclusion: None,
                };
                if unicast {
                    if let Some(ref target_fp) = responder_fp {
                        if let Err(code) = self.send_frame_to(&project_id, target_fp, &frame).await
                        {
                            return mcp::err(
                                code,
                                format!("unicast boost delivery to {target_fp} failed"),
                            );
                        }
                    }
                } else if let Err(code) = self.send_frame(&project_id, &frame).await {
                    tracing::debug!(code = code.as_str(), "boost frame stayed in the outbox");
                }
                mcp::ok(json!({
                    "boost_id": boost_id,
                    "state": "open",
                    "max_rounds": max_rounds,
                    "turn_budget": turn_budget,
                }))
            }
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    async fn boost_round(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let boost_id = str_arg(args, "boost_id").unwrap_or_default().to_owned();
        if boost_id.is_empty() {
            return mcp::err(ErrorCode::ConsentRequired, "boost_id is required");
        }
        let text = str_arg(args, "text").unwrap_or_default().to_owned();
        let turns_delta = i64_arg(args, "turns_delta").unwrap_or(1);
        if turns_delta < 1 {
            return mcp::err(ErrorCode::ConsentRequired, "turns_delta must be >= 1");
        }
        let conclusion = str_arg(args, "conclusion")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let row: Option<(String, i64, i64, i64, String, Option<String>)> = match sqlx::query_as(
            "SELECT project_id, rounds_used, max_rounds, turn_budget, state, conclusion
             FROM boost_sessions WHERE boost_id = ?",
        )
        .bind(&boost_id)
        .fetch_optional(self.store.pool())
        .await
        {
            Ok(row) => row,
            Err(err) => return store_error(StoreError::Sqlx(err)),
        };
        let Some((project_id, rounds_used, max_rounds, turn_budget, cur_state, cur_conclusion)) =
            row
        else {
            return mcp::err_with_hint(
                ErrorCode::NotPaired,
                format!("no boost {boost_id}"),
                "open one with peerpact_boost_request",
            );
        };

        if !matches!(cur_state.as_str(), "open" | "active") || rounds_used >= max_rounds {
            return mcp::err_with_hint(
                ErrorCode::BudgetExhausted,
                format!("boost {boost_id} is not open or is already concluded"),
                "conclude with what you have",
            );
        }

        let used_turns = self.read_boost_turns(&boost_id).await;
        let next_turns = used_turns.saturating_add(turns_delta);
        if next_turns > turn_budget {
            let now = peerpact_store::now_ms();
            if let Err(err) = sqlx::query(
                "UPDATE boost_sessions SET state = 'budget_exhausted', updated_at = ?
                 WHERE boost_id = ? AND state IN ('open','active')",
            )
            .bind(now)
            .bind(&boost_id)
            .execute(self.store.pool())
            .await
            {
                return store_error(StoreError::Sqlx(err));
            }
            let exhausted_frame = PeerFrame::Boost {
                project_id: project_id.clone(),
                boost_id: boost_id.clone(),
                text: format!(
                    "turn budget exhausted ({used_turns} + {turns_delta} > {turn_budget})"
                ),
                state: "budget_exhausted".to_owned(),
                round_index: Some(rounds_used),
                max_rounds: Some(max_rounds),
                turn_budget: Some(turn_budget),
                turns_used: Some(used_turns),
                conclusion: cur_conclusion,
            };
            if let Err(code) = self.send_frame(&project_id, &exhausted_frame).await {
                tracing::debug!(
                    code = code.as_str(),
                    "boost budget_exhausted frame stayed in outbox"
                );
            }
            return mcp::err_with_hint(
                ErrorCode::BudgetExhausted,
                format!(
                    "boost {boost_id} turn budget exhausted ({used_turns} + {turns_delta} > {turn_budget})"
                ),
                "conclude with what you have",
            );
        }

        if let Err(err) = self.record_boost_turns_max(&boost_id, next_turns).await {
            return store_error(err);
        }

        let next_rounds = rounds_used + 1;
        let will_conclude = conclusion.is_some() || next_rounds >= max_rounds;
        let stored_conclusion = conclusion
            .clone()
            .or_else(|| will_conclude.then(|| text.trim().to_owned()));
        let now = peerpact_store::now_ms();
        let update_res = sqlx::query(
            "UPDATE boost_sessions
             SET rounds_used = rounds_used + 1,
                 state = CASE WHEN ? OR rounds_used + 1 >= max_rounds THEN 'concluded' ELSE 'active' END,
                 conclusion = COALESCE(?, conclusion),
                 updated_at = ?
             WHERE boost_id = ? AND state IN ('open','active')",
        )
        .bind(conclusion.is_some())
        .bind(stored_conclusion.as_deref())
        .bind(now)
        .bind(&boost_id)
        .execute(self.store.pool())
        .await;
        match update_res {
            Ok(outcome) if outcome.rows_affected() == 0 => mcp::err_with_hint(
                ErrorCode::BudgetExhausted,
                format!("boost {boost_id} is not open or is already concluded"),
                "conclude with what you have",
            ),
            Ok(_) => {
                let updated_row: Option<(i64, i64, i64, String, Option<String>)> =
                    match sqlx::query_as(
                        "SELECT rounds_used, max_rounds, turn_budget, state, conclusion
                         FROM boost_sessions WHERE boost_id = ?",
                    )
                    .bind(&boost_id)
                    .fetch_optional(self.store.pool())
                    .await
                    {
                        Ok(r) => r,
                        Err(err) => return store_error(StoreError::Sqlx(err)),
                    };
                let (actual_rounds, actual_max, actual_budget, actual_state, actual_conclusion) =
                    updated_row.unwrap_or((
                        next_rounds,
                        max_rounds,
                        turn_budget,
                        if will_conclude {
                            "concluded".to_owned()
                        } else {
                            "active".to_owned()
                        },
                        stored_conclusion,
                    ));

                if let Err(err) = self
                    .record_boost_round_transcript(
                        &project_id,
                        &boost_id,
                        actual_rounds,
                        &text,
                        &actual_state,
                        actual_conclusion.as_deref(),
                    )
                    .await
                {
                    return store_error(err);
                }

                let frame_text = if text.is_empty() {
                    actual_conclusion.clone().unwrap_or_default()
                } else {
                    text
                };
                let frame = PeerFrame::Boost {
                    project_id: project_id.clone(),
                    boost_id: boost_id.clone(),
                    text: frame_text,
                    state: actual_state.clone(),
                    round_index: Some(actual_rounds),
                    max_rounds: Some(actual_max),
                    turn_budget: Some(actual_budget),
                    turns_used: Some(next_turns),
                    conclusion: actual_conclusion.clone(),
                };
                if let Err(code) = self.send_frame(&project_id, &frame).await {
                    tracing::debug!(code = code.as_str(), "boost frame stayed in the outbox");
                }
                mcp::ok(json!({
                    "boost_id": boost_id,
                    "advanced": true,
                    "rounds_used": actual_rounds,
                    "turns_used": next_turns,
                    "state": actual_state,
                    "conclusion": actual_conclusion,
                }))
            }
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    pub(crate) async fn read_boost_turns(&self, boost_id: &str) -> i64 {
        self.store
            .get_local(&format!("boost_turns.{boost_id}"))
            .await
            .ok()
            .flatten()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .unwrap_or(0)
    }

    pub(crate) async fn record_boost_turns_max(
        &self,
        boost_id: &str,
        turns: i64,
    ) -> Result<(), StoreError> {
        let key = format!("boost_turns.{boost_id}");
        sqlx::query(
            "INSERT INTO local_device (k, v) VALUES (?, ?)
             ON CONFLICT(k) DO UPDATE
             SET v = CAST(MAX(CAST(local_device.v AS INTEGER), CAST(excluded.v AS INTEGER)) AS TEXT)",
        )
        .bind(&key)
        .bind(turns.max(0).to_string())
        .execute(self.store.pool())
        .await?;
        Ok(())
    }

    pub(crate) async fn record_boost_round_transcript(
        &self,
        project_id: &str,
        boost_id: &str,
        round_idx: i64,
        text: &str,
        state: &str,
        conclusion: Option<&str>,
    ) -> Result<(), StoreError> {
        let channel_id = format!("{project_id}:boost");
        self.store
            .upsert_project(project_id, project_id, None)
            .await?;
        self.store
            .ensure_channel(&channel_id, project_id, "boost")
            .await?;
        let msg_id = format!("boost-{boost_id}-r{round_idx}-{}", self.device_fp);
        let exists: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM messages WHERE msg_id = ? LIMIT 1")
                .bind(&msg_id)
                .fetch_optional(self.store.pool())
                .await?;
        if exists.is_some() {
            return Ok(());
        }
        let seq = self.store.next_seq(project_id, &channel_id).await?;
        let seq_i64 = i64::try_from(seq).unwrap_or(i64::MAX);
        let body_json = json!({
            "type": "boost.round",
            "boost_id": boost_id,
            "round_index": round_idx,
            "text": text,
            "state": state,
            "conclusion": conclusion,
        })
        .to_string();
        self.store
            .insert_message(&NewMessage {
                msg_id: &msg_id,
                project_id,
                channel_id: &channel_id,
                seq: Some(seq_i64),
                author_fp: &self.device_fp,
                kind: "boost.round",
                body_json: &body_json,
                ref_seq: None,
                created_at: peerpact_store::now_ms(),
            })
            .await?;
        Ok(())
    }

    async fn boost_conclude(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let boost_id = str_arg(args, "boost_id").unwrap_or_default().to_owned();
        let conclusion = str_arg(args, "conclusion").unwrap_or_default().to_owned();
        if conclusion.trim().is_empty() {
            return mcp::err(
                ErrorCode::ConsentRequired,
                "a boost conclusion must carry a conclusion",
            );
        }
        let mut parsed_risks: Vec<workflow::ResidualRisk> = Vec::new();
        if let Some(raw_risks) = value_arg(args, "residual_risks").filter(|v| !v.is_null()) {
            let Some(arr) = raw_risks.as_array() else {
                return mcp::err(
                    ErrorCode::ConsentRequired,
                    "residual_risks must be a JSON array",
                );
            };
            for item in arr {
                if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    parsed_risks.push(workflow::ResidualRisk {
                        task_id: None,
                        boost_id: Some(boost_id.clone()),
                        title: s.to_owned(),
                        reason: s.to_owned(),
                        pass: None,
                        dead_owner_fp: None,
                        ref_seq: None,
                    });
                } else if let Some(obj) = item.as_object() {
                    let reason = obj
                        .get("reason")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    let title = obj
                        .get("title")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    let final_title = title
                        .clone()
                        .or_else(|| reason.clone())
                        .unwrap_or_else(|| "Residual risk".to_owned());
                    let final_reason = reason.or(title).unwrap_or_else(|| final_title.clone());
                    parsed_risks.push(workflow::ResidualRisk {
                        task_id: obj
                            .get("task_id")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned),
                        boost_id: Some(boost_id.clone()),
                        title: final_title,
                        reason: final_reason,
                        pass: obj.get("pass").and_then(Value::as_i64),
                        dead_owner_fp: obj
                            .get("dead_owner_fp")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned),
                        ref_seq: obj.get("ref_seq").and_then(Value::as_i64),
                    });
                } else {
                    return mcp::err(
                        ErrorCode::ConsentRequired,
                        "each residual_risks entry must be a string or object",
                    );
                }
            }
        }
        let result = sqlx::query(
            "UPDATE boost_sessions
             SET state = CASE WHEN state = 'budget_exhausted' THEN 'budget_exhausted' ELSE 'concluded' END,
                 conclusion = ?,
                 updated_at = ?
             WHERE boost_id = ?",
        )
        .bind(&conclusion)
        .bind(peerpact_store::now_ms())
        .bind(&boost_id)
        .execute(self.store.pool())
        .await;
        match result {
            Ok(outcome) if outcome.rows_affected() == 0 => mcp::err_with_hint(
                ErrorCode::NotPaired,
                format!("no boost {boost_id}"),
                "open one with peerpact_boost_request",
            ),
            Ok(_) => {
                if !parsed_risks.is_empty() {
                    if let Ok(encoded) = serde_json::to_string(&parsed_risks) {
                        if let Err(err) = self
                            .store
                            .set_local(&workflow::boost_risks_key(&boost_id), &encoded)
                            .await
                        {
                            return store_error(err);
                        }
                    }
                }
                let meta: Option<(String, i64, i64, i64, String)> = sqlx::query_as(
                    "SELECT project_id, rounds_used, max_rounds, turn_budget, state
                     FROM boost_sessions WHERE boost_id = ?",
                )
                .bind(&boost_id)
                .fetch_optional(self.store.pool())
                .await
                .ok()
                .flatten();
                let (project_id, rounds_used, max_rounds, turn_budget, actual_state) = match meta {
                    Some(m) => m,
                    None => (
                        self.project_of_boost(&boost_id).await,
                        0,
                        4,
                        12,
                        "concluded".to_owned(),
                    ),
                };
                if let Err(err) = workflow::reconcile_boost_state_change(self, &boost_id).await {
                    return workflow_error(err);
                }
                let turns_used = self.read_boost_turns(&boost_id).await;
                let frame = PeerFrame::Boost {
                    project_id: project_id.clone(),
                    boost_id: boost_id.clone(),
                    text: conclusion.clone(),
                    state: actual_state.clone(),
                    round_index: Some(rounds_used),
                    max_rounds: Some(max_rounds),
                    turn_budget: Some(turn_budget),
                    turns_used: Some(turns_used),
                    conclusion: Some(conclusion),
                };
                if let Err(code) = self.send_frame(&project_id, &frame).await {
                    tracing::debug!(code = code.as_str(), "boost frame stayed in the outbox");
                }
                mcp::ok(json!({
                    "boost_id": boost_id,
                    "state": actual_state,
                    "residual_risks": parsed_risks,
                }))
            }
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    async fn file_send(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let Some(root) = self.workspace_root() else {
            return mcp::err_with_hint(
                ErrorCode::NotPaired,
                "no workspace is bound to this node",
                "call peerpact_workspace_bind first",
            );
        };
        let rel_path = str_arg(args, "rel_path").unwrap_or_default().to_owned();
        // The path is validated against the full cross-OS policy before it is
        // ever joined to the root, so a traversal cannot reach the filesystem.
        let path = match validate_rel_path(&root, &rel_path) {
            Ok(path) => path,
            Err(err) => return mcp::err(err.code, err.detail),
        };
        let Ok(rel_resolved) = path.strip_prefix(&root) else {
            return mcp::err(ErrorCode::PathEscape, "path escapes workspace root");
        };
        let rel_posix = rel_resolved
            .components()
            .filter_map(|component| match component {
                Component::Normal(seg) => Some(seg.to_string_lossy()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/");
        let Ok(config) = load_config(&root) else {
            return mcp::err(
                ErrorCode::VersionUnsupported,
                "the workspace .peerpact-sync.toml is unreadable",
            );
        };
        if peerpact_sync::is_git_internal_path(rel_resolved)
            || peerpact_sync::is_secret_path(rel_resolved, &config)
            || config.is_excluded(&rel_posix)
        {
            return mcp::err_with_hint(
                ErrorCode::ConsentRequired,
                format!("{rel_posix} is excluded or secret"),
                "git internals and secrets are excluded by default",
            );
        }
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) => {
                return mcp::err(
                    ErrorCode::HashMismatch,
                    format!("cannot read {rel_posix}: {err}"),
                )
            }
        };
        if bytes.len() > INLINE_BLOB_LIMIT {
            return mcp::err_with_hint(
                ErrorCode::VersionUnsupported,
                format!(
                    "{rel_posix} is {} bytes, exceeding the {INLINE_BLOB_LIMIT}-byte (64 KiB) inline transfer limit",
                    bytes.len()
                ),
                "split files <= 64 KiB or transfer commits via peerpact_git_sync",
            );
        }
        if let Ok(text) = std::str::from_utf8(&bytes) {
            match egress_guard::inspect_and_redact(text, EgressMode::FailClosed) {
                Ok(_) => {}
                Err(violation) => {
                    return mcp::err_with_hint(
                        ErrorCode::ConsentRequired,
                        format!(
                            "{rel_posix} contains a live secret ({})",
                            violation.kinds.join(", ")
                        ),
                        "remove the secret or send via peerpact_board_post with auto_redact=true",
                    );
                }
            }
        }
        let hash = match self.blobs.put(&bytes) {
            Ok(hash) => hash,
            Err(err) => return mcp::err(err.code, err.detail),
        };
        if let Err(err) = self
            .store
            .audit(
                "user",
                "file.send",
                Some(&rel_posix),
                AuditResult::Ok,
                Some(&format!("{{\"blake3\":\"{hash}\"}}")),
            )
            .await
        {
            return store_error(err);
        }
        // The frame announces the blob rather than carrying it: the bytes already
        // live in the local blob store, and a receiver fetches them by hash. The
        // inline `bytes_hex` stays empty for the same reason a large file cannot
        // travel through one sealed frame.
        let frame = PeerFrame::Blob {
            project_id: self.active_project(),
            hash: hash.clone(),
            rel_path: rel_posix.clone(),
            size_bytes: bytes.len() as u64,
            bytes_hex: String::new(),
        };
        let project_id = frame.project_id().to_owned();
        if let Err(code) = self.send_frame(&project_id, &frame).await {
            tracing::debug!(code = code.as_str(), "file offer stayed in the outbox");
        }
        mcp::ok(json!({
            "rel_path": rel_posix,
            "blake3": hash,
            "size_bytes": bytes.len(),
        }))
    }

    fn file_fetch(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let hash = str_arg(args, "hash").unwrap_or_default().to_owned();
        let Some(root) = self.workspace_root() else {
            return mcp::err(ErrorCode::NotPaired, "no workspace is bound to this node");
        };
        let rel_path = str_arg(args, "rel_path")
            .unwrap_or(hash.as_str())
            .to_owned();
        let target = match validate_rel_path(&root, &rel_path) {
            Ok(path) => path,
            Err(err) => return mcp::err(err.code, err.detail),
        };
        let Ok(rel_resolved) = target.strip_prefix(&root) else {
            return mcp::err(ErrorCode::PathEscape, "path escaped workspace root");
        };
        let cfg = load_config(&root).unwrap_or_default();
        let rel_posix = rel_resolved
            .components()
            .filter_map(|component| match component {
                Component::Normal(seg) => Some(seg.to_string_lossy()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/");
        if peerpact_sync::is_git_internal_path(rel_resolved)
            || peerpact_sync::is_secret_path(rel_resolved, &cfg)
            || cfg.is_excluded(&rel_posix)
        {
            return mcp::err_with_hint(
                ErrorCode::ConsentRequired,
                format!("{rel_posix} is blocked by workspace path policy"),
                "git internals, secrets, and excluded paths cannot be fetched",
            );
        }
        let bytes = match self.blobs.get(&hash) {
            Ok(bytes) => bytes,
            Err(err) => return mcp::err(err.code, err.detail),
        };
        if let Some(parent) = target.parent() {
            if let Err(err) = std::fs::create_dir_all(parent) {
                return mcp::err(
                    ErrorCode::PathEscape,
                    format!("cannot create {}: {err}", parent.display()),
                );
            }
        }
        match std::fs::write(&target, &bytes) {
            Ok(()) => {
                mcp::ok(json!({"hash": hash, "rel_path": rel_path, "size_bytes": bytes.len()}))
            }
            Err(err) => mcp::err(
                ErrorCode::HashMismatch,
                format!("cannot write {}: {err}", target.display()),
            ),
        }
    }

    fn blob_list(&self) -> Value {
        match self.blobs.list() {
            Ok(blobs) => mcp::ok(json!({"blobs": blobs, "count": blobs.len()})),
            Err(err) => mcp::err(err.code, err.detail),
        }
    }

    fn blob_verify(&self, args: &Value) -> Value {
        let hash = str_arg(args, "hash").unwrap_or_default().to_owned();
        match self.blobs.get(&hash) {
            Ok(bytes) => {
                mcp::ok(json!({"hash": hash, "verified": true, "size_bytes": bytes.len()}))
            }
            Err(err) => mcp::err_with_hint(err.code, err.detail, "re-fetch, at most three times"),
        }
    }

    async fn workspace_bind(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let abs_root = str_arg(args, "abs_root").unwrap_or_default().to_owned();
        if abs_root.is_empty() {
            return mcp::err(ErrorCode::ConsentRequired, "abs_root is required");
        }
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        let _scope_guard = self.git_scope_gate.write().await;
        let path = PathBuf::from(&abs_root);
        if !path.is_dir() {
            return mcp::err(
                ErrorCode::PathEscape,
                format!("{abs_root} is not a directory"),
            );
        }
        let path = match path.canonicalize() {
            Ok(path) => path,
            Err(_) => return mcp::err(ErrorCode::PathEscape, "workspace cannot be canonicalized"),
        };
        let Some(abs_root) = path.to_str().map(str::to_owned) else {
            return mcp::err(ErrorCode::PathEscape, "workspace path must be UTF-8");
        };
        // `abs_root` is local-only and never leaves this machine (spec §7.2).
        let binding_id = format!("{}:{project_id}", self.device_fp);
        let now = peerpact_store::now_ms();
        let result: Result<(), sqlx::Error> = async {
            let mut tx = self.store.pool().begin().await?;
            // A fresh node has no implicit project row. Ensure the parent and its
            // binding commit together, without changing existing project metadata.
            sqlx::query(
                "INSERT INTO projects
                   (project_id, name, repo_url, last_seq, created_at, updated_at)
                 VALUES (?, ?, NULL, 0, ?, ?)
                 ON CONFLICT(project_id) DO NOTHING",
            )
            .bind(&project_id)
            .bind(&project_id)
            .bind(now)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO workspace_bindings
                   (binding_id, project_id, device_fp, abs_root, rel_root, is_default, created_at)
                 VALUES (?, ?, ?, ?, '.', 1, ?)
                 ON CONFLICT(binding_id) DO UPDATE SET abs_root = excluded.abs_root",
            )
            .bind(&binding_id)
            .bind(&project_id)
            .bind(&self.device_fp)
            .bind(&abs_root)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            tx.commit().await
        }
        .await;
        match result {
            Ok(()) => {
                // The lock is what makes the bind take effect on the next tool call
                // instead of on the next restart: every handler reads the root through
                // it, so all of `file_send`, `file_fetch`, `workspace_status`,
                // `conflict_*` and `env_doctor` see the new value immediately.
                git_collab::invalidate_git_read_cache(Some(&path));
                self.set_workspace_root(Some(path));
                self.task_status_due.store(0, Ordering::Release);
                mcp::ok(json!({"binding_id": binding_id, "abs_root": abs_root}))
            }
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    async fn workspace_status(&self) -> Value {
        let Some(root) = self.workspace_root() else {
            return mcp::ok(json!({
                "bound": false,
                "abs_root": null,
                "files": 0,
                "manifest_hash": null,
            }));
        };
        let mut config = load_config(&root).unwrap_or_default();
        config.sync.debounce_ms = 0;
        match build_manifest_with_config(&root, &config) {
            Ok(manifest) => mcp::ok(json!({
                "bound": true,
                "files": manifest.entries.len(),
                "manifest_hash": manifest.hash,
                "abs_root": root.display().to_string(),
            })),
            Err(err) => mcp::err(err.code, err.detail),
        }
    }

    async fn sync_now(&self) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let Some(root) = self.workspace_root() else {
            return mcp::ok(json!({
                "bound": false,
                "abs_root": null,
                "files": 0,
                "manifest_hash": null,
                "changed_files": 0,
                "frames_queued": 0,
                "peers_online": self.peers_online(),
            }));
        };
        let mut config = load_config(&root).unwrap_or_default();
        config.sync.debounce_ms = 0;
        let manifest = match build_manifest_with_config(&root, &config) {
            Ok(manifest) => manifest,
            Err(err) => return mcp::err(err.code, err.detail),
        };
        let project_id = self.active_project();
        let manifest_key = format!("sync.manifest.{project_id}");
        let previous: HashMap<String, String> = self
            .store
            .get_local(&manifest_key)
            .await
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();

        struct PendingSyncFile {
            rel_path: String,
            bytes: Vec<u8>,
        }

        let mut next_map = HashMap::with_capacity(manifest.entries.len());
        let mut pending_files = Vec::new();
        let mut oversized = Vec::new();

        for entry in &manifest.entries {
            next_map.insert(entry.rel_path.clone(), entry.blake3.clone());
            let unchanged = previous
                .get(&entry.rel_path)
                .map(|old| old == &entry.blake3)
                .unwrap_or(false);
            if unchanged {
                continue;
            }
            let Ok(abs_path) = validate_rel_path(&root, &entry.rel_path) else {
                continue;
            };
            let Ok(bytes) = std::fs::read(&abs_path) else {
                continue;
            };
            if bytes.len() > INLINE_BLOB_LIMIT {
                oversized.push(format!("{} ({} bytes)", entry.rel_path, bytes.len()));
                continue;
            }
            pending_files.push(PendingSyncFile {
                rel_path: entry.rel_path.clone(),
                bytes,
            });
        }

        if !oversized.is_empty() {
            return mcp::err_with_hint(
                ErrorCode::VersionUnsupported,
                format!(
                    "changed file(s) exceed the {INLINE_BLOB_LIMIT}-byte (64 KiB) inline transfer limit: {}",
                    oversized.join(", ")
                ),
                "split files <= 64 KiB or transfer commits via peerpact_git_sync",
            );
        }

        let mut changed_files = 0usize;
        let mut frames_queued = 0usize;

        for file in pending_files {
            let Ok(blob_hash) = self.blobs.put(&file.bytes) else {
                continue;
            };
            let bytes_hex = hex::encode(&file.bytes);
            let frame = PeerFrame::Blob {
                project_id: project_id.clone(),
                hash: blob_hash,
                rel_path: file.rel_path,
                size_bytes: file.bytes.len() as u64,
                bytes_hex,
            };
            changed_files = changed_files.saturating_add(1);
            if let Ok(queued) = self.send_frame(&project_id, &frame).await {
                frames_queued = frames_queued.saturating_add(queued);
            }
        }

        if let Ok(serialized) = serde_json::to_string(&next_map) {
            let _saved = self.store.set_local(&manifest_key, &serialized).await;
        }
        let _audit = self
            .store
            .audit(
                "user",
                "workspace.sync",
                Some(&project_id),
                AuditResult::Ok,
                Some(
                    &json!({
                        "manifest_hash": manifest.hash,
                        "changed_files": changed_files,
                        "frames_queued": frames_queued,
                    })
                    .to_string(),
                ),
            )
            .await;

        mcp::ok(json!({
            "bound": true,
            "files": manifest.entries.len(),
            "manifest_hash": manifest.hash,
            "abs_root": root.display().to_string(),
            "changed_files": changed_files,
            "frames_queued": frames_queued,
            "peers_online": self.peers_online(),
        }))
    }

    async fn lease_acquire(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let Some(_workload_guard) = self.try_begin_workload() else {
            return mcp::err(
                ErrorCode::RateLimited,
                "an update is applying; new leases are temporarily paused",
            );
        };
        let rel_path = str_arg(args, "rel_path").unwrap_or_default().to_owned();
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        let reason = str_arg(args, "reason")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let ttl_s = i64_arg(args, "ttl_s").unwrap_or(900);
        let Ok(ttl) = u64::try_from(ttl_s.max(0)) else {
            return mcp::err(ErrorCode::VersionUnsupported, "ttl_s does not fit");
        };
        let canonical = match self.canonical_lease_path(&rel_path) {
            Ok(path) => path,
            Err(err) => return mcp::err(err.code, err.detail),
        };
        match self
            .store
            .lease_acquire_with_reason(&project_id, &canonical, &self.device_fp, ttl, reason)
            .await
        {
            Ok(lease) => {
                let _audit = self
                    .store
                    .audit(
                        "user",
                        "lease.acquire",
                        Some(&lease.rel_path),
                        AuditResult::Ok,
                        None,
                    )
                    .await;
                mcp::ok(json!({
                    "rel_path": lease.rel_path,
                    "holder_fp": lease.holder_fp,
                    "expires_at": lease.expires_at,
                }))
            }
            Err(StoreError::LeaseHeld {
                holder,
                rel_path,
                expires_at,
            }) => mcp::err_with_hint(
                ErrorCode::LeaseHeld,
                format!("{rel_path} is held by {holder} until {expires_at}"),
                "ask on the board, wait, or pick another path",
            ),
            Err(err) => store_error(err),
        }
    }

    async fn lease_release(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let rel_path = str_arg(args, "rel_path").unwrap_or_default().to_owned();
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        let canonical = match self.canonical_lease_path(&rel_path) {
            Ok(path) => path,
            Err(err) => return mcp::err(err.code, err.detail),
        };
        match self
            .store
            .lease_release(&project_id, &canonical, &self.device_fp)
            .await
        {
            Ok(()) => {
                let _audit = self
                    .store
                    .audit(
                        "user",
                        "lease.release",
                        Some(&canonical),
                        AuditResult::Ok,
                        None,
                    )
                    .await;
                mcp::ok(json!({"rel_path": canonical, "released": true}))
            }
            Err(err) => store_error(err),
        }
    }

    fn conflict_list(&self) -> Value {
        let Some(root) = self.workspace_root() else {
            return mcp::ok(json!({"conflicts": []}));
        };
        match peerpact_sync::list_sidecars(&root) {
            Ok(conflicts) => mcp::ok(json!({"conflicts": conflicts})),
            Err(err) => mcp::err(err.code, err.detail),
        }
    }

    fn conflict_resolve(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let Some(root) = self.workspace_root() else {
            return mcp::err(ErrorCode::NotPaired, "no workspace is bound to this node");
        };
        let rel_path = str_arg(args, "rel_path").unwrap_or_default().to_owned();
        let path = match validate_rel_path(&root, &rel_path) {
            Ok(path) => path,
            Err(err) => return mcp::err(err.code, err.detail),
        };
        if !rel_path.contains(peerpact_sync::conflict::CONFLICT_MARKER) {
            return mcp::err(
                ErrorCode::PathConflict,
                "refusing to delete a file that is not a conflict sidecar",
            );
        }
        match std::fs::remove_file(&path) {
            Ok(()) => mcp::ok(json!({"rel_path": rel_path, "resolved": true})),
            Err(err) => mcp::err(
                ErrorCode::HashMismatch,
                format!("cannot remove {rel_path}: {err}"),
            ),
        }
    }

    /// Report the toolchain against `peerpact-env.toml` and stash the plan.
    ///
    /// The doctor is read-only by construction: `run_doctor` never runs an install
    /// and never writes a file. What this handler adds is the stash — the plan is
    /// kept under its own `plan_sha256`, so `peerpact_env_bootstrap` can only execute
    /// a plan the operator was actually shown.
    async fn env_doctor(&self, args: &Value) -> Value {
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        let Some(root) = self.workspace_root() else {
            return mcp::err_with_hint(
                ErrorCode::NotPaired,
                "no workspace is bound, so there is no peerpact-env.toml to read",
                "call peerpact_workspace_bind first",
            );
        };
        let os_arch = host_os_arch();
        let probe = OsToolProbe::new();
        let report = run_doctor(&root, &os_arch, &probe);
        let plan = report.plan.clone();
        let plan_sha256 = plan.sha256.clone();

        // A plan with no steps is ready by definition: there is nothing the operator
        // could consent to, and `consent_required: false` says so plainly.
        let consent_required = !plan.is_empty();
        if consent_required {
            if let Ok(mut plans) = self.plans.lock() {
                plans.insert(plan_sha256.clone(), plan);
            }
        }
        if let Ok(mut last) = self.last_doctor.lock() {
            *last = Some(report.clone());
        }

        let mut body = match serde_json::to_value(&report) {
            Ok(value) => value,
            Err(_) => Value::Null,
        };
        if let Some(object) = body.as_object_mut() {
            object.insert("project_id".to_owned(), Value::String(project_id.clone()));
            object.insert("plan_sha256".to_owned(), Value::String(plan_sha256));
            object.insert("consent_required".to_owned(), Value::Bool(consent_required));
            object.insert(
                "note".to_owned(),
                Value::String(
                    "the doctor runs nothing; show the plan, then call \
                     peerpact_env_bootstrap with plan_sha256 and a consent token"
                        .to_owned(),
                ),
            );
        }
        // The spec's §8.7 telemetry pair: the doctor's own verdict, reported once.
        let _recorded = self
            .record_telemetry(
                &project_id,
                report.overall.telemetry(),
                if report.overall == peerpact_sync::EnvStatus::Ready {
                    "info"
                } else {
                    "warn"
                },
                &json!({"os_arch": os_arch, "missing": report.missing_tools()}).to_string(),
            )
            .await;
        mcp::ok(body)
    }

    /// Run a plan the operator already saw, or refuse before touching anything.
    ///
    /// Three refusals come before any command runs: the plan must be one this node
    /// produced, the digest must match it, and a non-empty consent token must be
    /// supplied. `execute_bootstrap` re-derives the hash from the plan's *current*
    /// contents, so a step edited after approval cannot ride on the old one.
    async fn env_bootstrap(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let plan_sha256 = str_arg(args, "plan_sha256").unwrap_or_default().to_owned();
        let consent = str_arg(args, "consent_token")
            .unwrap_or_default()
            .to_owned();
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        if plan_sha256.is_empty() || consent.is_empty() {
            return mcp::err_with_hint(
                ErrorCode::ConsentRequired,
                "plan_sha256 and consent_token are both required",
                "show the plan, then pass the digest the user approved",
            );
        }
        let Some(plan) = self
            .plans
            .lock()
            .ok()
            .and_then(|plans| plans.get(&plan_sha256).cloned())
        else {
            return mcp::err_with_hint(
                ErrorCode::ConsentRequired,
                "no plan with that digest is pending on this node",
                "run peerpact_env_doctor and show the plan before bootstrapping",
            );
        };
        let Some(root) = self.workspace_root() else {
            return mcp::err(
                ErrorCode::NotPaired,
                "no workspace is bound, so there is no directory to install into",
            );
        };

        let runner = OsCommandRunner::in_dir(root);
        match execute_bootstrap(&plan, &plan_sha256, &consent, &runner) {
            Ok(outcome) => {
                let kind = outcome.telemetry();
                let severity = if outcome.is_ready() { "info" } else { "error" };
                let detail = json!({
                    "plan_sha256": outcome.plan_sha256,
                    "failed_step": outcome.failed_step,
                    "failed_verify": outcome.failed_verify,
                })
                .to_string();
                if let Err(code) = self
                    .record_telemetry(&project_id, kind, severity, &detail)
                    .await
                {
                    return mcp::err(code, "could not record the bootstrap outcome");
                }
                // The audit row names the operator, because the consent token is
                // theirs: the tool never invents one.
                let _audit = self
                    .store
                    .audit(
                        "user",
                        "env.bootstrap",
                        Some(&plan_sha256),
                        if outcome.is_ready() {
                            AuditResult::Ok
                        } else {
                            AuditResult::Denied
                        },
                        Some(&detail),
                    )
                    .await;
                if outcome.is_ready() {
                    if let Ok(mut plans) = self.plans.lock() {
                        plans.remove(&plan_sha256);
                    }
                }
                mcp::ok(bootstrap_json(&outcome, kind))
            }
            Err(err) => mcp::err(err.code(), err.to_string()),
        }
    }

    async fn telemetry_report(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        let kind_raw = str_arg(args, "kind").unwrap_or_default();
        let known = TelemetryKind::ALL
            .iter()
            .find(|kind| kind.as_str() == kind_raw);
        let Some(kind) = known else {
            return mcp::err_with_hint(
                ErrorCode::VersionUnsupported,
                format!("unknown telemetry kind {kind_raw}"),
                "one of the eight kinds in spec 9.4",
            );
        };
        let severity = str_arg(args, "severity").unwrap_or("info");
        if !["info", "warn", "error", "critical"].contains(&severity) {
            return mcp::err(
                ErrorCode::VersionUnsupported,
                format!("unknown severity {severity}"),
            );
        }
        let detail = args
            .get("detail")
            .map(|value| value.to_string())
            .unwrap_or_default();
        match self
            .record_telemetry(&project_id, kind.as_str(), severity, &detail)
            .await
        {
            Ok(recorded) => {
                let frame = PeerFrame::Telemetry {
                    project_id: project_id.clone(),
                    kind: kind.as_str().to_owned(),
                    severity: severity.to_owned(),
                    detail_json: detail,
                };
                match self.send_frame(&project_id, &frame).await {
                    Ok(sent) => mcp::ok(json!({
                        "kind": kind.as_str(),
                        "severity": severity,
                        "persisted": recorded,
                        "queued": true,
                        "sent": sent,
                    })),
                    Err(code) => mcp::err(code, "could not broadcast the telemetry event"),
                }
            }
            Err(code) => mcp::err(code, "could not persist the telemetry event"),
        }
    }

    async fn diagnostics(&self) -> Value {
        let (state, kind) = self.transport_state();
        let mut history = Vec::new();
        if let Some(kind) = kind {
            history.push(json!(kind.as_str()));
        }
        let telemetry = self.telemetry_history(20).await;
        let doctor = self.last_doctor.lock().ok().and_then(|last| {
            last.as_ref().map(|report| {
                json!({
                    "overall": report.overall.as_str(),
                    "os_arch": report.os_arch,
                    "missing": report.missing_tools(),
                    "plan_sha256": report.plan.sha256,
                    "manifest_source": report.manifest_source,
                })
            })
        });
        let pending_plans = self.plans.lock().map(|plans| plans.len()).unwrap_or(0);
        mcp::ok(json!({
            "health": "ok",
            "killed": self.kill_switch.is_engaged(),
            "queue_depth": self.events.len(),
            "dropped_events": self.events.dropped_events(),
            "blobs": self.blobs.list().map(|list| list.len()).unwrap_or(0),
            "peers_online": self.peers_online(),
            "transport": kind.map(TransportKind::as_str),
            "transport_state": transport_name(state),
            "transport_history": history,
            "telemetry": telemetry,
            "telemetry_count": self.telemetry_count.load(Ordering::SeqCst),
            "env_doctor": doctor,
            "pending_plans": pending_plans,
            "limits": {
                "msg_per_min_per_peer": MSG_PER_MIN_PER_PEER,
                "msg_per_hour_per_project": MSG_PER_HOUR_PER_PROJECT,
            },
        }))
    }

    async fn audit_tail(&self, args: &Value) -> Value {
        let limit = i64_arg(args, "limit").unwrap_or(50).clamp(1, 1_000);
        match self.store.audit_tail(limit).await {
            Ok(entries) => {
                let items: Vec<Value> = entries
                    .into_iter()
                    .map(|entry| {
                        json!({
                            "entry_id": entry.entry_id,
                            "actor": entry.actor,
                            "action": entry.action,
                            "target": entry.target,
                            "result": entry.result,
                            "detail": entry.detail_json,
                            "created_at": entry.created_at,
                        })
                    })
                    .collect();
                mcp::ok(json!({"entries": items}))
            }
            Err(err) => store_error(err),
        }
    }

    async fn kill_switch(&self, args: &Value) -> Value {
        let engage = bool_arg(args, "engage").unwrap_or(true);
        if engage {
            self.kill_switch.engage();
        } else {
            self.kill_switch.release();
        }
        if let Err(err) = self.kill_switch.persist(&self.store).await {
            return store_error(err);
        }
        let _audit = self
            .store
            .audit(
                "user",
                "kill_switch",
                None,
                if engage {
                    AuditResult::Ok
                } else {
                    AuditResult::Denied
                },
                Some(&format!("{{\"engaged\":{engage}}}")),
            )
            .await;
        mcp::ok(json!({"killed": self.kill_switch.is_engaged()}))
    }

    async fn goal_create_tool(&self, args: &Value) -> Value {
        let dispatch = bool_arg(args, "dispatch").unwrap_or(false);
        let _workload_guard = if dispatch {
            if let Err(code) = self.kill_switch.guard() {
                return mcp::err(code, "kill switch is engaged");
            }
            let Some(guard) = self.try_begin_workload() else {
                return mcp::err(
                    ErrorCode::RateLimited,
                    "an update is applying; dispatch is temporarily paused",
                );
            };
            Some(guard)
        } else {
            None
        };
        let subtasks = match value_arg(args, "subtasks") {
            Some(val) if !val.is_null() => match serde_json::from_value::<Vec<SubtaskPlan>>(val) {
                Ok(parsed) => parsed,
                Err(err) => {
                    return mcp::err(
                        ErrorCode::ConsentRequired,
                        format!("invalid subtasks array: {err}"),
                    )
                }
            },
            _ => Vec::new(),
        };
        let params = GoalCreateParams {
            project_id: str_arg(args, "project_id").unwrap_or("default").to_owned(),
            title: str_arg(args, "title").unwrap_or_default().to_owned(),
            description: str_arg(args, "description").unwrap_or_default().to_owned(),
            workflow_mode: str_arg(args, "workflow_mode")
                .unwrap_or("teamwork")
                .to_owned(),
            parent_goal_id: str_arg(args, "parent_goal_id").map(str::to_owned),
            subtasks,
            assigned_to: str_arg(args, "assigned_to").map(str::to_owned),
            dispatch,
        };
        match workflow::goal_create(self, params).await {
            Ok(record) => mcp::ok(serde_json::to_value(record).unwrap_or(Value::Null)),
            Err(err) => workflow_error(err),
        }
    }

    async fn goal_list_tool(&self, args: &Value) -> Value {
        let project_id = str_arg(args, "project_id");
        let state = str_arg(args, "state");
        match workflow::goal_list(self, project_id, state).await {
            Ok(goals) => mcp::ok(json!({"goals": goals, "count": goals.len()})),
            Err(err) => workflow_error(err),
        }
    }

    async fn workflow_run_tool(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let Some(_workload_guard) = self.try_begin_workload() else {
            return mcp::err(
                ErrorCode::RateLimited,
                "an update is applying; new workflows are temporarily paused",
            );
        };
        let roles = match strict_string_vec_arg(args, "roles") {
            Ok(roles) => roles.unwrap_or_default(),
            Err(err) => return mcp::err(err.code, err.detail),
        };
        let groups = match strict_string_vec_arg(args, "groups") {
            Ok(groups) => groups.unwrap_or_default(),
            Err(err) => return mcp::err(err.code, err.detail),
        };
        let raw_subtasks = value_arg(args, "subtasks").filter(|v| !v.is_null());
        let mut subtask_meta: Vec<workflow::SubtaskMetaOption> = raw_subtasks
            .as_ref()
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|item| workflow::SubtaskMetaOption {
                        role: item
                            .get("role")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned),
                        group: item
                            .get("group")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned),
                    })
                    .collect()
            })
            .unwrap_or_default();
        subtask_meta.resize_with(
            subtask_meta.len().max(roles.len()).max(groups.len()),
            workflow::SubtaskMetaOption::default,
        );
        for (idx, meta) in subtask_meta.iter_mut().enumerate() {
            if meta.role.is_none() {
                meta.role = roles
                    .get(idx)
                    .map(|role| role.trim())
                    .filter(|role| !role.is_empty())
                    .map(str::to_owned);
            }
            if meta.group.is_none() {
                meta.group = groups
                    .get(idx)
                    .map(|group| group.trim())
                    .filter(|group| !group.is_empty())
                    .map(str::to_owned);
            }
        }
        let subtasks = match raw_subtasks {
            Some(val) => match serde_json::from_value::<Vec<SubtaskPlan>>(val) {
                Ok(parsed) => parsed,
                Err(err) => {
                    return mcp::err(
                        ErrorCode::ConsentRequired,
                        format!("invalid subtasks array: {err}"),
                    )
                }
            },
            None => Vec::new(),
        };
        let params = WorkflowRunParams {
            mode: str_arg(args, "mode").unwrap_or_default().to_owned(),
            goal: str_arg(args, "goal").unwrap_or_default().to_owned(),
            project_id: str_arg(args, "project_id").unwrap_or("default").to_owned(),
            peers: string_vec_arg(args, "peers").unwrap_or_default(),
            owned_paths: string_vec_arg(args, "owned_paths").unwrap_or_default(),
            subtasks,
            max_rounds: i64_arg(args, "max_rounds"),
            turn_budget: i64_arg(args, "turn_budget"),
            channel: str_arg(args, "channel").map(str::to_owned),
        };
        let options = workflow::WorkflowRunOptions {
            verify_gate: bool_arg(args, "verify_gate"),
            coordinator_role: str_arg(args, "coordinator_role").map(str::to_owned),
            sharded_prefix: str_arg(args, "sharded_prefix").map(str::to_owned),
            subtask_meta,
        };
        match workflow::workflow_run_with_options(self, params, options).await {
            Ok(status) => mcp::ok(serde_json::to_value(status).unwrap_or(Value::Null)),
            Err(err) => workflow_error(err),
        }
    }

    async fn workflow_status_tool(&self, args: &Value) -> Value {
        let workflow_id = str_arg(args, "workflow_id").unwrap_or_default();
        let project_id = str_arg(args, "project_id");
        match workflow::workflow_status(self, workflow_id, project_id).await {
            Ok(status) => mcp::ok(serde_json::to_value(status).unwrap_or(Value::Null)),
            Err(err) => workflow_error(err),
        }
    }

    async fn git_task_worktree(
        &self,
        scope: &GitWorkspaceScope,
        args: &Value,
    ) -> Result<Option<(PathBuf, crate::team_scope::Claim)>, peerpact_proto::ProtoError> {
        let id = str_arg(args, "task_claim_id");
        let generation = i64_arg(args, "task_generation");
        let token = str_arg(args, "task_capability");
        if [id.is_some(), generation.is_some(), token.is_some()]
            .iter()
            .all(|v| !v)
        {
            return Ok(None);
        }
        match (id, generation.and_then(|g| u64::try_from(g).ok()), token) {
            (Some(id), Some(generation), Some(token)) => {
                crate::team_scope::worktree_for_claim(self, scope, id, generation, token)
                    .await
                    .map(Some)
            }
            _ => Err(peerpact_proto::ProtoError::new(
                ErrorCode::ConsentRequired,
                "exact task claim ID, generation and local capability required",
            )),
        }
    }

    async fn git_status_tool(&self, args: &Value) -> Value {
        let scope = match self.git_scope(str_arg(args, "project_id")).await {
            Ok(scope) => scope,
            Err(err) => return mcp::err(err.code, err.detail),
        };
        let _guard = self.git_workspace_lock(&scope.root).lock_owned().await;
        let root = match self.git_task_worktree(&scope, args).await {
            Ok(Some((root, _))) => root,
            Ok(None) => scope.root.clone(),
            Err(err) => return mcp::err(err.code, err.detail),
        };
        match git_collab::git_status(&root) {
            Ok(status) => mcp::ok(serde_json::to_value(status).unwrap_or(Value::Null)),
            Err(err) => mcp::err(err.code, err.detail),
        }
    }

    async fn git_diff_tool(&self, args: &Value) -> Value {
        let scope = match self.git_scope(str_arg(args, "project_id")).await {
            Ok(scope) => scope,
            Err(err) => return mcp::err(err.code, err.detail),
        };
        let _guard = self.git_workspace_lock(&scope.root).lock_owned().await;
        let root = match self.git_task_worktree(&scope, args).await {
            Ok(Some((root, _))) => root,
            Ok(None) => scope.root.clone(),
            Err(err) => return mcp::err(err.code, err.detail),
        };
        let max_bytes = match i64_arg(args, "max_bytes") {
            Some(v) if v <= 0 => {
                return mcp::err(ErrorCode::VersionUnsupported, "max_bytes must be positive");
            }
            Some(v) => usize::try_from(v).ok(),
            None => None,
        };
        let paths = match strict_string_vec_arg(args, "paths") {
            Ok(paths) => paths.unwrap_or_default(),
            Err(err) => return mcp::err(err.code, err.detail),
        };
        let opts = GitDiffOpts {
            staged: bool_arg(args, "staged").unwrap_or(false),
            base_ref: str_arg(args, "base_ref").map(str::to_owned),
            head_ref: str_arg(args, "head_ref").map(str::to_owned),
            paths,
            max_bytes,
        };
        match git_collab::git_diff(&root, opts) {
            Ok(diff) => mcp::ok(serde_json::to_value(diff).unwrap_or(Value::Null)),
            Err(err) => mcp::err(err.code, err.detail),
        }
    }

    async fn git_branch_tool(&self, args: &Value) -> Value {
        let scope = match self.git_scope(str_arg(args, "project_id")).await {
            Ok(scope) => scope,
            Err(err) => return mcp::err(err.code, err.detail),
        };
        let root = scope.root.clone();
        let action_raw = str_arg(args, "action").unwrap_or_default();
        let action = match action_raw {
            "list" => GitBranchAction::List,
            "create" => GitBranchAction::Create,
            "switch" => GitBranchAction::Switch,
            "delete" => GitBranchAction::Delete,
            other => {
                return mcp::err_with_hint(
                    ErrorCode::VersionUnsupported,
                    format!("unknown git branch action '{other}'"),
                    "use one of: list, create, switch, delete",
                );
            }
        };
        let name = str_arg(args, "name").map(str::to_owned);
        let opts = GitBranchOpts {
            action,
            name: name.clone(),
            start_point: str_arg(args, "start_point").map(str::to_owned),
            force: bool_arg(args, "force").unwrap_or(false),
        };
        let workspace_guard = self.git_workspace_lock(&root).lock_owned().await;
        if action != GitBranchAction::List {
            if action != GitBranchAction::Create {
                if let Err(err) = crate::task_status::deny_generic(self, &scope.project_id).await {
                    return mcp::err(err.code, err.detail);
                }
            }
            if let Err(err) = crate::team_scope::deny_generic_mutation(self, &root, None).await {
                return mcp::err(err.code, err.detail);
            }
            let project_id = &scope.project_id;
            if let Err(err) = self
                .enforce_git_permissions_at(project_id, Some(&root), &[])
                .await
            {
                return mcp::err(err.code, err.detail);
            }
        }
        let git_root = root.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _workspace_guard = workspace_guard;
            let _scope_guard = scope;
            git_collab::git_branch(&git_root, opts)
        })
        .await;
        match result {
            Ok(Ok(res)) => {
                if action != GitBranchAction::List {
                    let _audit = self
                        .store
                        .audit(
                            "user",
                            "git.branch",
                            name.as_deref(),
                            AuditResult::Ok,
                            Some(&json!({"action": action_raw}).to_string()),
                        )
                        .await;
                }
                mcp::ok(serde_json::to_value(res).unwrap_or(Value::Null))
            }
            Ok(Err(err)) => mcp::err(err.code, err.detail),
            Err(err) => mcp::err(
                ErrorCode::HashMismatch,
                format!("git branch worker failed: {err}"),
            ),
        }
    }

    async fn git_commit_tool(&self, args: &Value) -> Value {
        let scope = match self.git_scope(str_arg(args, "project_id")).await {
            Ok(scope) => scope,
            Err(err) => return mcp::err(err.code, err.detail),
        };

        let paths = match strict_string_vec_arg(args, "paths") {
            Ok(paths) => paths.unwrap_or_default(),
            Err(err) => return mcp::err(err.code, err.detail),
        };
        let workspace_guard = self.git_workspace_lock(&scope.root).lock_owned().await;
        let (root, claim) = match self.git_task_worktree(&scope, args).await {
            Ok(Some((root, claim))) => (root, Some(claim)),
            Ok(None) => {
                if let Err(err) = crate::task_status::deny_generic(self, &scope.project_id).await {
                    return mcp::err(err.code, err.detail);
                }
                if let Err(err) =
                    crate::team_scope::deny_generic_mutation(self, &scope.root, None).await
                {
                    return mcp::err(err.code, err.detail);
                }
                (scope.root.clone(), None)
            }
            Err(err) => return mcp::err(err.code, err.detail),
        };
        if let Some(claim) = claim.as_ref() {
            if bool_arg(args, "allow_secret_consent").unwrap_or(false) {
                return mcp::err(
                    ErrorCode::ConsentRequired,
                    "task capability cannot grant secret inclusion",
                );
            }
            if let Err(err) = crate::team_scope::validate_commit_paths(
                &root,
                claim,
                &paths,
                str_arg(args, "expected_head_sha").unwrap_or(""),
            ) {
                return mcp::err(err.code, err.detail);
            }
        }
        let project_id = &scope.project_id;
        let lease_paths = if paths.is_empty() {
            let status_root = root.clone();
            match tokio::task::spawn_blocking(move || git_collab::git_status(&status_root)).await {
                Ok(Ok(status)) => {
                    let mut paths = status.staged;
                    paths.extend(status.unstaged);
                    paths.sort();
                    paths.dedup();
                    paths
                }
                Ok(Err(err)) => return mcp::err(err.code, err.detail),
                Err(err) => {
                    return mcp::err(
                        ErrorCode::HashMismatch,
                        format!("git status worker failed: {err}"),
                    );
                }
            }
        } else {
            paths.clone()
        };
        if let Err(err) = self
            .enforce_git_permissions_at(project_id, Some(&root), &lease_paths)
            .await
        {
            return mcp::err(err.code, err.detail);
        }
        let opts = GitCommitOpts {
            message: str_arg(args, "message").unwrap_or_default().to_owned(),
            paths,
            author_name: str_arg(args, "author_name").map(str::to_owned),
            author_email: str_arg(args, "author_email").map(str::to_owned),
            allow_secret_consent: bool_arg(args, "allow_secret_consent").unwrap_or(false),
        };
        let git_root = root.clone();
        if claim.is_some() {
            // Narrow the gap between assignment/lease validation and Git execution.
            if let Err(err) = self.git_task_worktree(&scope, args).await {
                return mcp::err(err.code, err.detail);
            }
        }
        if let Some(claim) = claim.as_ref() {
            if let Err(err) = crate::task_status::check_claim(
                self,
                &scope,
                &claim.session.task_id,
                &claim.branch,
                &claim.session.owned_paths,
            )
            .await
            {
                return mcp::err(err.code, err.detail);
            }
        }
        let expected_head = str_arg(args, "expected_head_sha").unwrap_or("").to_owned();
        let result = tokio::task::spawn_blocking(move || {
            let _workspace_guard = workspace_guard;
            let _scope_guard = scope;
            if let Some(claim) = claim.as_ref() {
                crate::team_scope::validate_commit_paths(
                    &git_root,
                    claim,
                    &opts.paths,
                    &expected_head,
                )?;
            }
            git_collab::git_commit(&git_root, opts)
        })
        .await;
        match result {
            Ok(Ok(res)) => {
                let _audit = self
                    .store
                    .audit(
                        "user",
                        "git.commit",
                        Some(&res.commit_oid),
                        AuditResult::Ok,
                        Some(
                            &json!({"branch": res.branch, "paths": res.committed_paths})
                                .to_string(),
                        ),
                    )
                    .await;
                mcp::ok(serde_json::to_value(res).unwrap_or(Value::Null))
            }
            Ok(Err(err)) => mcp::err(err.code, err.detail),
            Err(err) => mcp::err(
                ErrorCode::HashMismatch,
                format!("git commit worker failed: {err}"),
            ),
        }
    }

    async fn git_sync_tool(&self, args: &Value) -> Value {
        let mode = match str_arg(args, "mode").unwrap_or("push") {
            "push" => GitSyncMode::Push,
            "inbox" => GitSyncMode::Inbox,
            "apply" => GitSyncMode::Apply,
            other => {
                return mcp::err_with_hint(
                    ErrorCode::VersionUnsupported,
                    format!("unknown git_sync mode '{other}'"),
                    "use one of: push, inbox, apply",
                );
            }
        };
        if mode == GitSyncMode::Push {
            if let Err(code) = self.kill_switch.guard() {
                return mcp::err(code, "kill switch is engaged");
            }
        }
        let apply_patch = bool_arg(args, "apply_patch").unwrap_or(true);
        let opts = GitSyncOpts {
            project_id: str_arg(args, "project_id").map(str::to_owned),
            mode,
            target_branch: str_arg(args, "target_branch").map(str::to_owned),
            base_ref: str_arg(args, "base_ref").map(str::to_owned),
            to: str_arg(args, "to").map(str::to_owned),
            apply_patch,
            bundle_hash: str_arg(args, "bundle_hash").map(str::to_owned),
        };
        match git_collab::git_sync(self, opts).await {
            Ok(res) => mcp::ok(serde_json::to_value(res).unwrap_or(Value::Null)),
            Err(err) => mcp::err(err.code, err.detail),
        }
    }

    async fn bound_auth_export_tool(&self, args: &Value, mode: &str) -> Value {
        let Some(project) = str_arg(args, "project_id") else {
            return mcp::err(
                ErrorCode::ConsentRequired,
                "bound pairing requires exact project_id",
            );
        };
        if str_arg(args, "format") != Some("json")
            || args.get("path").is_some_and(|v| !v.is_null())
            || args.get("roster_recipient").is_some_and(|v| !v.is_null())
            || args
                .get("roster_cards_content")
                .is_some_and(|v| !v.is_null())
            || args.get("roster_cards_path").is_some_and(|v| !v.is_null())
            || args.get("github_username").is_some_and(|v| !v.is_null())
            || bool_arg(args, "include_pair_code").unwrap_or(false)
        {
            return mcp::err(
                ErrorCode::ConsentRequired,
                "bound pairing is explicit JSON only; no legacy/roster options",
            );
        }
        let opts = crate::bound_auth::BoundAuthOptions {
            project_id: project.to_owned(),
            display_name: str_arg(args, "display_name")
                .unwrap_or(&self.device_fp)
                .to_owned(),
            peer_endpoint: str_arg(args, "endpoint").map(str::to_owned),
            relay_url: str_arg(args, "relay_url").map(str::to_owned),
            ttl_secs: i64_arg(args, "ttl_secs").unwrap_or(600),
        };
        let result = match mode {
            "open" => {
                if args.get("bound_opening").is_some_and(|v| !v.is_null())
                    || args.get("role").is_some_and(|v| !v.is_null())
                {
                    return mcp::err(
                        ErrorCode::ConsentRequired,
                        "opening does not accept a recipient or role",
                    );
                }
                crate::bound_auth::open_bound_auth(self, opts)
                    .await
                    .and_then(|card| {
                        serde_json::to_value(card).map_err(|_| {
                            manual_auth::AuthError::InvalidFormat("encoding failed".to_owned())
                        })
                    })
            }
            "reply" => {
                let (Some(raw), Some(role)) =
                    (str_arg(args, "bound_opening"), str_arg(args, "role"))
                else {
                    return mcp::err(
                        ErrorCode::ConsentRequired,
                        "reply requires exact signed opening and explicit local role",
                    );
                };
                if raw.len() > 32_768 {
                    return mcp::err(ErrorCode::ConsentRequired, "bound opening too large");
                }
                let Ok(opening) = crate::bound_auth::BoundOpening::parse(raw) else {
                    return mcp::err(ErrorCode::ConsentRequired, "invalid bound opening JSON");
                };
                crate::bound_auth::reply_bound_auth(self, &opening, opts, role)
                    .await
                    .and_then(|card| {
                        serde_json::to_value(card).map_err(|_| {
                            manual_auth::AuthError::InvalidFormat("encoding failed".to_owned())
                        })
                    })
            }
            _ => return mcp::err(ErrorCode::ConsentRequired, "unsupported bound export mode"),
        };
        match result {
            Ok(card) => mcp::ok(
                json!({"format":"json","bound_mode":mode,"content":card.to_string(),"card":card}),
            ),
            Err(err) => mcp::err_with_hint(err.code(), err.to_string(), err.hint()),
        }
    }

    async fn auth_export_tool(&self, args: &Value) -> Value {
        if args.get("bound_mode").is_some_and(|v| !v.is_null()) {
            let Some(mode) = str_arg(args, "bound_mode") else {
                return mcp::err(ErrorCode::ConsentRequired, "invalid bound export mode");
            };
            return self.bound_auth_export_tool(args, mode).await;
        }
        if args.get("bound_opening").is_some_and(|v| !v.is_null()) {
            return mcp::err(
                ErrorCode::ConsentRequired,
                "bound opening requires explicit bound mode",
            );
        }
        if let Some(recipient) = str_arg(args, "roster_recipient") {
            let Some(project) = str_arg(args, "project_id") else {
                return mcp::err(
                    ErrorCode::ConsentRequired,
                    "roster export requires project_id",
                );
            };
            let raw = match (
                str_arg(args, "roster_cards_content"),
                str_arg(args, "roster_cards_path"),
            ) {
                (Some(content), None) => content.to_owned(),
                (None, Some(path)) => match self.resolve_auth_path(path) {
                    Ok(path) => match manual_auth::read_card_file(&path) {
                        Ok(text) => text,
                        Err(err) => {
                            return mcp::err(err.code(), "cannot read bounded roster cards")
                        }
                    },
                    Err(code) => return mcp::err(code, "invalid roster cards path"),
                },
                _ => {
                    return mcp::err(
                        ErrorCode::ConsentRequired,
                        "provide roster_cards_content or roster_cards_path, not both",
                    )
                }
            };
            return match crate::roster::export_roster(self, project, recipient, &raw).await {
                Ok(roster) => mcp::ok(serde_json::to_value(roster).unwrap_or(Value::Null)),
                Err(code) => mcp::err(code, "roster export refused"),
            };
        }
        let format_raw = str_arg(args, "format").unwrap_or_default();
        let format = match AuthFormat::parse(format_raw) {
            Ok(fmt) => fmt,
            Err(err) => return mcp::err_with_hint(err.code(), err.to_string(), err.hint()),
        };
        let path = match str_arg(args, "path") {
            Some(raw) => match self.resolve_auth_path(raw) {
                Ok(p) => Some(p),
                Err(code) => return mcp::err(code, format!("invalid auth export path '{raw}'")),
            },
            None => None,
        };
        let opts = AuthExportOptions {
            format,
            project_id: str_arg(args, "project_id").map(str::to_owned),
            path,
            display_name: str_arg(args, "display_name").map(str::to_owned),
            github_username: str_arg(args, "github_username").map(str::to_owned),
            endpoint: str_arg(args, "endpoint").map(str::to_owned),
            relay_url: str_arg(args, "relay_url").map(str::to_owned),
            include_pair_code: bool_arg(args, "include_pair_code").unwrap_or(false),
            ttl_secs: i64_arg(args, "ttl_secs"),
        };
        match manual_auth::export_peer_auth(self, &self.identity, opts).await {
            Ok(outcome) => mcp::ok(serde_json::to_value(outcome).unwrap_or(Value::Null)),
            Err(err) => mcp::err_with_hint(err.code(), err.to_string(), err.hint()),
        }
    }

    async fn auth_import_tool(&self, args: &Value) -> Value {
        if args.get("bound_mode").is_some_and(|v| !v.is_null()) {
            let Some(mode) = str_arg(args, "bound_mode") else {
                return mcp::err(ErrorCode::ConsentRequired, "invalid bound import mode");
            };
            let (Some(project), Some(raw), Some(role)) = (
                str_arg(args, "project_id"),
                str_arg(args, "content"),
                str_arg(args, "role"),
            ) else {
                return mcp::err(
                    ErrorCode::ConsentRequired,
                    "bound reply import requires project_id, content and explicit local role",
                );
            };
            if mode != "reply"
                || args
                    .get("format")
                    .is_some_and(|v| !v.is_null() && v.as_str() != Some("json"))
                || raw.len() > 32_768
                || args.get("path").is_some_and(|v| !v.is_null())
                || args.get("cards").is_some_and(|v| !v.is_null())
                || args.get("roster_sponsor").is_some_and(|v| !v.is_null())
                || bool_arg(args, "roster_list").unwrap_or(false)
                || bool_arg(args, "accept_pair").unwrap_or(false)
            {
                return mcp::err(
                    ErrorCode::ConsentRequired,
                    "bound reply import accepts one explicit JSON reply only without Hello",
                );
            }
            let Ok(reply) = crate::bound_auth::BoundReply::parse(raw) else {
                return mcp::err(ErrorCode::ConsentRequired, "invalid bound reply JSON");
            };
            return match crate::bound_auth::import_bound_reply(self, &reply, project, role).await {
                Ok(()) => mcp::ok(
                    json!({"bound_mode":"reply","peer_fp": reply.responder().fingerprint,
                    "project_id":project,"trust_state":"pinned","session_established":true,"pair_queued":false,
                    "imported":true,"role":role,"display_name":reply.responder().display_name,
                    "endpoint":reply.responder().peer_endpoint,"relay_url":reply.responder().relay_url}),
                ),
                Err(err) => mcp::err_with_hint(err.code(), err.to_string(), err.hint()),
            };
        }
        let roster_list = bool_arg(args, "roster_list").unwrap_or(false);
        if roster_list || str_arg(args, "roster_sponsor").is_some() {
            let (Some(project), Some(sponsor)) =
                (str_arg(args, "project_id"), str_arg(args, "roster_sponsor"))
            else {
                return mcp::err(
                    ErrorCode::ConsentRequired,
                    "roster discovery requires project_id and roster_sponsor",
                );
            };
            if bool_arg(args, "accept_pair").unwrap_or(false)
                || str_arg(args, "role").is_some()
                || args.get("cards").is_some_and(|v| !v.is_null())
            {
                return mcp::err(
                    ErrorCode::ConsentRequired,
                    "roster discovery never accepts pin/role/pairing parameters",
                );
            }
            let result = if roster_list {
                if str_arg(args, "content").is_some() || str_arg(args, "path").is_some() {
                    return mcp::err(
                        ErrorCode::ConsentRequired,
                        "roster listing does not accept content",
                    );
                }
                crate::roster::list_roster(self, project, sponsor).await
            } else {
                let raw = match (str_arg(args, "content"), str_arg(args, "path")) {
                    (Some(content), None) => content.to_owned(),
                    (None, Some(path)) => match self.resolve_auth_path(path) {
                        Ok(path) => match manual_auth::read_card_file(&path) {
                            Ok(text) => text,
                            Err(err) => {
                                return mcp::err(err.code(), "cannot read bounded signed roster")
                            }
                        },
                        Err(code) => return mcp::err(code, "invalid roster path"),
                    },
                    _ => {
                        return mcp::err(
                            ErrorCode::ConsentRequired,
                            "provide roster content or path, not both",
                        )
                    }
                };
                crate::roster::import_roster(self, project, sponsor, &raw).await
            };
            return match result {
                Ok(view) => mcp::ok(serde_json::to_value(view).unwrap_or(Value::Null)),
                Err(code) => mcp::err(code, "sponsored roster discovery refused"),
            };
        }
        let accept_pair = bool_arg(args, "accept_pair").unwrap_or(false);
        if accept_pair {
            if let Err(code) = self.kill_switch.guard() {
                return mcp::err(code, "kill switch is engaged");
            }
        }
        let format = match str_arg(args, "format") {
            Some(raw) => match AuthFormat::parse(raw) {
                Ok(fmt) => Some(fmt),
                Err(err) => return mcp::err_with_hint(err.code(), err.to_string(), err.hint()),
            },
            None => None,
        };
        let path = match str_arg(args, "path") {
            Some(raw) => match self.resolve_auth_path(raw) {
                Ok(p) => Some(p),
                Err(code) => return mcp::err(code, format!("invalid auth import path '{raw}'")),
            },
            None => None,
        };
        let content = if let Some(cards) = args.get("cards").filter(|v| !v.is_null()) {
            if !cards.is_array() || str_arg(args, "content").is_some() || path.is_some() {
                return mcp::err(
                    ErrorCode::ConsentRequired,
                    "cards must be an array and cannot be combined with content or path",
                );
            }
            Some(cards.to_string())
        } else {
            str_arg(args, "content").map(str::to_owned)
        };
        let opts = AuthImportOptions {
            content,
            path,
            format,
            role: str_arg(args, "role").map(str::to_owned),
            accept_pair,
        };
        match manual_auth::import_peer_auth_cards(
            self,
            &self.identity,
            opts,
            str_arg(args, "project_id"),
        )
        .await
        {
            Ok(outcome) => mcp::ok(serde_json::to_value(outcome).unwrap_or(Value::Null)),
            Err(err) => mcp::err_with_hint(err.code(), err.to_string(), err.hint()),
        }
    }

    fn resolve_auth_path(&self, raw: &str) -> Result<PathBuf, ErrorCode> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ErrorCode::ConsentRequired);
        }
        let p = Path::new(trimmed);
        if p.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(ErrorCode::PathEscape);
        }
        if p.is_relative() {
            if let Some(root) = self.workspace_root() {
                return validate_rel_path(&root, trimmed).map_err(|e| e.code);
            }
        }
        Ok(p.to_path_buf())
    }

    pub(crate) async fn ensure_project_and_channel(
        &self,
        project_id: &str,
        channel: &str,
    ) -> Result<(), StoreError> {
        let legacy_key = format!("channel_sub.{project_id}.{channel}");
        let has_legacy = self.store.get_local(&legacy_key).await?.is_some();
        let prefix_dot = format!("channel_sub.{project_id}.");
        let prefix_slash = format!("channel_sub.{project_id}/");
        let needs_zero_to_one_migration = if has_legacy {
            false
        } else {
            let has_prefix_legacy: Option<i64> =
                sqlx::query_scalar("SELECT 1 FROM local_device WHERE k > ? AND k < ? LIMIT 1")
                    .bind(&prefix_dot)
                    .bind(&prefix_slash)
                    .fetch_optional(self.store.pool())
                    .await?;
            if has_prefix_legacy.is_some() {
                let existing_ch: Option<i64> =
                    sqlx::query_scalar("SELECT 1 FROM channels WHERE project_id = ? LIMIT 1")
                        .bind(project_id)
                        .fetch_optional(self.store.pool())
                        .await?;
                existing_ch.is_none()
            } else {
                false
            }
        };
        let channel_id = format!("{project_id}:{channel}");
        if !has_legacy && !needs_zero_to_one_migration {
            self.store
                .upsert_project(project_id, project_id, None)
                .await?;
            self.store
                .ensure_channel(&channel_id, project_id, channel)
                .await?;
            self.record_relay_project(project_id);
            self.notify_relay_projects();
            return Ok(());
        }

        let raw_tail = format!("{project_id}.{channel}");
        let mut conn = self.store.pool().acquire().await?;
        sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;
        let tx_res: Result<(), StoreError> = async {
            use sqlx::Row;

            let v2_keys = sqlx::query_scalar::<_, String>(
                "SELECT k FROM local_device WHERE k LIKE 'channel_sub_v2.%'",
            )
            .fetch_all(&mut *conn)
            .await?;
            let ch_rows = sqlx::query("SELECT project_id, name FROM channels")
                .fetch_all(&mut *conn)
                .await?;
            let raw_channel_pairs: Vec<(String, String)> = ch_rows
                .into_iter()
                .filter_map(|r| {
                    let pid = r.try_get::<String, _>("project_id").ok()?;
                    let name = r.try_get::<String, _>("name").ok()?;
                    Some((pid, name))
                })
                .collect();
            let db_known_projects: Vec<String> =
                sqlx::query_scalar::<_, String>("SELECT project_id FROM projects")
                    .fetch_all(&mut *conn)
                    .await?
                    .into_iter()
                    .filter(|pid| !pid.trim().is_empty())
                    .collect();

            let legacy_val: Option<String> =
                sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
                    .bind(&legacy_key)
                    .fetch_optional(&mut *conn)
                    .await?;
            if let Some(val) = legacy_val {
                let has_v2 = v2_keys.iter().any(|k| {
                    crate::graph::parse_channel_sub_v2_key(k)
                        .is_some_and(|(owner, ch)| format!("{owner}.{ch}") == raw_tail)
                });
                if !has_v2 {
                    let channel_pairs = crate::graph::augment_channel_pairs_from_known_projects(
                        &raw_channel_pairs,
                        &db_known_projects,
                        &[raw_tail.as_str()],
                    );
                    let mut known_projects = db_known_projects.clone();
                    if !known_projects.iter().any(|pid| pid.trim() == project_id) {
                        known_projects.push(project_id.to_owned());
                    }
                    if let Some((owner, ch)) = crate::graph::resolve_legacy_channel_sub_owner(
                        &raw_tail,
                        &channel_pairs,
                        &known_projects,
                        false,
                    ) {
                        if owner != project_id || ch != channel {
                            let owner_v2 = crate::graph::format_channel_sub_v2_key(&owner, &ch);
                            sqlx::query(
                                "INSERT INTO local_device (k, v) VALUES (?, ?)
                                 ON CONFLICT(k) DO NOTHING",
                            )
                            .bind(owner_v2)
                            .bind(val)
                            .execute(&mut *conn)
                            .await?;
                        }
                    }
                }
            }

            preserve_channel_less_project_legacy_subs_tx(
                &mut conn,
                project_id,
                None,
                &raw_channel_pairs,
                &db_known_projects,
                &v2_keys,
            )
            .await?;

            let now = peerpact_store::now_ms();
            sqlx::query(
                "INSERT INTO projects (project_id, name, repo_url, last_seq, created_at, updated_at)
                 VALUES (?, ?, NULL, 0, ?, ?)
                 ON CONFLICT(project_id) DO UPDATE SET
                   name = excluded.name,
                   repo_url = excluded.repo_url,
                   updated_at = excluded.updated_at",
            )
            .bind(project_id)
            .bind(project_id)
            .bind(now)
            .bind(now)
            .execute(&mut *conn)
            .await?;
            sqlx::query(
                "INSERT INTO channels (channel_id, project_id, name, created_at)
                 VALUES (?, ?, ?, ?)
                 ON CONFLICT(project_id, name) DO NOTHING",
            )
            .bind(&channel_id)
            .bind(project_id)
            .bind(channel)
            .bind(now)
            .execute(&mut *conn)
            .await?;
            Ok(())
        }
        .await;
        match tx_res {
            Ok(()) => {
                sqlx::query("COMMIT").execute(&mut *conn).await?;
                self.record_relay_project(project_id);
                self.notify_relay_projects();
                Ok(())
            }
            Err(err) => {
                sqlx::query("ROLLBACK").execute(&mut *conn).await.ok();
                Err(err)
            }
        }
    }

    // The current wire and durable session stores still have a SINGLE namespace
    // per short fingerprint. Do not pretend that they can represent two projects.
    // A V1 card or SPAKE2 exchange must not replace an existing V2 transcript,
    // another project's session/routes, or a different full identity. Caller holds
    // the membership lock; checks run before installing or writing membership.
    pub(crate) async fn verify_legacy_pair_scope(
        &self,
        project_id: &str,
        peer: &PublicIdentity,
    ) -> Result<(), ErrorCode> {
        let fp = peer.fingerprint.to_hex();
        if self
            .store
            .get_local(&format!("bound_pair.v2.{fp}"))
            .await
            .map_err(|_| ErrorCode::HashMismatch)?
            .is_some()
        {
            return Err(ErrorCode::ConsentRequired);
        }
        self.verify_single_peer_scope(project_id, peer).await
    }

    // The preliminary SPAKE2 answer does not install a legacy session.
    // Keep the existing same-project answer/proof exchange compatible; the
    // authenticated completion still rejects all V2 downgrades before commit.
    async fn verify_single_peer_scope(
        &self,
        project_id: &str,
        peer: &PublicIdentity,
    ) -> Result<(), ErrorCode> {
        let fp = peer.fingerprint.to_hex();
        let signing = verified_peer_signing_key(peer)?;
        let rows = self.durable_peer_rows(&fp).await?;
        if rows.len() > 1
            || rows.iter().any(|(project, _, pubkey, _)| {
                project != project_id || pubkey.as_slice() != signing.as_slice()
            })
        {
            return Err(ErrorCode::ConsentRequired);
        }
        if self
            .live_peer_session_status(&fp)
            .is_some_and(|status| status.project_id != project_id || status.identity != *peer)
        {
            return Err(ErrorCode::ConsentRequired);
        }
        if self
            .durable_session_identity(&fp)
            .await?
            .is_some_and(|(id, project)| project != project_id || id != *peer)
        {
            return Err(ErrorCode::ConsentRequired);
        }
        // Older databases may retain full identity history and outbox rows even
        // after a membership pin is gone. Do not repurpose their global routes.
        let suffix = format!(".{fp}");
        let prior_auth = sqlx::query_as::<_, (String, String)>(
            "SELECT k,v FROM local_device WHERE k LIKE 'auth_peer_pub.%'
             AND LOWER(substr(k, -9)) = ?",
        )
        .bind(&suffix)
        .fetch_all(self.store.pool())
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;
        for (key, value) in prior_auth {
            let project = key
                .strip_prefix("auth_peer_pub.")
                .and_then(|rest| rest.get(..rest.len().saturating_sub(suffix.len())));
            let id: PublicIdentity =
                serde_json::from_str(&value).map_err(|_| ErrorCode::HashMismatch)?;
            if project != Some(project_id) || id != *peer {
                return Err(ErrorCode::ConsentRequired);
            }
        }
        let foreign_outbox: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM outbox WHERE LOWER(peer_fp) = ? AND project_id <> ?",
        )
        .bind(&fp)
        .bind(project_id)
        .fetch_one(self.store.pool())
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;
        if foreign_outbox != 0 {
            return Err(ErrorCode::ConsentRequired);
        }
        Ok(())
    }

    async fn durable_peer_rows(
        &self,
        fp: &str,
    ) -> Result<Vec<(String, String, Vec<u8>, String)>, ErrorCode> {
        sqlx::query_as(
            "SELECT project_id, role, pubkey, trust_state FROM peers WHERE LOWER(fingerprint) = ?",
        )
        .bind(fp)
        .fetch_all(self.store.pool())
        .await
        .map_err(|_| ErrorCode::HashMismatch)
    }

    async fn durable_session_identity(
        &self,
        fp: &str,
    ) -> Result<Option<(PublicIdentity, String)>, ErrorCode> {
        let records: Vec<String> =
            sqlx::query_scalar("SELECT v FROM local_device WHERE LOWER(k) = ?")
                .bind(format!("session.{fp}"))
                .fetch_all(self.store.pool())
                .await
                .map_err(|_| ErrorCode::HashMismatch)?;
        let Some(first) = records.first() else {
            return Ok(None);
        };
        // Identical case aliases were emitted by historical revocation. A
        // conflicting alias must not be chosen by iteration order.
        if records.iter().any(|raw| raw != first) {
            return Err(ErrorCode::ConsentRequired);
        }
        let value: Value = serde_json::from_str(first).map_err(|_| ErrorCode::HashMismatch)?;
        let id: PublicIdentity = serde_json::from_value(value["identity"].clone())
            .map_err(|_| ErrorCode::HashMismatch)?;
        let project = value["project_id"]
            .as_str()
            .filter(|p| !p.is_empty())
            .ok_or(ErrorCode::HashMismatch)?
            .to_owned();
        if id.fingerprint.to_hex() != fp {
            return Err(ErrorCode::HashMismatch);
        }
        verified_peer_signing_key(&id)?;
        Ok(Some((id, project)))
    }

    // Actual durable membership takes precedence over cached session roles.
    // The pre-existing low-level transport API can also hold a session with no
    // 'peers' row (used by explicit in-process transport fixtures); return None
    // only in that existing case. Never pick a partially matching/ambiguous row.
    async fn checked_durable_peer_role(
        &self,
        project: &str,
        peer: &PublicIdentity,
    ) -> Result<Option<String>, ErrorCode> {
        let fp = peer.fingerprint.to_hex();
        let signing = verified_peer_signing_key(peer)?;
        let rows = self.durable_peer_rows(&fp).await?;
        if rows.is_empty() && self.has_card_pair_history(&fp).await? {
            // An actual card-bound membership cannot fall back to the
            // low-level session-only transport fixture behavior.
            return Err(ErrorCode::NotPaired);
        }
        role_for_single_scope(&rows, project, &signing)
    }

    async fn has_card_pair_history(&self, fp: &str) -> Result<bool, ErrorCode> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM local_device WHERE LOWER(k) = ?
             OR (k LIKE 'auth_peer_pub.%' AND LOWER(substr(k,-9)) = ?)",
        )
        .bind(format!("bound_pair.v2.{fp}"))
        .bind(format!(".{fp}"))
        .fetch_one(self.store.pool())
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;
        Ok(count != 0)
    }

    /// Commit a fresh bound transcript, membership, routes and session as one
    /// transaction. No existing peer/session is ever replaced by this path.
    pub(crate) async fn commit_bound_fresh(
        &self,
        peer: &PublicIdentity,
        card: &manual_auth::ManualPeerAuthCard,
        role: &str,
        reply: &crate::bound_auth::BoundReply,
        session: Session,
        accept_reply: bool,
    ) -> Result<crate::bound_auth::BoundReply, manual_auth::AuthError> {
        use manual_auth::AuthError;
        use sqlx::Row;
        let fail = |reason: &str| AuthError::InvalidFormat(reason.to_owned());
        if !matches!(role, "owner" | "collaborator" | "observer") {
            return Err(AuthError::InvalidRole(role.to_owned()));
        }
        let peer_fp = peer.fingerprint.to_hex();
        let _membership_guard = self.auth_membership_lock.lock().await;
        let _access = self.peer_mutation_access_async(&peer_fp).await;
        let now = peerpact_store::now_ms();
        let (opener, responder) = reply.verify(now)?;
        let (expected_peer, expected_local) = if accept_reply {
            (&responder, &opener)
        } else {
            (&opener, &responder)
        };
        if expected_peer != peer
            || *expected_local != self.public_identity()
            || card.project_id != reply.opening().issuer().project_id
            || peer_fp == self.device_fp
        {
            return Err(fail("bound transcript identity mismatch"));
        }
        let marker = format!("bound_pair.v2.{peer_fp}");
        let session_key = format!("session.{peer_fp}");
        let mut tx = self
            .store
            .pool()
            .begin()
            .await
            .map_err(|_| fail("bound store unavailable"))?;
        let stored_marker: Option<String> =
            sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
                .bind(&marker)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| fail("bound store unavailable"))?;
        let rows = sqlx::query(
            "SELECT project_id, role, pubkey, trust_state FROM peers WHERE LOWER(fingerprint) = ?",
        )
        .bind(&peer_fp)
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| fail("bound membership unavailable"))?;
        let live = self.live_peer_session_status(&peer_fp);
        let stored_session: Option<String> =
            sqlx::query_scalar("SELECT v FROM local_device WHERE LOWER(k) = LOWER(?)")
                .bind(&session_key)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| fail("bound session unavailable"))?;
        let pubkey =
            hex::decode(&peer.signing_key).map_err(|_| fail("bound signing key invalid"))?;

        if let Some(encoded) = stored_marker {
            let record: crate::bound_auth::BoundRecord = serde_json::from_str(&encoded)
                .map_err(|_| fail("invalid durable bound transcript"))?;
            let same = if accept_reply {
                record.reply == *reply
            } else {
                record.reply.opening() == reply.opening()
            };
            let (old_open, old_reply) = record.reply.verify(now)?;
            let (old_peer, old_local) = if accept_reply {
                (old_reply, old_open)
            } else {
                (old_open, old_reply)
            };
            let durable = stored_session
                .as_ref()
                .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
                .ok_or_else(|| fail("bound session missing"))?;
            let durable_identity = durable
                .get("identity")
                .cloned()
                .and_then(|v| serde_json::from_value::<PublicIdentity>(v).ok());
            let current = rows.len() == 1
                && rows.iter().all(|r| {
                    r.get::<String, _>("project_id") == card.project_id
                        && r.get::<String, _>("role") == role
                        && r.get::<Vec<u8>, _>("pubkey") == pubkey
                        && r.get::<String, _>("trust_state") == "pinned"
                })
                && durable_identity.as_ref() == Some(peer)
                && durable.get("role").and_then(Value::as_str) == Some(role)
                && durable.get("project_id").and_then(Value::as_str) == Some(&card.project_id)
                && durable.get("revoked").and_then(Value::as_bool) == Some(false)
                && durable.get("snapshot").is_some_and(|s| !s.is_null())
                && live.as_ref().is_some_and(|s| {
                    !s.revoked
                        && s.has_session
                        && s.identity == *peer
                        && s.project_id == card.project_id
                });
            if !same
                || old_peer != *peer
                || old_local != self.public_identity()
                || record.local_role != role
                || !current
            {
                return Err(fail("bound pairing already exists, changed or revoked"));
            }
            // Exact retry returns the ORIGINAL reply without modifying counters,
            // routes, session, or project, including after a daemon restart.
            return Ok(record.reply);
        }
        let outbox_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM outbox WHERE LOWER(peer_fp) = ?")
                .bind(&peer_fp)
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| fail("bound outbox unavailable"))?;
        if !rows.is_empty() || live.is_some() || stored_session.is_some() || outbox_count != 0 {
            return Err(fail(
                "existing peer/session requires explicit authenticated rekey",
            ));
        }
        // Reject any stale per-peer routes rather than adopting them.
        let route_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM local_device WHERE LOWER(k) = LOWER(?) OR LOWER(k) = LOWER(?)",
        )
        .bind(format!("peer_endpoint.{peer_fp}"))
        .bind(format!("peer_relay.{peer_fp}"))
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| fail("bound routes unavailable"))?;
        if route_count != 0 {
            return Err(fail(
                "existing peer routes require explicit authenticated rekey",
            ));
        }
        let legacy_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM local_device
             WHERE (k LIKE 'auth_peer_salt.%' OR k LIKE 'auth_peer_own_salt.%'
                OR k LIKE 'auth_effective_salt.%' OR k LIKE 'auth_peer_pub.%'
                OR k LIKE 'auth_seen_peer_salts.%' OR k LIKE 'auth_unconfirmed_peer_salts.%')
             AND LOWER(substr(k, -9)) = ?",
        )
        .bind(format!(".{peer_fp}"))
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| fail("legacy auth history unavailable"))?;
        if legacy_count != 0 {
            return Err(fail(
                "existing legacy auth history requires explicit authenticated rekey",
            ));
        }
        if accept_reply {
            let key = crate::bound_auth::opening_key(reply.opening())?;
            let encoded = serde_json::to_string(reply.opening())
                .map_err(|_| fail("opening encoding failed"))?;
            // Consume the exact locally-issued opening, in this same transaction.
            // A competing respondent cannot claim it after this transaction.
            let deleted = sqlx::query("DELETE FROM local_device WHERE k = ? AND v = ?")
                .bind(key)
                .bind(encoded)
                .execute(&mut *tx)
                .await
                .map_err(|_| fail("opening consumption failed"))?;
            if deleted.rows_affected() != 1 {
                return Err(fail("opening unknown, expired, or already consumed"));
            }
        }
        sqlx::query("INSERT INTO projects (project_id,name,last_seq,created_at,updated_at) VALUES (?,?,0,?,?) ON CONFLICT(project_id) DO NOTHING")
            .bind(&card.project_id).bind(&card.project_id).bind(now).bind(now)
            .execute(&mut *tx).await.map_err(|_| fail("bound project persistence failed"))?;
        sqlx::query("INSERT INTO peers (project_id,fingerprint,display_name,github_username,os_arch,role,pubkey,paired_at,last_seen_at,trust_state) VALUES (?,?,?,?,?,?,?,?,?,'pinned')")
            .bind(&card.project_id).bind(&peer_fp).bind(&card.display_name)
            .bind(card.github_username.as_deref()).bind(&card.os_arch).bind(role)
            .bind(pubkey).bind(now).bind(now)
            .execute(&mut *tx).await.map_err(|_| fail("bound membership persistence failed"))?;
        let payload = json!({
            "identity": peer, "role": role, "project_id": card.project_id,
            "revoked": false, "snapshot": session.snapshot(), "session_epoch": 0
        })
        .to_string();
        let record = serde_json::to_string(&crate::bound_auth::BoundRecord {
            reply: reply.clone(),
            local_role: role.to_owned(),
        })
        .map_err(|_| fail("bound transcript encoding failed"))?;
        let mut records = vec![(marker, record), (session_key, payload)];
        if let Some(endpoint) = &card.peer_endpoint {
            records.push((format!("peer_endpoint.{peer_fp}"), endpoint.clone()));
        }
        if let Some(relay) = &card.relay_url {
            records.push((format!("peer_relay.{peer_fp}"), relay.clone()));
        }
        for (key, value) in records {
            sqlx::query("INSERT INTO local_device (k,v) VALUES (?,?)")
                .bind(key)
                .bind(value)
                .execute(&mut *tx)
                .await
                .map_err(|_| fail("bound transcript persistence failed"))?;
        }
        sqlx::query("INSERT INTO audit_log (actor,action,target,result,detail_json,created_at) VALUES ('user','auth.bound_pair',?,'ok',?,?)")
            .bind(&peer_fp).bind(json!({"project_id": card.project_id, "role": role, "accept_reply": accept_reply}).to_string())
            .bind(now).execute(&mut *tx).await.map_err(|_| fail("bound audit persistence failed"))?;
        tx.commit()
            .await
            .map_err(|_| fail("bound pair atomic commit failed"))?;
        // The durable snapshot exists before the in-memory route becomes usable.
        // The peer lock excludes all competing seal/open operations.
        self.install_persisted_session_full_unlocked(
            peer,
            &card.project_id,
            role,
            session,
            &[],
            0,
            &[],
            None,
            None,
            false,
            &[],
        );
        if !self.live_peer_session_status(&peer_fp).is_some_and(|s| {
            s.has_session && !s.revoked && s.identity == *peer && s.project_id == card.project_id
        }) {
            return Err(fail(
                "bound pairing persisted; restart daemon to restore session",
            ));
        }
        if let Some(endpoint) = &card.peer_endpoint {
            if let Err(err) = self.peer.direct_sink.register_endpoint(&peer_fp, endpoint) {
                tracing::debug!(peer_fp, %err, "bound peer endpoint is not direct host:port");
            }
        }
        if let Some(relay) = &card.relay_url {
            self.register_peer_relay(&peer_fp, relay);
        }
        self.record_relay_project(&card.project_id);
        self.notify_relay_projects();
        Ok(reply.clone())
    }

    pub(crate) fn live_peer_session_status(&self, peer_fp: &str) -> Option<LiveSessionStatus> {
        let state = self.peer.state.lock().ok()?;
        let s = state.find_session(peer_fp)?;
        let (send_counter, recv_counter) = s.session.as_ref().map_or((0, 0), |sess| {
            let snap = sess.snapshot();
            (snap.send_counter, snap.recv_counter)
        });
        Some(LiveSessionStatus {
            identity: s.identity.clone(),
            project_id: s.project_id.clone(),
            revoked: s.state == SessionState::Revoked,
            has_session: s.session.is_some(),
            send_counter,
            recv_counter,
            has_previous: !s.previous_sessions.is_empty(),
        })
    }

    fn build_candidate_sessions_from_specs(
        &self,
        peer: &PublicIdentity,
        specs: &[PersistedCandidateSpec],
    ) -> Vec<CandidateSession> {
        let own_fp = self.identity.fingerprint();
        let peer_fp = peer.fingerprint;
        let mut out = Vec::new();
        for spec in specs.iter().take(crate::manual_auth::MAX_EXPORT_SALTS) {
            let Some(effective_salt) = crate::manual_auth::derive_effective_salt_from_hex(
                &own_fp,
                &peer_fp,
                &spec.peer_salt_hex,
                spec.own_salt_hex.as_deref(),
            ) else {
                continue;
            };
            let Ok(sess) = Session::establish_salted_static(&self.identity, peer, &effective_salt)
            else {
                continue;
            };
            let sess = if spec.send_counter > 0 {
                let mut snap = sess.snapshot();
                snap.send_counter = spec.send_counter;
                Session::from_snapshot(&snap)
            } else {
                sess
            };
            out.push(CandidateSession {
                session: sess,
                spec: spec.clone(),
            });
        }
        out
    }

    fn alloc_prev_session_id(&self) -> u64 {
        self.peer
            .next_prev_session_id
            .fetch_add(1, Ordering::SeqCst)
            + 1
    }

    pub(crate) async fn set_peer_candidates(
        &self,
        peer_fp: &str,
        candidates: Vec<CandidateSession>,
    ) {
        let _access = self.peer_mutation_access_async(peer_fp).await;
        self.set_peer_candidates_unlocked(peer_fp, candidates);
    }

    fn set_peer_candidates_unlocked(&self, peer_fp: &str, candidates: Vec<CandidateSession>) {
        let Ok(mut state) = self.peer.state.lock() else {
            return;
        };
        state.bump_session_revision(peer_fp);
        let Some(session) = state.find_session_mut(peer_fp) else {
            return;
        };
        session.candidate_sessions = dedup_candidates(candidates, true);
    }

    pub(crate) async fn prepend_peer_candidates(
        &self,
        peer_fp: &str,
        new_candidates: Vec<CandidateSession>,
    ) {
        let _access = self.peer_mutation_access_async(peer_fp).await;
        self.prepend_peer_candidates_unlocked(peer_fp, new_candidates);
    }

    fn prepend_peer_candidates_unlocked(
        &self,
        peer_fp: &str,
        mut new_candidates: Vec<CandidateSession>,
    ) {
        if new_candidates.is_empty() {
            return;
        }
        let Ok(mut state) = self.peer.state.lock() else {
            return;
        };
        state.bump_session_revision(peer_fp);
        let Some(session) = state.find_session_mut(peer_fp) else {
            return;
        };
        let existing = std::mem::take(&mut session.candidate_sessions);
        new_candidates.extend(existing);
        session.candidate_sessions = dedup_candidates(new_candidates, true);
    }

    pub(crate) async fn append_peer_candidates(
        &self,
        peer_fp: &str,
        new_candidates: Vec<CandidateSession>,
    ) {
        let _access = self.peer_mutation_access_async(peer_fp).await;
        self.append_peer_candidates_unlocked(peer_fp, new_candidates);
    }

    fn append_peer_candidates_unlocked(
        &self,
        peer_fp: &str,
        new_candidates: Vec<CandidateSession>,
    ) {
        if new_candidates.is_empty() {
            return;
        }
        let Ok(mut state) = self.peer.state.lock() else {
            return;
        };
        state.bump_session_revision(peer_fp);
        let Some(session) = state.find_session_mut(peer_fp) else {
            return;
        };
        let mut combined = std::mem::take(&mut session.candidate_sessions);
        combined.extend(new_candidates);
        session.candidate_sessions = dedup_candidates(combined, false);
    }

    /// Install a session for `peer`, replacing any previous one.
    ///
    /// Replacing rather than refusing is deliberate: a re-pair after a revoke must
    /// produce a working session, and the SPAKE2 key behind the new one is fresh.
    async fn install_session(
        &self,
        peer: &PublicIdentity,
        project_id: &str,
        role: &str,
        session: Session,
    ) {
        self.install_persisted_session(peer, project_id, role, session)
            .await;
    }

    /// Install an established session for `peer` in memory, clearing any
    /// rotated previous-session history.
    ///
    /// Call [`Self::save_peer_session`] afterward when durable counter
    /// persistence across restarts is required.
    pub async fn install_persisted_session(
        &self,
        peer: &PublicIdentity,
        project_id: &str,
        role: &str,
        session: Session,
    ) {
        self.install_persisted_session_with_previous(peer, project_id, role, session, &[])
            .await;
    }

    pub(crate) async fn install_persisted_session_with_previous(
        &self,
        peer: &PublicIdentity,
        project_id: &str,
        role: &str,
        session: Session,
        previous_snapshots: &[PersistedPreviousSnapshot],
    ) {
        self.install_persisted_session_full(
            peer,
            project_id,
            role,
            session,
            previous_snapshots,
            0,
            &[],
            None,
            None,
            false,
            &[],
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn install_persisted_session_full(
        &self,
        peer: &PublicIdentity,
        project_id: &str,
        role: &str,
        session: Session,
        previous_snapshots: &[PersistedPreviousSnapshot],
        session_epoch: u64,
        candidate_specs: &[PersistedCandidateSpec],
        unconfirmed_candidate_spec: Option<PersistedCandidateSpec>,
        probe_rollback: Option<PersistedProbeRollback>,
        rotated_by_reply: bool,
        persisted_pending_reseal: &[SessionSnapshot],
    ) {
        let peer_fp = peer.fingerprint.to_hex();
        let _access = self.peer_mutation_access_async(&peer_fp).await;
        self.install_persisted_session_full_unlocked(
            peer,
            project_id,
            role,
            session,
            previous_snapshots,
            session_epoch,
            candidate_specs,
            unconfirmed_candidate_spec,
            probe_rollback,
            rotated_by_reply,
            persisted_pending_reseal,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn install_persisted_session_full_unlocked(
        &self,
        peer: &PublicIdentity,
        project_id: &str,
        role: &str,
        session: Session,
        previous_snapshots: &[PersistedPreviousSnapshot],
        session_epoch: u64,
        candidate_specs: &[PersistedCandidateSpec],
        unconfirmed_candidate_spec: Option<PersistedCandidateSpec>,
        probe_rollback: Option<PersistedProbeRollback>,
        rotated_by_reply: bool,
        persisted_pending_reseal: &[SessionSnapshot],
    ) {
        let now = peerpact_store::now_ms();
        let mut previous_sessions: Vec<PreviousSession> = previous_snapshots
            .iter()
            .filter(|p| p.grace_until_ms.is_none_or(|until| until > now))
            .map(|p| PreviousSession {
                session: Session::from_snapshot(&p.snapshot),
                grace_until_ms: p.grace_until_ms,
                prev_id: self.alloc_prev_session_id(),
                prev_hello_ignored: false,
            })
            .collect();
        if previous_sessions.len() > MAX_PREVIOUS_SESSIONS {
            let excess = previous_sessions.len() - MAX_PREVIOUS_SESSIONS;
            previous_sessions.drain(..excess);
        }
        let candidate_sessions = self.build_candidate_sessions_from_specs(peer, candidate_specs);
        let peer_hex = peer.fingerprint.to_hex();
        {
            let Ok(mut state) = self.peer.state.lock() else {
                return;
            };
            state.bump_session_revision(&peer_hex);
            let existing_keys: Vec<String> = state
                .sessions
                .keys()
                .filter(|k| k.eq_ignore_ascii_case(&peer_hex))
                .cloned()
                .collect();
            let mut next_epoch = session_epoch;
            let mut pending_reseal = Vec::new();
            for snap in persisted_pending_reseal {
                push_unique_reseal_snapshot(&mut pending_reseal, snap.clone());
            }
            let mut purge_revoked = false;
            for old_key in existing_keys {
                if let Some(old) = state.sessions.remove(&old_key) {
                    next_epoch = next_epoch.max(old.session_epoch.saturating_add(1));
                    if old.state == SessionState::Revoked {
                        purge_revoked = true;
                    } else if old.state == SessionState::Established && old.project_id == project_id
                    {
                        for snap in old.pending_outbox_reseal_snapshots {
                            push_unique_reseal_snapshot(&mut pending_reseal, snap);
                        }
                        if let Some(ref s) = old.session {
                            push_unique_reseal_snapshot(&mut pending_reseal, s.snapshot());
                        }
                        if let Some(ref rb) = old.probe_rollback {
                            push_unique_reseal_snapshot(&mut pending_reseal, rb.snapshot.clone());
                        }
                        for prev in &old.previous_sessions {
                            push_unique_reseal_snapshot(
                                &mut pending_reseal,
                                prev.session.snapshot(),
                            );
                        }
                    }
                    if old.pending_outbox_purge_revoked {
                        purge_revoked = true;
                    }
                }
            }
            state.sessions.insert(
                peer_hex,
                PeerSession {
                    identity: peer.clone(),
                    role: role.to_owned(),
                    project_id: project_id.to_owned(),
                    session: Some(session),
                    previous_sessions,
                    candidate_sessions,
                    session_epoch: next_epoch,
                    unconfirmed_candidate_spec,
                    probe_rollback,
                    rotated_by_reply,
                    pending_outbox_reseal_snapshots: pending_reseal,
                    pending_outbox_purge_revoked: purge_revoked,
                    state: SessionState::Established,
                },
            );
        }
        self.notify_relay_projects();
    }

    pub(crate) async fn update_established_peer_metadata(
        &self,
        peer: &PublicIdentity,
        project_id: &str,
        role: &str,
    ) -> bool {
        let peer_fp = peer.fingerprint.to_hex();
        let _access = self.peer_mutation_access_async(&peer_fp).await;
        self.update_established_peer_metadata_unlocked(peer, project_id, role)
    }

    fn update_established_peer_metadata_unlocked(
        &self,
        peer: &PublicIdentity,
        project_id: &str,
        role: &str,
    ) -> bool {
        let peer_hex = peer.fingerprint.to_hex();
        let updated = {
            let Ok(mut state) = self.peer.state.lock() else {
                return false;
            };
            state.bump_session_revision(&peer_hex);
            if let Some(existing) = state.find_session_mut(&peer_hex) {
                if existing.state == SessionState::Established
                    && existing.project_id == project_id
                    && existing.session.is_some()
                {
                    existing.identity = peer.clone();
                    existing.role = role.to_owned();
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if updated {
            self.notify_relay_projects();
        }
        updated
    }

    /// Immediately evict a revoked or self-left peer session from memory without
    /// acquiring `auth_membership_lock` or `inbound_peer_lock`.
    ///
    /// Safe to call from `handle_inbound_frame` (which already holds
    /// `inbound_peer_lock(author_fp)`): acquires only the synchronous leaf mutex
    /// `self.peer.state`, preventing both self-deadlock on self-`Leave` and
    /// AB-BA inversion against `restore_persisted_sessions` (which locks
    /// `inbound_peer_lock` in `BTreeMap` order under `auth_membership_lock`).
    pub(crate) fn evict_revoked_peer_session_reentrant(&self, peer_fp: &str) -> bool {
        let fp_trimmed = peer_fp.trim();
        if fp_trimmed.is_empty() {
            return false;
        }
        let fp_canon = fp_trimmed.to_ascii_lowercase();
        let evicted = if let Ok(mut state) = self.peer.state.lock() {
            state.bump_session_revision(&fp_canon);
            let mut found = false;
            for (k, session) in &mut state.sessions {
                if k.eq_ignore_ascii_case(fp_trimmed) {
                    session.state = SessionState::Revoked;
                    session.session = None;
                    session.previous_sessions.clear();
                    session.candidate_sessions.clear();
                    session.unconfirmed_candidate_spec = None;
                    session.probe_rollback = None;
                    session.rotated_by_reply = false;
                    session.pending_outbox_reseal_snapshots.clear();
                    session.pending_outbox_purge_revoked = false;
                    session.session_epoch = session.session_epoch.saturating_add(1);
                    found = true;
                }
            }
            let pending_keys: Vec<(String, String)> = state
                .pending_hello
                .keys()
                .filter(|(fp, _)| fp.eq_ignore_ascii_case(fp_trimmed))
                .cloned()
                .collect();
            let mut removed_waiters = Vec::new();
            for pk in pending_keys {
                if let Some(removed) = state.pending_hello.remove(&pk) {
                    removed_waiters.push(removed.waiter_id);
                }
            }
            for wid in removed_waiters {
                state.hello_waiters.remove(&wid);
            }
            found
        } else {
            false
        };
        if evicted {
            self.notify_relay_projects();
        }
        evicted
    }

    /// Rotate an established session to `new_session`, retaining the outgoing
    /// session inside `previous_sessions` (capped to `MAX_PREVIOUS_SESSIONS`)
    /// for in-flight fallback decryption during key transition.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::PeerRevoked`] if the peer was revoked before rotation,
    /// or [`ErrorCode::NotPaired`] if the peer state lock is poisoned.
    pub async fn rotate_session_with_fallback(
        &self,
        peer: &PublicIdentity,
        project_id: &str,
        role: &str,
        new_session: Session,
        now_ms: i64,
    ) -> Result<(), ErrorCode> {
        let peer_fp = peer.fingerprint.to_hex();
        let _access = self.peer_mutation_access_async(&peer_fp).await;
        self.rotate_session_with_fallback_unlocked(peer, project_id, role, new_session, now_ms)
    }

    fn rotate_session_with_fallback_unlocked(
        &self,
        peer: &PublicIdentity,
        project_id: &str,
        role: &str,
        new_session: Session,
        now_ms: i64,
    ) -> Result<(), ErrorCode> {
        let peer_hex = peer.fingerprint.to_hex();
        {
            let Ok(mut state) = self.peer.state.lock() else {
                return Err(ErrorCode::NotPaired);
            };
            state.bump_session_revision(&peer_hex);
            let existing_keys: Vec<String> = state
                .sessions
                .keys()
                .filter(|k| k.eq_ignore_ascii_case(&peer_hex))
                .cloned()
                .collect();
            let mut previous_sessions = Vec::new();
            let mut next_epoch = 1u64;
            let mut pending_reseal = Vec::new();
            let mut purge_revoked = false;
            for old_key in existing_keys {
                if let Some(mut old) = state.sessions.remove(&old_key) {
                    if old.state == SessionState::Revoked {
                        state.sessions.insert(old_key, old);
                        return Err(ErrorCode::PeerRevoked);
                    }
                    next_epoch = next_epoch.max(old.session_epoch.saturating_add(1));
                    for snap in std::mem::take(&mut old.pending_outbox_reseal_snapshots) {
                        push_unique_reseal_snapshot(&mut pending_reseal, snap);
                    }
                    purge_revoked |= old.pending_outbox_purge_revoked;
                    if old.state == SessionState::Established && old.project_id == project_id {
                        let was_unconfirmed = old.is_unconfirmed_candidate();
                        let mut retained: Vec<PreviousSession> = old
                            .previous_sessions
                            .into_iter()
                            .filter(|prev| prev.grace_until_ms.is_none_or(|until| until > now_ms))
                            .collect();
                        if !was_unconfirmed {
                            if let Some(outgoing) = old.session.take() {
                                retained.push(PreviousSession {
                                    session: outgoing,
                                    grace_until_ms: None,
                                    prev_id: self.alloc_prev_session_id(),
                                    prev_hello_ignored: false,
                                });
                            }
                        }
                        if retained.len() > MAX_PREVIOUS_SESSIONS {
                            let excess = retained.len() - MAX_PREVIOUS_SESSIONS;
                            retained.drain(..excess);
                        }
                        previous_sessions = retained;
                    }
                }
            }
            state.sessions.insert(
                peer_hex,
                PeerSession {
                    identity: peer.clone(),
                    role: role.to_owned(),
                    project_id: project_id.to_owned(),
                    session: Some(new_session),
                    previous_sessions,
                    candidate_sessions: Vec::new(),
                    session_epoch: next_epoch,
                    unconfirmed_candidate_spec: None,
                    probe_rollback: None,
                    rotated_by_reply: false,
                    pending_outbox_reseal_snapshots: pending_reseal,
                    pending_outbox_purge_revoked: purge_revoked,
                    state: SessionState::Established,
                },
            );
        }
        self.notify_relay_projects();
        Ok(())
    }

    /// Persist a peer's [`SessionSnapshot`] and pinned metadata into `local_device`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::HashMismatch`] if serialization or SQLite write fails.
    pub async fn save_peer_session(&self, peer_fp: &str) -> Result<(), ErrorCode> {
        fn is_false_flag(v: &bool) -> bool {
            !*v
        }
        #[derive(serde::Serialize)]
        struct Persisted<'a> {
            identity: &'a PublicIdentity,
            role: &'a str,
            project_id: &'a str,
            revoked: bool,
            snapshot: Option<SessionSnapshot>,
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            previous_snapshots: Vec<PersistedPreviousSnapshot>,
            #[serde(default)]
            session_epoch: u64,
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            candidate_specs: Vec<PersistedCandidateSpec>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            unconfirmed_candidate_spec: Option<&'a PersistedCandidateSpec>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            probe_rollback: Option<&'a PersistedProbeRollback>,
            #[serde(default, skip_serializing_if = "is_false_flag")]
            rotated_by_reply: bool,
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pending_reseal_snapshots: Vec<SessionSnapshot>,
        }
        let _save_guard = self.peer.session_save_lock.lock().await;
        let now = peerpact_store::now_ms();
        let (save_key, payload) = {
            let Ok(state) = self.peer.state.lock() else {
                return Err(ErrorCode::NotPaired);
            };
            let Some((matched_key, peer_session)) = state.find_session_entry(peer_fp) else {
                return Ok(());
            };
            let is_revoked = peer_session.state == SessionState::Revoked;
            let previous_snapshots = if is_revoked {
                Vec::new()
            } else {
                peer_session
                    .previous_sessions
                    .iter()
                    .filter(|prev| prev.grace_until_ms.is_none_or(|until| until > now))
                    .map(|prev| PersistedPreviousSnapshot {
                        snapshot: prev.session.snapshot(),
                        grace_until_ms: prev.grace_until_ms,
                    })
                    .collect()
            };
            let candidate_specs = if is_revoked {
                Vec::new()
            } else {
                peer_session
                    .candidate_sessions
                    .iter()
                    .take(crate::manual_auth::MAX_EXPORT_SALTS)
                    .map(|c| {
                        let mut spec = c.spec.clone();
                        spec.send_counter = c.session.sent();
                        spec
                    })
                    .collect()
            };
            let entry = Persisted {
                identity: &peer_session.identity,
                role: &peer_session.role,
                project_id: &peer_session.project_id,
                revoked: is_revoked,
                snapshot: peer_session.session.as_ref().map(Session::snapshot),
                previous_snapshots,
                session_epoch: peer_session.session_epoch,
                candidate_specs,
                unconfirmed_candidate_spec: if is_revoked {
                    None
                } else {
                    peer_session.unconfirmed_candidate_spec.as_ref()
                },
                probe_rollback: if is_revoked {
                    None
                } else {
                    peer_session.probe_rollback.as_ref()
                },
                rotated_by_reply: if is_revoked {
                    false
                } else {
                    peer_session.rotated_by_reply
                },
                pending_reseal_snapshots: if is_revoked {
                    Vec::new()
                } else {
                    peer_session.pending_outbox_reseal_snapshots.clone()
                },
            };
            let encoded = serde_json::to_string(&entry).map_err(|_| ErrorCode::HashMismatch)?;
            (matched_key.to_owned(), encoded)
        };
        self.store
            .set_local(&format!("session.{save_key}"), &payload)
            .await
            .map_err(|_| ErrorCode::HashMismatch)
    }

    /// Restore all persisted [`SessionSnapshot`] entries from `local_device`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::HashMismatch`] if querying `local_device` fails.
    pub async fn restore_persisted_sessions(&self) -> Result<usize, ErrorCode> {
        self.restore_persisted_sessions_impl(None).await
    }

    pub(crate) async fn restore_persisted_sessions_at(
        &self,
        now_ms: i64,
    ) -> Result<usize, ErrorCode> {
        self.restore_persisted_sessions_impl(Some(now_ms)).await
    }

    async fn restore_persisted_sessions_impl(
        &self,
        now_ms_override: Option<i64>,
    ) -> Result<usize, ErrorCode> {
        use sqlx::Row;
        let _membership_guard = self.auth_membership_lock.lock().await;
        #[derive(serde::Deserialize)]
        struct Persisted {
            identity: PublicIdentity,
            role: String,
            project_id: String,
            #[serde(default)]
            revoked: bool,
            snapshot: Option<SessionSnapshot>,
            #[serde(default)]
            previous_snapshots: Vec<PersistedPreviousSnapshot>,
            #[serde(default)]
            session_epoch: u64,
            #[serde(default)]
            candidate_specs: Vec<PersistedCandidateSpec>,
            #[serde(default)]
            unconfirmed_candidate_spec: Option<PersistedCandidateSpec>,
            #[serde(default)]
            probe_rollback: Option<PersistedProbeRollback>,
            #[serde(default)]
            rotated_by_reply: bool,
            #[serde(default)]
            pending_reseal_snapshots: Vec<SessionSnapshot>,
        }
        let rows = sqlx::query("SELECT k, v FROM local_device WHERE k LIKE 'session.%'")
            .fetch_all(self.store.pool())
            .await
            .map_err(|_| ErrorCode::HashMismatch)?;
        type MembershipRowMap = HashMap<String, Vec<(String, String, Vec<u8>, String)>>;
        let membership_rows: Vec<(String, String, String, Vec<u8>, String)> = sqlx::query_as(
            "SELECT LOWER(fingerprint), project_id, role, pubkey, trust_state FROM peers",
        )
        .fetch_all(self.store.pool())
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;
        let mut memberships: MembershipRowMap = HashMap::new();
        for (fp, project, role, pubkey, trust) in membership_rows {
            memberships
                .entry(fp)
                .or_default()
                .push((project, role, pubkey, trust));
        }
        let card_history: HashSet<String> = sqlx::query_scalar::<_, String>(
            "SELECT LOWER(substr(k,-8)) FROM local_device
             WHERE k LIKE 'bound_pair.v2.%' OR k LIKE 'auth_peer_pub.%'",
        )
        .fetch_all(self.store.pool())
        .await
        .map_err(|_| ErrorCode::HashMismatch)?
        .into_iter()
        .collect();
        // A historical case alias is acceptable only if every value agrees.
        let mut snapshot_values: BTreeMap<String, HashSet<String>> = BTreeMap::new();
        for row in rows {
            let key: String = row.try_get("k").map_err(|_| ErrorCode::HashMismatch)?;
            let value: String = row.try_get("v").map_err(|_| ErrorCode::HashMismatch)?;
            if let Some(fp) = key.strip_prefix("session.") {
                snapshot_values
                    .entry(fp.to_ascii_lowercase())
                    .or_default()
                    .insert(value);
            }
        }
        let now = now_ms_override.unwrap_or_else(peerpact_store::now_ms);
        let mut parsed_entries: Vec<(String, Result<Persisted, ()>)> =
            Vec::with_capacity(snapshot_values.len());
        let mut timed_membership_checks: HashMap<String, Result<(), ErrorCode>> = HashMap::new();
        for (fp_low, values) in snapshot_values {
            if values.len() != 1 {
                parsed_entries.push((fp_low, Err(())));
                continue;
            }
            let Some(raw) = values.into_iter().next() else {
                continue;
            };
            let Ok(parsed) = serde_json::from_str::<Persisted>(&raw) else {
                parsed_entries.push((fp_low, Err(())));
                continue;
            };
            let check = match now_ms_override {
                Some(ts) => {
                    crate::roster::enforce_identity_membership_at(
                        &self.store,
                        &parsed.project_id,
                        &parsed.identity,
                        ts,
                    )
                    .await
                }
                None => {
                    crate::roster::enforce_identity_membership(
                        &self.store,
                        &parsed.project_id,
                        &parsed.identity,
                    )
                    .await
                }
            };
            timed_membership_checks.insert(fp_low.clone(), check);
            parsed_entries.push((fp_low, Ok(parsed)));
        }
        let mut restored = 0usize;
        let mut _restore_guards = Vec::with_capacity(parsed_entries.len());
        for (key, _) in &parsed_entries {
            _restore_guards.push(self.inbound_peer_lock(key).lock_owned().await);
        }
        {
            let Ok(mut state) = self.peer.state.lock() else {
                return Err(ErrorCode::NotPaired);
            };
            for (fp_low, entry) in parsed_entries {
                let Ok(parsed) = entry else {
                    // Conflicting historical case aliases cannot safely choose
                    // the newest session. Leave the SQLite state for inspection.
                    state
                        .sessions
                        .retain(|key, _| !key.eq_ignore_ascii_case(&fp_low));
                    state.bump_session_revision(&fp_low);
                    continue;
                };
                let role_check = verified_peer_signing_key(&parsed.identity).and_then(|key| {
                    if parsed.identity.fingerprint.to_hex() != fp_low {
                        return Err(ErrorCode::ConsentRequired);
                    }
                    let rows = memberships
                        .get(&fp_low)
                        .map(Vec::as_slice)
                        .unwrap_or_default();
                    if rows.is_empty() && card_history.contains(&fp_low) {
                        return Err(ErrorCode::NotPaired);
                    }
                    role_for_single_scope(rows, &parsed.project_id, &key)
                });
                let membership_ok = timed_membership_checks
                    .get(&fp_low)
                    .is_none_or(Result::is_ok);
                // Preserve the historical trust state for zero-row low-level
                // sessions, but fail closed for any inconsistent actual membership.
                let is_revoked = parsed.revoked || role_check.is_err() || !membership_ok;
                let restored_role = role_check
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| parsed.role.clone());
                let session_state = if is_revoked {
                    SessionState::Revoked
                } else if parsed.snapshot.is_some() {
                    SessionState::Established
                } else {
                    SessionState::Unpaired
                };
                let session = if is_revoked {
                    None
                } else {
                    parsed.snapshot.as_ref().map(Session::from_snapshot)
                };
                let previous_sessions = if is_revoked {
                    Vec::new()
                } else {
                    let mut prevs: Vec<PreviousSession> = parsed
                        .previous_snapshots
                        .into_iter()
                        .filter(|p| p.grace_until_ms.is_none_or(|until| until > now))
                        .map(|p| PreviousSession {
                            session: Session::from_snapshot(&p.snapshot),
                            grace_until_ms: p.grace_until_ms,
                            prev_id: self.alloc_prev_session_id(),
                            prev_hello_ignored: false,
                        })
                        .collect();
                    if prevs.len() > MAX_PREVIOUS_SESSIONS {
                        let excess = prevs.len() - MAX_PREVIOUS_SESSIONS;
                        prevs.drain(..excess);
                    }
                    prevs
                };
                let candidate_sessions = if is_revoked {
                    Vec::new()
                } else {
                    self.build_candidate_sessions_from_specs(
                        &parsed.identity,
                        &parsed.candidate_specs,
                    )
                };
                let mut restored_reseal_snaps = Vec::new();
                if !is_revoked {
                    for rsnap in parsed.pending_reseal_snapshots {
                        push_unique_reseal_snapshot(&mut restored_reseal_snaps, rsnap);
                    }
                }
                state.bump_session_revision(&fp_low);
                state.sessions.insert(
                    fp_low,
                    PeerSession {
                        identity: parsed.identity,
                        role: restored_role,
                        project_id: parsed.project_id,
                        session,
                        previous_sessions,
                        candidate_sessions,
                        session_epoch: parsed.session_epoch,
                        unconfirmed_candidate_spec: if is_revoked {
                            None
                        } else {
                            parsed.unconfirmed_candidate_spec
                        },
                        probe_rollback: if is_revoked {
                            None
                        } else {
                            parsed.probe_rollback
                        },
                        rotated_by_reply: if is_revoked {
                            false
                        } else {
                            parsed.rotated_by_reply
                        },
                        pending_outbox_reseal_snapshots: restored_reseal_snaps,
                        pending_outbox_purge_revoked: false,
                        state: session_state,
                    },
                );
                if session_state == SessionState::Established {
                    restored = restored.saturating_add(1);
                }
            }
        }
        if let Ok(failed_fps) = sqlx::query_scalar::<_, String>(
            "SELECT DISTINCT LOWER(peer_fp) FROM outbox
             WHERE acked_at IS NULL AND attempts > 0 AND peer_fp IS NOT NULL",
        )
        .fetch_all(self.store.pool())
        .await
        {
            if let Ok(mut failed) = self.peer.delivery_failed_peers.lock() {
                for fp in failed_fps {
                    let trimmed = fp.trim();
                    if !trimmed.is_empty() {
                        failed.insert(trimmed.to_owned());
                    }
                }
            }
        }
        self.notify_relay_projects();
        Ok(restored)
    }

    pub(crate) async fn load_persisted_session_snapshots_for_reconcile(
        &self,
        peer_fp: &str,
        project_id: &str,
    ) -> (Vec<SessionSnapshot>, bool) {
        #[derive(serde::Deserialize)]
        struct PersistedMin {
            #[serde(default)]
            project_id: String,
            #[serde(default)]
            revoked: bool,
            snapshot: Option<SessionSnapshot>,
            #[serde(default)]
            previous_snapshots: Vec<PersistedPreviousSnapshot>,
            #[serde(default)]
            probe_rollback: Option<PersistedProbeRollback>,
            #[serde(default)]
            pending_reseal_snapshots: Vec<SessionSnapshot>,
        }
        if self
            .peer
            .state
            .lock()
            .ok()
            .is_some_and(|st| st.find_session(peer_fp).is_some())
        {
            return (Vec::new(), false);
        }
        let canon = Fingerprint::parse(peer_fp.trim())
            .map_or_else(|_| peer_fp.trim().to_ascii_lowercase(), |f| f.to_hex());
        let Some(raw) = self
            .store
            .get_local(&format!("session.{canon}"))
            .await
            .ok()
            .flatten()
        else {
            return (Vec::new(), false);
        };
        let Ok(parsed) = serde_json::from_str::<PersistedMin>(&raw) else {
            return (Vec::new(), false);
        };
        if parsed.revoked {
            return (Vec::new(), true);
        }
        if parsed.project_id != project_id {
            return (Vec::new(), false);
        }
        let mut snaps = Vec::new();
        for rsnap in parsed.pending_reseal_snapshots {
            push_unique_reseal_snapshot(&mut snaps, rsnap);
        }
        if let Some(s) = parsed.snapshot {
            push_unique_reseal_snapshot(&mut snaps, s);
        }
        if let Some(rb) = parsed.probe_rollback {
            push_unique_reseal_snapshot(&mut snaps, rb.snapshot);
        }
        for prev in parsed.previous_snapshots {
            push_unique_reseal_snapshot(&mut snaps, prev.snapshot);
        }
        (snaps, false)
    }

    pub(crate) async fn tentative_unconfirmed_own_salts_for_project(
        &self,
        project_id: &str,
        excluding_peer_fp: &str,
    ) -> HashSet<String> {
        use sqlx::Row;
        #[derive(serde::Deserialize)]
        struct PersistedSalts {
            #[serde(default)]
            revoked: bool,
            #[serde(default)]
            candidate_specs: Vec<PersistedCandidateSpec>,
            #[serde(default)]
            unconfirmed_candidate_spec: Option<PersistedCandidateSpec>,
        }
        let mut out = HashSet::new();
        let mut seen_peers = HashSet::new();
        if let Ok(state) = self.peer.state.lock() {
            for (fp, s) in &state.sessions {
                seen_peers.insert(fp.to_ascii_lowercase());
                if fp.eq_ignore_ascii_case(excluding_peer_fp) || s.state == SessionState::Revoked {
                    continue;
                }
                for cand in &s.candidate_sessions {
                    if cand.spec.project_id == project_id {
                        if let Some(ref own) = cand.spec.unconfirm_prior_own_salt {
                            out.insert(own.clone());
                        }
                    }
                }
                if let Some(ref unconf) = s.unconfirmed_candidate_spec {
                    if unconf.project_id == project_id {
                        if let Some(ref own) = unconf.unconfirm_prior_own_salt {
                            out.insert(own.clone());
                        }
                    }
                }
            }
        }
        if let Ok(rows) = sqlx::query("SELECT k, v FROM local_device WHERE k LIKE 'session.%'")
            .fetch_all(self.store.pool())
            .await
        {
            for row in rows {
                let Ok(k) = row.try_get::<String, _>("k") else {
                    continue;
                };
                let Some(fp) = k.strip_prefix("session.") else {
                    continue;
                };
                if fp.eq_ignore_ascii_case(excluding_peer_fp)
                    || seen_peers.contains(&fp.to_ascii_lowercase())
                {
                    continue;
                }
                let Ok(v) = row.try_get::<String, _>("v") else {
                    continue;
                };
                let Ok(parsed) = serde_json::from_str::<PersistedSalts>(&v) else {
                    continue;
                };
                if parsed.revoked {
                    continue;
                }
                for spec in &parsed.candidate_specs {
                    if spec.project_id == project_id {
                        if let Some(ref own) = spec.unconfirm_prior_own_salt {
                            out.insert(own.clone());
                        }
                    }
                }
                if let Some(ref unconf) = parsed.unconfirmed_candidate_spec {
                    if unconf.project_id == project_id {
                        if let Some(ref own) = unconf.unconfirm_prior_own_salt {
                            out.insert(own.clone());
                        }
                    }
                }
            }
        }
        out
    }

    pub(crate) async fn peers_with_tentative_own_salt(
        &self,
        project_id: &str,
        own_salt_hex: &str,
    ) -> Vec<String> {
        use sqlx::Row;
        #[derive(serde::Deserialize)]
        struct PersistedSalts {
            #[serde(default)]
            revoked: bool,
            #[serde(default)]
            candidate_specs: Vec<PersistedCandidateSpec>,
            #[serde(default)]
            unconfirmed_candidate_spec: Option<PersistedCandidateSpec>,
        }
        let mut out = Vec::new();
        let mut seen_peers = HashSet::new();
        if let Ok(state) = self.peer.state.lock() {
            for (fp, s) in &state.sessions {
                let fp_low = fp.to_ascii_lowercase();
                seen_peers.insert(fp_low.clone());
                if s.state == SessionState::Revoked {
                    continue;
                }
                let has_tentative = s.candidate_sessions.iter().any(|c| {
                    c.spec.project_id == project_id
                        && c.spec.unconfirm_prior_own_salt.as_deref() == Some(own_salt_hex)
                }) || s.unconfirmed_candidate_spec.as_ref().is_some_and(|u| {
                    u.project_id == project_id
                        && u.unconfirm_prior_own_salt.as_deref() == Some(own_salt_hex)
                });
                if has_tentative {
                    out.push(fp_low);
                }
            }
        }
        if let Ok(rows) = sqlx::query("SELECT k, v FROM local_device WHERE k LIKE 'session.%'")
            .fetch_all(self.store.pool())
            .await
        {
            for row in rows {
                let Ok(k) = row.try_get::<String, _>("k") else {
                    continue;
                };
                let Some(fp) = k.strip_prefix("session.") else {
                    continue;
                };
                let fp_low = fp.to_ascii_lowercase();
                if !seen_peers.insert(fp_low.clone()) {
                    continue;
                }
                let Ok(v) = row.try_get::<String, _>("v") else {
                    continue;
                };
                let Ok(parsed) = serde_json::from_str::<PersistedSalts>(&v) else {
                    continue;
                };
                if parsed.revoked {
                    continue;
                }
                let has_tentative =
                    parsed.candidate_specs.iter().any(|spec| {
                        spec.project_id == project_id
                            && spec.unconfirm_prior_own_salt.as_deref() == Some(own_salt_hex)
                    }) || parsed.unconfirmed_candidate_spec.as_ref().is_some_and(|u| {
                        u.project_id == project_id
                            && u.unconfirm_prior_own_salt.as_deref() == Some(own_salt_hex)
                    });
                if has_tentative {
                    out.push(fp_low);
                }
            }
        }
        out
    }

    async fn is_outbox_revoked_rejected(&self, msg_id: &str) -> bool {
        if self
            .peer
            .outbox_last_error
            .lock()
            .ok()
            .is_some_and(|errs| errs.get(msg_id) == Some(&ErrorCode::PeerRevoked))
        {
            return true;
        }
        self.store
            .get_local(&format!("{KEY_OUTBOX_REVOKED_PREFIX}{msg_id}"))
            .await
            .ok()
            .flatten()
            .is_some()
    }

    async fn delete_outbox_revoked_marker(&self, msg_id: &str) {
        let key = format!("{KEY_OUTBOX_REVOKED_PREFIX}{msg_id}");
        let _del = sqlx::query("DELETE FROM local_device WHERE k = ?")
            .bind(key)
            .execute(self.store.pool())
            .await;
    }

    async fn purge_revoked_outbox_rows_locked(
        &self,
        _enqueue_guard: &tokio::sync::MutexGuard<'_, ()>,
        project_id: &str,
        peer_canon: &str,
    ) -> bool {
        let Ok(rows) = sqlx::query_scalar::<_, String>(
            "SELECT msg_id FROM outbox
             WHERE acked_at IS NULL AND project_id = ? AND LOWER(peer_fp) = LOWER(?)",
        )
        .bind(project_id)
        .bind(peer_canon)
        .fetch_all(self.store.pool())
        .await
        else {
            return false;
        };
        let mut purged = false;
        for msg_id in rows {
            if !self.is_outbox_revoked_rejected(&msg_id).await {
                continue;
            }
            let deleted = sqlx::query("DELETE FROM outbox WHERE msg_id = ? AND acked_at IS NULL")
                .bind(&msg_id)
                .execute(self.store.pool())
                .await
                .map(|r| r.rows_affected() > 0)
                .unwrap_or(false);
            self.delete_outbox_revoked_marker(&msg_id).await;
            if let Ok(mut meta) = self.peer.outbox_meta.lock() {
                meta.remove(&msg_id);
            }
            if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
                errs.remove(&msg_id);
            }
            if let Ok(mut sup) = self.peer.superseded_outbox_msgs.lock() {
                sup.remove(&msg_id);
            }
            if let Ok(mut attempts) = self.peer.hello_relay_attempts.lock() {
                attempts.remove(&msg_id);
            }
            if deleted {
                purged = true;
            }
        }
        purged
    }

    fn retain_recovery_snapshots_on_peer(
        &self,
        peer_canon: &str,
        recovery_snapshots: &[SessionSnapshot],
        exclude_current: Option<&SessionSnapshot>,
    ) {
        if recovery_snapshots.is_empty() {
            return;
        }
        if let Ok(mut state) = self.peer.state.lock() {
            if let Some(s) = state.find_session_mut(peer_canon) {
                if s.state != SessionState::Revoked {
                    for snap in recovery_snapshots {
                        if exclude_current.is_some_and(|cur| same_session_keys(cur, snap)) {
                            continue;
                        }
                        push_unique_reseal_snapshot(
                            &mut s.pending_outbox_reseal_snapshots,
                            snap.clone(),
                        );
                    }
                }
            }
        }
    }

    async fn flush_remaining_reseal_snapshots_locked(
        &self,
        enqueue_guard: &tokio::sync::MutexGuard<'_, ()>,
        project_id: &str,
        peer_canon: &str,
    ) -> ResealOutcome {
        let (snaps_opt, should_purge) = {
            let Ok(mut state) = self.peer.state.lock() else {
                return ResealOutcome::default();
            };
            let Some(s) = state.find_session_mut(peer_canon) else {
                return ResealOutcome::default();
            };
            if s.state != SessionState::Established
                || s.project_id != project_id
                || s.is_unconfirmed_candidate()
            {
                return ResealOutcome::default();
            }
            let purge = s.pending_outbox_purge_revoked;
            s.pending_outbox_purge_revoked = false;
            if s.pending_outbox_reseal_snapshots.is_empty() {
                (None, purge)
            } else {
                let mut v = std::mem::take(&mut s.pending_outbox_reseal_snapshots);
                if let Some(ref rb) = s.probe_rollback {
                    push_unique_reseal_snapshot(&mut v, rb.snapshot.clone());
                }
                for prev in &s.previous_sessions {
                    push_unique_reseal_snapshot(&mut v, prev.session.snapshot());
                }
                (Some(v), purge)
            }
        };
        if should_purge {
            let _purged = self
                .purge_revoked_outbox_rows_locked(enqueue_guard, project_id, peer_canon)
                .await;
        }
        if let Some(snaps) = snaps_opt {
            self.reseal_pending_non_hello_outbox_locked(
                enqueue_guard,
                project_id,
                peer_canon,
                &snaps,
                None,
                false,
            )
            .await
        } else {
            ResealOutcome::default()
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn atomic_reseal_outbox_row_locked(
        &self,
        _enqueue_guard: &tokio::sync::MutexGuard<'_, ()>,
        project_id: &str,
        peer_canon: &str,
        msg_id: &str,
        body: &PeerFrame,
        expected_epoch: u64,
        reinsert_at_tail: bool,
    ) -> AtomicResealOutcome {
        let Ok(recipient) = Fingerprint::parse(peer_canon) else {
            return AtomicResealOutcome::Unchanged;
        };
        // 1. Seal on a snapshot clone without mutating live PeerSession.send_counter before SQLite commits.
        let before_snap = {
            let Ok(state) = self.peer.state.lock() else {
                return AtomicResealOutcome::TransientError;
            };
            let Some(session) = state.find_session(peer_canon) else {
                return AtomicResealOutcome::Unchanged;
            };
            if session.session_epoch != expected_epoch {
                return AtomicResealOutcome::EpochShiftedBeforeSeal;
            }
            if session.state != SessionState::Established
                || session.project_id != project_id
                || session.is_unconfirmed_candidate()
            {
                return AtomicResealOutcome::Unchanged;
            }
            let Some(ref cipher) = session.session else {
                return AtomicResealOutcome::Unchanged;
            };
            cipher.snapshot()
        };
        let mut probe_cipher = Session::from_snapshot(&before_snap);
        let seq = self.peer.frame_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let now = peerpact_store::now_ms();
        let Ok(new_sealed) = seal_frame(
            &mut probe_cipher,
            &self.identity,
            &recipient,
            project_id,
            seq,
            now,
            body,
        ) else {
            return AtomicResealOutcome::TransientError;
        };
        let Ok(new_bytes) = serde_json::to_vec(&new_sealed) else {
            return AtomicResealOutcome::TransientError;
        };
        let after_snap = probe_cipher.snapshot();

        // 2. Commit to SQLite atomically (zero sync MutexGuard held across .await;
        //    tx strictly scoped to &mut *tx so max_connections(1) never deadlocks).
        enum SqlResealStatus {
            Committed,
            MissingOrAcked,
            SqlError,
        }
        let sql_status = if reinsert_at_tail {
            match self.store.pool().begin().await {
                Ok(mut tx) => {
                    let orig_created_at: Result<Option<i64>, sqlx::Error> = sqlx::query_scalar(
                        "SELECT created_at FROM outbox WHERE msg_id = ? AND acked_at IS NULL LIMIT 1",
                    )
                    .bind(msg_id)
                    .fetch_optional(&mut *tx)
                    .await;
                    match orig_created_at {
                        Ok(Some(created_at)) => {
                            match sqlx::query(
                                "DELETE FROM outbox WHERE msg_id = ? AND acked_at IS NULL",
                            )
                            .bind(msg_id)
                            .execute(&mut *tx)
                            .await
                            {
                                Ok(del) if del.rows_affected() > 0 => {
                                    let ins_res = sqlx::query(
                                        "INSERT INTO outbox
                                           (msg_id, project_id, peer_fp, frame_blob, attempts, next_attempt_at, acked_at, created_at)
                                         VALUES (?, ?, ?, ?, 0, ?, NULL, ?)",
                                    )
                                    .bind(msg_id)
                                    .bind(project_id)
                                    .bind(peer_canon)
                                    .bind(&new_bytes)
                                    .bind(now)
                                    .bind(created_at)
                                    .execute(&mut *tx)
                                    .await;
                                    if let Err(err) = ins_res {
                                        tracing::warn!(
                                            error = %err,
                                            msg_id = %msg_id,
                                            "failed to reinsert outbox row; rolling back"
                                        );
                                        let _rb = tx.rollback().await;
                                        SqlResealStatus::SqlError
                                    } else if let Err(err) = tx.commit().await {
                                        tracing::warn!(
                                            error = %err,
                                            msg_id = %msg_id,
                                            "failed to commit outbox reinsert tx"
                                        );
                                        SqlResealStatus::SqlError
                                    } else {
                                        SqlResealStatus::Committed
                                    }
                                }
                                Ok(_) => {
                                    let _rb = tx.rollback().await;
                                    SqlResealStatus::MissingOrAcked
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        error = %err,
                                        msg_id = %msg_id,
                                        "failed to delete outbox row in reinsert tx"
                                    );
                                    let _rb = tx.rollback().await;
                                    SqlResealStatus::SqlError
                                }
                            }
                        }
                        Ok(None) => {
                            let _rb = tx.rollback().await;
                            SqlResealStatus::MissingOrAcked
                        }
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                msg_id = %msg_id,
                                "failed to read outbox row in reinsert tx"
                            );
                            let _rb = tx.rollback().await;
                            SqlResealStatus::SqlError
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        msg_id = %msg_id,
                        "failed to begin outbox reinsert tx"
                    );
                    SqlResealStatus::SqlError
                }
            }
        } else {
            match sqlx::query(
                "UPDATE outbox
                 SET frame_blob = ?, attempts = 0, next_attempt_at = ?
                 WHERE msg_id = ? AND acked_at IS NULL",
            )
            .bind(&new_bytes)
            .bind(now)
            .bind(msg_id)
            .execute(self.store.pool())
            .await
            {
                Ok(res) if res.rows_affected() > 0 => SqlResealStatus::Committed,
                Ok(_) => SqlResealStatus::MissingOrAcked,
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        msg_id = %msg_id,
                        "failed to update resealed outbox row"
                    );
                    SqlResealStatus::SqlError
                }
            }
        };

        match sql_status {
            SqlResealStatus::MissingOrAcked => return AtomicResealOutcome::Unchanged,
            SqlResealStatus::SqlError => return AtomicResealOutcome::TransientError,
            SqlResealStatus::Committed => {}
        }

        // 3. Commit advanced send_counter (preserving concurrent recv_counter advances),
        //    or stash after_snap in pending_outbox_reseal_snapshots if epoch shifted mid-SQL.
        let mut same_epoch = false;
        if let Ok(mut state) = self.peer.state.lock() {
            state.bump_session_revision(peer_canon);
            if let Some(session) = state.find_session_mut(peer_canon) {
                let same_cipher = session.session_epoch == expected_epoch
                    && session.state == SessionState::Established
                    && session.session.as_ref().is_some_and(|c| {
                        let cs = c.snapshot();
                        same_session_keys(&cs, &after_snap)
                            && cs.send_counter == before_snap.send_counter
                    });
                if same_cipher {
                    if let Some(cipher) = session.session.as_mut() {
                        let mut updated_snap = cipher.snapshot();
                        updated_snap.send_counter = after_snap.send_counter;
                        *cipher = Session::from_snapshot(&updated_snap);
                        same_epoch = true;
                    }
                } else if session.state == SessionState::Established {
                    push_unique_reseal_snapshot(
                        &mut session.pending_outbox_reseal_snapshots,
                        after_snap,
                    );
                }
            }
        }
        if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
            errs.remove(msg_id);
        }
        if same_epoch {
            AtomicResealOutcome::ResealedSameEpoch
        } else {
            AtomicResealOutcome::ResealedEpochShifted
        }
    }

    async fn reseal_pending_non_hello_outbox_locked(
        &self,
        _enqueue_guard: &tokio::sync::MutexGuard<'_, ()>,
        project_id: &str,
        peer_canon: &str,
        recovery_snapshots: &[SessionSnapshot],
        keep_if_sealed_under: Option<&SessionSnapshot>,
        reinsert_at_tail: bool,
    ) -> ResealOutcome {
        use sqlx::Row;
        let in_flight_info = self
            .peer
            .in_flight_outbox_msg
            .lock()
            .ok()
            .and_then(|g| g.clone());
        let in_flight_msg_id = in_flight_info.as_ref().map(|(mid, _, _, _)| mid.clone());
        let in_flight_for_this_peer =
            in_flight_info
                .as_ref()
                .is_some_and(|(_, proj, peer_low, _)| {
                    proj == project_id && peer_low.eq_ignore_ascii_case(peer_canon)
                });
        let initial_state = self.peer.state.lock().ok().and_then(|st| {
            st.find_session(peer_canon).and_then(|s| {
                (s.state == SessionState::Established
                    && s.project_id == project_id
                    && !s.is_unconfirmed_candidate())
                .then(|| s.session.as_ref().map(|c| (c.snapshot(), s.session_epoch)))
                .flatten()
            })
        });
        let Some((initial_current_snap, initial_epoch)) = initial_state else {
            self.retain_recovery_snapshots_on_peer(peer_canon, recovery_snapshots, None);
            return ResealOutcome {
                changed: false,
                skipped_in_flight: in_flight_for_this_peer,
                reordered_tail: false,
            };
        };
        let Ok(rows) = sqlx::query(
            "SELECT msg_id, frame_blob FROM outbox
             WHERE acked_at IS NULL AND project_id = ? AND LOWER(peer_fp) = LOWER(?)
             ORDER BY rowid ASC",
        )
        .bind(project_id)
        .bind(peer_canon)
        .fetch_all(self.store.pool())
        .await
        else {
            self.retain_recovery_snapshots_on_peer(
                peer_canon,
                recovery_snapshots,
                Some(&initial_current_snap),
            );
            return ResealOutcome {
                changed: false,
                skipped_in_flight: in_flight_for_this_peer,
                reordered_tail: false,
            };
        };
        let own_pub = self.public_identity();
        let mut decoded_rows: Vec<(String, Option<SealedFrame>, bool)> =
            Vec::with_capacity(rows.len());
        for row in rows {
            let Ok(msg_id) = row.try_get::<String, _>("msg_id") else {
                continue;
            };
            let sealed_opt = row
                .try_get::<Vec<u8>, _>("frame_blob")
                .ok()
                .and_then(|blob| serde_json::from_slice::<SealedFrame>(&blob).ok());
            let is_under_current = sealed_opt.as_ref().is_some_and(|sf| {
                crate::peer::frame::recover_own_sealed_frame(&initial_current_snap, &own_pub, sf)
                    .is_some()
            });
            decoded_rows.push((msg_id, sealed_opt, is_under_current));
        }

        let mut outcome = ResealOutcome::default();
        let mut had_transient_err = false;
        let mut had_epoch_abort = false;
        for (idx, (msg_id, sealed_opt, is_sealed_under_current)) in decoded_rows.iter().enumerate()
        {
            if in_flight_msg_id.as_deref() == Some(msg_id.as_str()) {
                let is_hello = sealed_opt
                    .as_ref()
                    .is_some_and(|sf| sf.header.kind == peerpact_proto::FrameKind::Hello);
                if !is_hello && !*is_sealed_under_current {
                    outcome.skipped_in_flight = true;
                }
                continue;
            }
            let is_sup = self
                .peer
                .superseded_outbox_msgs
                .lock()
                .ok()
                .is_some_and(|mut sup| sup.remove(msg_id));
            if is_sup {
                let _del = sqlx::query("DELETE FROM outbox WHERE msg_id = ? AND acked_at IS NULL")
                    .bind(msg_id)
                    .execute(self.store.pool())
                    .await;
                self.delete_outbox_revoked_marker(msg_id).await;
                if let Ok(mut meta) = self.peer.outbox_meta.lock() {
                    meta.remove(msg_id);
                }
                if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
                    errs.remove(msg_id);
                }
                outcome.changed = true;
                continue;
            }
            if self.is_outbox_revoked_rejected(msg_id).await {
                let _del = sqlx::query("DELETE FROM outbox WHERE msg_id = ? AND acked_at IS NULL")
                    .bind(msg_id)
                    .execute(self.store.pool())
                    .await;
                self.delete_outbox_revoked_marker(msg_id).await;
                if let Ok(mut meta) = self.peer.outbox_meta.lock() {
                    meta.remove(msg_id);
                }
                if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
                    errs.remove(msg_id);
                }
                outcome.changed = true;
                continue;
            }
            let Some(ref sealed) = sealed_opt else {
                continue;
            };
            if sealed.header.kind == peerpact_proto::FrameKind::Hello {
                continue;
            }
            if *is_sealed_under_current
                || keep_if_sealed_under.is_some_and(|ks| {
                    crate::peer::frame::recover_own_sealed_frame(ks, &own_pub, sealed).is_some()
                })
            {
                continue;
            }
            let Some(body) = recovery_snapshots.iter().find_map(|snap| {
                crate::peer::frame::recover_own_sealed_frame(snap, &own_pub, sealed)
            }) else {
                continue;
            };
            let has_later_current_row = decoded_rows[idx + 1..]
                .iter()
                .any(|(_, _, under_cur)| *under_cur);
            let effective_reinsert_at_tail = reinsert_at_tail || has_later_current_row;
            match self
                .atomic_reseal_outbox_row_locked(
                    _enqueue_guard,
                    project_id,
                    peer_canon,
                    msg_id,
                    &body,
                    initial_epoch,
                    effective_reinsert_at_tail,
                )
                .await
            {
                AtomicResealOutcome::ResealedSameEpoch => {
                    outcome.changed = true;
                    if effective_reinsert_at_tail {
                        outcome.reordered_tail = true;
                    }
                }
                AtomicResealOutcome::ResealedEpochShifted => {
                    outcome.changed = true;
                    if effective_reinsert_at_tail {
                        outcome.reordered_tail = true;
                    }
                    had_epoch_abort = true;
                    break;
                }
                AtomicResealOutcome::EpochShiftedBeforeSeal => {
                    had_epoch_abort = true;
                    break;
                }
                AtomicResealOutcome::TransientError => {
                    had_transient_err = true;
                }
                AtomicResealOutcome::Unchanged => {}
            }
        }
        if outcome.skipped_in_flight || had_transient_err || had_epoch_abort {
            self.retain_recovery_snapshots_on_peer(
                peer_canon,
                recovery_snapshots,
                Some(&initial_current_snap),
            );
        }
        if outcome.changed || outcome.skipped_in_flight {
            let _saved = self.save_peer_session(peer_canon).await;
        }
        outcome
    }

    pub(crate) async fn reconcile_replaced_session_outbox_with_extra(
        &self,
        project_id: &str,
        peer_fp: &str,
        extra_snapshots: &[SessionSnapshot],
        force_purge_revoked: bool,
    ) {
        let peer_canon = Fingerprint::parse(peer_fp.trim())
            .map_or_else(|_| peer_fp.trim().to_ascii_lowercase(), |f| f.to_hex());
        let (purged, resealed) = {
            let enqueue_guard = self.peer.outbox_enqueue_lock.lock().await;
            let (mut snaps, pending_purge) = {
                let Ok(mut state) = self.peer.state.lock() else {
                    return;
                };
                let Some(s) = state.find_session_mut(&peer_canon) else {
                    return;
                };
                let prev_purge = s.pending_outbox_purge_revoked;
                s.pending_outbox_purge_revoked = false;
                (
                    std::mem::take(&mut s.pending_outbox_reseal_snapshots),
                    prev_purge,
                )
            };
            let _ = pending_purge || force_purge_revoked;
            for snap in extra_snapshots {
                push_unique_reseal_snapshot(&mut snaps, snap.clone());
            }
            let purged = self
                .purge_revoked_outbox_rows_locked(&enqueue_guard, project_id, &peer_canon)
                .await;
            let resealed = if snaps.is_empty() {
                false
            } else {
                self.reseal_pending_non_hello_outbox_locked(
                    &enqueue_guard,
                    project_id,
                    &peer_canon,
                    &snaps,
                    None,
                    false,
                )
                .await
                .changed
            };
            (purged, resealed)
        };
        if purged || resealed {
            self.clear_peer_backoff(&peer_canon).await;
        }
    }

    /// The shared direct-TCP sink registered from persisted `peer_endpoint.*` entries.
    #[must_use]
    pub fn direct_sink(&self) -> Arc<DirectTcpSink> {
        Arc::clone(&self.peer.direct_sink)
    }

    /// Persist a peer's direct TCP endpoint (`host:port`) in `local_device` and
    /// register it on the live [`DirectTcpSink`] when it is a `host:port` address.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::HashMismatch`] when writing to SQLite fails.
    pub async fn save_peer_endpoint(&self, peer_fp: &str, endpoint: &str) -> Result<(), ErrorCode> {
        self.store
            .set_local(&format!("peer_endpoint.{peer_fp}"), endpoint)
            .await
            .map_err(|_| ErrorCode::HashMismatch)?;
        if let Err(err) = self.peer.direct_sink.register_endpoint(peer_fp, endpoint) {
            tracing::debug!(peer_fp, %err, "peer endpoint is not direct host:port");
        }
        Ok(())
    }

    /// Register all persisted `peer_endpoint.*` entries from `local_device` into `sink`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::HashMismatch`] when querying `local_device` fails.
    pub async fn register_persisted_endpoints(
        &self,
        sink: &DirectTcpSink,
    ) -> Result<usize, ErrorCode> {
        let endpoints = self.list_peer_endpoints().await?;
        let mut count = 0usize;
        for (fp, endpoint) in endpoints {
            match sink.register_endpoint(&fp, &endpoint) {
                Ok(()) => count = count.saturating_add(1),
                Err(err) => {
                    tracing::debug!(peer_fp = %fp, %err, "skipping non-tcp peer endpoint");
                }
            }
        }
        Ok(count)
    }

    /// Restore the persisted `coldstart.cursor` floor into [`EventQueue`] so
    /// newly emitted events after restart keep strictly increasing sequences.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::HashMismatch`] when reading from SQLite fails.
    pub async fn restore_event_cursor(&self) -> Result<(), ErrorCode> {
        if let Some(raw) = self
            .store
            .get_local("coldstart.cursor")
            .await
            .map_err(|_| ErrorCode::HashMismatch)?
        {
            if let Ok(seq) = raw.trim().parse::<i64>() {
                self.events.advance_seq_floor(seq);
            }
        }
        Ok(())
    }

    /// Load a peer's persisted direct endpoint (`host:port`) from `local_device`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::HashMismatch`] when reading from SQLite fails.
    pub async fn load_peer_endpoint(&self, peer_fp: &str) -> Result<Option<String>, ErrorCode> {
        self.store
            .get_local(&format!("peer_endpoint.{peer_fp}"))
            .await
            .map_err(|_| ErrorCode::HashMismatch)
    }

    /// List all `(peer_fp, endpoint)` entries stored in `local_device`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::HashMismatch`] when querying `local_device` fails.
    pub async fn list_peer_endpoints(&self) -> Result<Vec<(String, String)>, ErrorCode> {
        use sqlx::Row;
        let rows = sqlx::query("SELECT k, v FROM local_device WHERE k LIKE 'peer_endpoint.%'")
            .fetch_all(self.store.pool())
            .await
            .map_err(|_| ErrorCode::HashMismatch)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let Ok(k) = row.try_get::<String, _>("k") else {
                continue;
            };
            let Ok(v) = row.try_get::<String, _>("v") else {
                continue;
            };
            if let Some(fp) = k.strip_prefix("peer_endpoint.") {
                out.push((fp.to_owned(), v));
            }
        }
        Ok(out)
    }

    /// Restore persisted pairing sessions, pending host request, and joiner
    /// response from `local_device`, pruning any expired sessions.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::HashMismatch`] when reading or updating `local_device` fails.
    pub async fn restore_persisted_pairing_state(&self) -> Result<(), ErrorCode> {
        let now = peerpact_store::now_ms();
        let raw_sessions = self
            .store
            .get_local(KEY_PAIR_HOST_SESSIONS)
            .await
            .map_err(|_| ErrorCode::HashMismatch)?;
        let parsed_sessions: Vec<PersistedHostSession> = raw_sessions
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        let original_len = parsed_sessions.len();
        let live_sessions: Vec<PersistedHostSession> = parsed_sessions
            .into_iter()
            .filter(|s| now < s.expires_at_ms && s.attempts < s.max_attempts)
            .collect();
        if live_sessions.len() != original_len {
            let encoded =
                serde_json::to_string(&live_sessions).map_err(|_| ErrorCode::HashMismatch)?;
            self.store
                .set_local(KEY_PAIR_HOST_SESSIONS, &encoded)
                .await
                .map_err(|_| ErrorCode::HashMismatch)?;
        }

        let restored_host_request: Option<PairingRequest> = self
            .store
            .get_local(KEY_PAIR_HOST_REQUEST)
            .await
            .map_err(|_| ErrorCode::HashMismatch)?
            .filter(|s| !s.trim().is_empty())
            .and_then(|s| serde_json::from_str(&s).ok());
        let restored_joiner_response: Option<PairingResponse> = self
            .store
            .get_local(KEY_PAIR_JOINER_RESPONSE)
            .await
            .map_err(|_| ErrorCode::HashMismatch)?
            .filter(|s| !s.trim().is_empty())
            .and_then(|s| serde_json::from_str(&s).ok());

        let has_live = !live_sessions.is_empty();
        {
            let Ok(mut state) = self.peer.state.lock() else {
                return Err(ErrorCode::NotPaired);
            };
            state.codes.prune(now);
            for entry in &live_sessions {
                state.codes.insert(PairingSession {
                    code: entry.code.clone(),
                    project_id: entry.project_id.clone(),
                    expires_at_ms: entry.expires_at_ms,
                    attempts: entry.attempts,
                    max_attempts: entry.max_attempts,
                    github: None,
                    peer_fp: None,
                });
                state
                    .code_roles
                    .insert(entry.code.clone(), entry.role.clone());
            }
            if let Some(ref req) = restored_host_request {
                state.host_request = Some(req.clone());
            }
            if let Some(resp) = restored_joiner_response {
                state.pairing_response = Some(resp);
            }
            // Note: when `host_request` is already present, `host_pair_answer` already
            // transmitted its ephemeral SPAKE2 share before restart/crash; re-creating
            // a fresh SPAKE2 scalar would not match the peer's transcript, so `pending`
            // stays `None` and `host_pair_complete` fails closed with `NotPaired`.
            if restored_host_request.is_none() && state.pending.is_none() {
                if let Some(last) = live_sessions.last() {
                    state.next_role = last.role.clone();
                    if let Ok(pending) = PendingPairing::restore_host(
                        &last.code,
                        &last.project_id,
                        &self.identity,
                        &Fingerprint::from_bytes([0u8; peerpact_crypto::FINGERPRINT_BYTES]),
                        last.expires_at_ms,
                        last.attempts,
                        last.max_attempts,
                    ) {
                        state.pending = Some(pending);
                    }
                }
            }
        }
        if has_live {
            self.notify_relay_projects();
        }
        Ok(())
    }

    async fn clear_local_key(&self, key: &str) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM local_device WHERE k = ?")
            .bind(key)
            .execute(self.store.pool())
            .await?;
        Ok(())
    }

    async fn persist_host_sessions(&self) -> Result<(), StoreError> {
        let now = peerpact_store::now_ms();
        let sessions: Vec<PersistedHostSession> = {
            let Ok(mut state) = self.peer.state.lock() else {
                return Ok(());
            };
            state.codes.prune(now);
            let live: Vec<PersistedHostSession> = state
                .codes
                .iter()
                .filter(|s| s.is_live(now))
                .map(|s| PersistedHostSession {
                    code: s.code.clone(),
                    project_id: s.project_id.clone(),
                    role: state
                        .code_roles
                        .get(&s.code)
                        .cloned()
                        .unwrap_or_else(|| state.next_role.clone()),
                    expires_at_ms: s.expires_at_ms,
                    attempts: s.attempts,
                    max_attempts: s.max_attempts,
                })
                .collect();
            live
        };
        if sessions.is_empty() {
            self.clear_local_key(KEY_PAIR_HOST_SESSIONS).await?;
        } else {
            let encoded = serde_json::to_string(&sessions)
                .map_err(|err| StoreError::Corrupt(err.to_string()))?;
            self.store
                .set_local(KEY_PAIR_HOST_SESSIONS, &encoded)
                .await?;
        }
        Ok(())
    }

    /// Record a peer in the `peers` table, creating the project row it references.
    ///
    /// The row is what `peerpact_peer_list` and `peerpact_pair_approve` operate on, so
    /// a pairing that does not write it would leave a peer reachable on the wire and
    /// invisible to the operator. A failure here is not fatal to the exchange (the
    /// session is already live) but it is logged, because a silent miss would make
    /// the approve command report `no pending peer` for a peer that exists.
    async fn record_peer(
        &self,
        project_id: &str,
        peer: &PublicIdentity,
        trust_state: &str,
        role: &str,
        display_name: Option<&str>,
        github_username: Option<&str>,
    ) {
        if let Err(err) = self
            .store
            .upsert_project(project_id, project_id, None)
            .await
        {
            tracing::warn!(error = %err, "could not create the project row for a peer");
            return;
        }
        // A malformed key is a peer we cannot pin; storing zero bytes keeps the row
        // consistent (`pubkey` is NOT NULL) and the fingerprint is the real index.
        let pubkey = hex::decode(&peer.signing_key).unwrap_or_default();
        let fp_hex = peer.fingerprint.to_hex();
        let effective_display_name = display_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&fp_hex);
        let clean_github = github_username.map(str::trim).filter(|s| !s.is_empty());
        let now = peerpact_store::now_ms();
        let result = sqlx::query(
            "INSERT INTO peers
               (project_id, fingerprint, display_name, github_username, os_arch, role, pubkey,
                paired_at, last_seen_at, trust_state)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(project_id, fingerprint) DO UPDATE SET
                display_name = CASE
                    WHEN excluded.display_name <> excluded.fingerprint AND trim(excluded.display_name) <> '' THEN excluded.display_name
                    ELSE peers.display_name
                END,
                github_username = COALESCE(excluded.github_username, peers.github_username),
                role = excluded.role,
                trust_state = excluded.trust_state,
                last_seen_at = excluded.last_seen_at",
        )
        .bind(project_id)
        .bind(&fp_hex)
        .bind(effective_display_name)
        .bind(clean_github)
        .bind(host_os_arch())
        .bind(role)
        .bind(pubkey)
        .bind(now)
        .bind(now)
        .bind(trust_state)
        .execute(self.store.pool())
        .await;
        if let Err(err) = result {
            tracing::warn!(error = %err, "could not record a paired peer");
        }
    }

    /// Persist one telemetry event. Returns whether it was a new row.
    ///
    /// # Errors
    ///
    /// Returns the store's error code when the insert fails, because a caller that
    /// promised the operator a persisted event must not report success.
    async fn record_telemetry(
        &self,
        project_id: &str,
        kind: &str,
        severity: &str,
        detail_json: &str,
    ) -> Result<bool, ErrorCode> {
        let event_id = format!("{}-{}-{kind}", self.device_fp, peerpact_store::now_ms());
        let result = sqlx::query(
            "INSERT INTO telemetry_events
               (event_id, project_id, kind, severity, peer_fp, detail_json, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(event_id) DO NOTHING",
        )
        .bind(&event_id)
        .bind(project_id)
        .bind(kind)
        .bind(severity)
        // A locally produced event is about no peer in particular. NULL, never this
        // node's own fingerprint: a peer column that names the reporter makes every
        // per-peer count wrong.
        .bind(Option::<&str>::None)
        .bind(detail_json)
        .bind(peerpact_store::now_ms())
        .execute(self.store.pool())
        .await
        .map_err(|err| {
            StoreError::Sqlx(err)
                .code()
                .unwrap_or(ErrorCode::HashMismatch)
        })?;
        let recorded = result.rows_affected() > 0;
        if recorded {
            self.telemetry_count.fetch_add(1, Ordering::SeqCst);
        }
        Ok(recorded)
    }

    /// The most recent telemetry rows, newest first.
    async fn telemetry_history(&self, limit: i64) -> Vec<Value> {
        use sqlx::Row;
        let rows = sqlx::query(
            "SELECT kind, severity, peer_fp, created_at FROM telemetry_events
             WHERE kind NOT IN ('graph.board.observe.v1','graph.board.pending.v1') ORDER BY created_at DESC LIMIT ?",
        )
        .bind(limit)
        .fetch_all(self.store.pool())
        .await;
        match rows {
            Ok(rows) => rows
                .into_iter()
                .map(|row| {
                    json!({
                        "kind": row.try_get::<String, _>("kind").unwrap_or_default(),
                        "severity": row.try_get::<String, _>("severity").unwrap_or_default(),
                        "peer_fp": row.try_get::<Option<String>, _>("peer_fp").ok().flatten(),
                        "created_at": row.try_get::<i64, _>("created_at").unwrap_or(0),
                    })
                })
                .collect(),
            Err(err) => {
                tracing::debug!(error = %err, "telemetry history is unreadable");
                Vec::new()
            }
        }
    }

    fn inbound_peer_lock(&self, peer_fp: &str) -> Arc<tokio::sync::Mutex<()>> {
        let key = peer_fp.trim().to_ascii_lowercase();
        let mut locks = match self.inbound_peer_locks.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        Arc::clone(
            locks
                .entry(key)
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    fn peer_mutation_access(
        &self,
        peer_fp: &str,
    ) -> Result<Option<tokio::sync::OwnedMutexGuard<()>>, ()> {
        let key = peer_fp.trim().to_ascii_lowercase();
        let reentrant = HELD_INBOUND_PEER_LOCKS
            .try_with(|held| held.borrow().contains(&key))
            .unwrap_or(false);
        if reentrant {
            return Ok(None);
        }
        self.inbound_peer_lock(&key)
            .try_lock_owned()
            .map(Some)
            .map_err(|_| ())
    }

    async fn peer_mutation_access_async(
        &self,
        peer_fp: &str,
    ) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        let key = peer_fp.trim().to_ascii_lowercase();
        let reentrant = HELD_INBOUND_PEER_LOCKS
            .try_with(|held| held.borrow().contains(&key))
            .unwrap_or(false);
        if reentrant {
            return None;
        }
        Some(self.inbound_peer_lock(&key).lock_owned().await)
    }

    fn ensure_unicast_session(&self, project_id: &str, to: &str) -> Result<(), ErrorCode> {
        let Ok(state) = self.peer.state.lock() else {
            return Err(ErrorCode::NotPaired);
        };
        let Some(session) = state.find_session(to) else {
            return Err(ErrorCode::NotPaired);
        };
        match session.state {
            SessionState::Revoked => return Err(ErrorCode::PeerRevoked),
            SessionState::Unpaired => return Err(ErrorCode::NotPaired),
            SessionState::Established => {}
        }
        if session.project_id != project_id || session.session.is_none() {
            return Err(ErrorCode::NotPaired);
        }
        Fingerprint::parse(to).map_err(|_| ErrorCode::NotPaired)?;
        Ok(())
    }

    /// Seal `body` for one peer, synchronously.
    ///
    /// Synchronous on purpose: the session's counters live behind the peer lock, and
    /// a `std::sync::MutexGuard` held across an await is how a runtime deadlocks.
    /// `Ok(None)` means there is no established session for `(project_id, to)`, which
    /// is not an error — the frame is simply not addressed to anybody yet.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::PeerRevoked`] when the peer was revoked,
    /// [`ErrorCode::NotPaired`] when the peer lock fails or `to` is invalid, and
    /// whatever [`seal_frame`] reports when the counter is exhausted.
    pub fn seal_for(
        &self,
        project_id: &str,
        to: &str,
        body: &PeerFrame,
    ) -> Result<Option<SealedFrame>, ErrorCode> {
        let _access = self.peer_mutation_access(to).map_err(|_| {
            if matches!(body, PeerFrame::Probe { .. }) {
                tracing::debug!(
                    probe_stage = "local_peer_busy_pre_seal",
                    "probe rate limited"
                );
            }
            ErrorCode::RateLimited
        })?;
        let Ok(mut state) = self.peer.state.lock() else {
            return Err(ErrorCode::NotPaired);
        };
        let Some(session) = state.find_session_mut(to) else {
            return Ok(None);
        };
        match session.state {
            SessionState::Revoked => return Err(ErrorCode::PeerRevoked),
            SessionState::Unpaired => return Ok(None),
            SessionState::Established => {}
        }
        if session.project_id != project_id {
            return Ok(None);
        }
        let Some(cipher) = session.session.as_mut() else {
            return Ok(None);
        };
        let recipient = Fingerprint::parse(to).map_err(|_| ErrorCode::NotPaired)?;
        let seq = self.peer.frame_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let sealed = seal_frame(
            cipher,
            &self.identity,
            &recipient,
            project_id,
            seq,
            peerpact_store::now_ms(),
            body,
        )?;
        Ok(Some(sealed))
    }

    /// The fingerprints of every peer with an established session.
    #[must_use]
    pub fn established_peers(&self) -> Vec<String> {
        self.peer
            .state
            .lock()
            .map(|state| {
                state
                    .sessions
                    .iter()
                    .filter(|(_, session)| session.state == SessionState::Established)
                    .map(|(fingerprint, _)| fingerprint.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The fingerprints of every peer with an established session scoped to `project_id`.
    #[must_use]
    pub fn established_peers_for(&self, project_id: &str) -> Vec<String> {
        self.peer
            .state
            .lock()
            .map(|state| {
                state
                    .sessions
                    .iter()
                    .filter(|(_, session)| {
                        session.state == SessionState::Established
                            && session.project_id == project_id
                    })
                    .map(|(fingerprint, _)| fingerprint.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    async fn enqueue_sealed_to_locked(
        &self,
        _enqueue_guard: &tokio::sync::MutexGuard<'_, ()>,
        project_id: &str,
        peer_fp: &str,
        body: &PeerFrame,
        sealed: &SealedFrame,
    ) -> Result<String, ErrorCode> {
        let bytes = serde_json::to_vec(sealed).map_err(|_| ErrorCode::HashMismatch)?;
        let msg_id = format!(
            "{}-{}-{}",
            self.device_fp,
            sealed.header.seq,
            peerpact_store::now_ms()
        );
        match body {
            PeerFrame::Artifact {
                packet: crate::artifact_transfer::Packet::Data { id, index, .. },
                ..
            } => {
                self.store
                    .enqueue_artifact_data_to(&msg_id, project_id, peer_fp, &bytes, id, *index)
                    .await
            }
            PeerFrame::Artifact {
                packet: crate::artifact_transfer::Packet::Pull { id, index },
                ..
            } => {
                self.store
                    .enqueue_artifact_pull_to(&msg_id, project_id, peer_fp, &bytes, id, *index)
                    .await
            }
            _ => {
                self.store
                    .enqueue_to(&msg_id, project_id, Some(peer_fp), &bytes)
                    .await
            }
        }
        .map_err(|err| err.code().unwrap_or(ErrorCode::HashMismatch))?;
        let (kind_label, ch_opt, ref_opt, summary_base, tags) = frame_flow_meta(body);
        let is_hello_init = matches!(
            body,
            PeerFrame::Hello { signature, .. } if signature.starts_with("v2:init:")
        );
        let is_membership_record = matches!(
            body,
            PeerFrame::Telemetry { kind, .. } if kind == crate::roster::MEMBERSHIP_RECORD_KIND
        );
        if is_membership_record {
            if let Ok(mut msgs) = self.peer.membership_record_outbox_msgs.lock() {
                if msgs.len() > 1024 {
                    msgs.clear();
                }
                msgs.insert(msg_id.clone());
            }
        }
        if let Ok(mut meta) = self.peer.outbox_meta.lock() {
            if meta.len() > 1024 {
                meta.clear();
            }
            meta.insert(
                msg_id.clone(),
                OutboxMeta {
                    kind: kind_label.to_owned(),
                    channel: ch_opt.clone(),
                    ref_id: ref_opt.clone(),
                    is_hello_init,
                },
            );
        }
        let (queued_transport_path, _) = self
            .policy_fenced_transport_and_route(project_id, peer_fp)
            .await;
        self.record_flow_event(
            project_id,
            "frame_queued",
            &self.device_fp,
            Some(peer_fp),
            ch_opt.as_deref(),
            &format!("{summary_base} queued"),
            ref_opt.as_deref(),
            queued_transport_path,
            tags,
        );
        let _saved = self.save_peer_session(peer_fp).await;
        Ok(msg_id)
    }

    async fn gate_outbound_mesh_gossip<'a>(
        &self,
        project_id: &str,
        body: &'a PeerFrame,
    ) -> std::borrow::Cow<'a, PeerFrame> {
        if matches!(body, PeerFrame::NodeProfile { mesh_vouchers, .. } if !mesh_vouchers.is_empty())
            && !self.auto_mesh_enabled(project_id).await
        {
            let mut gated = body.clone();
            if let PeerFrame::NodeProfile { mesh_vouchers, .. } = &mut gated {
                mesh_vouchers.clear();
            }
            std::borrow::Cow::Owned(gated)
        } else {
            std::borrow::Cow::Borrowed(body)
        }
    }

    pub(crate) async fn enqueue_frame_to_locked(
        &self,
        enqueue_guard: &tokio::sync::MutexGuard<'_, ()>,
        project_id: &str,
        peer_fp: &str,
        body: &PeerFrame,
    ) -> Result<Option<String>, ErrorCode> {
        let _workload_guard = self.try_begin_workload().ok_or_else(|| {
            if matches!(body, PeerFrame::Probe { .. }) {
                tracing::debug!(probe_stage = "workload_admission", "probe rate limited");
            }
            ErrorCode::RateLimited
        })?;
        let is_membership_record = matches!(
            body,
            PeerFrame::Telemetry { kind, .. } if kind == crate::roster::MEMBERSHIP_RECORD_KIND
        );
        if !is_membership_record {
            crate::roster::enforce_node_peer_fp_boundary(self, project_id, peer_fp).await?;
        }
        let body = self.gate_outbound_mesh_gossip(project_id, body).await;
        let Some(sealed) = self.seal_for(project_id, peer_fp, body.as_ref())? else {
            return Err(ErrorCode::NotPaired);
        };
        let msg_id = self
            .enqueue_sealed_to_locked(enqueue_guard, project_id, peer_fp, body.as_ref(), &sealed)
            .await?;
        Ok(Some(msg_id))
    }

    pub(crate) async fn enqueue_frame_locked(
        &self,
        enqueue_guard: &tokio::sync::MutexGuard<'_, ()>,
        project_id: &str,
        peers: &[String],
        body: &PeerFrame,
    ) -> Result<usize, ErrorCode> {
        let _workload_guard = self.try_begin_workload().ok_or(ErrorCode::RateLimited)?;
        let is_membership_record = matches!(
            body,
            PeerFrame::Telemetry { kind, .. } if kind == crate::roster::MEMBERSHIP_RECORD_KIND
        );
        let body = self.gate_outbound_mesh_gossip(project_id, body).await;
        let mut queued = 0usize;
        for peer in peers {
            if !is_membership_record {
                match crate::roster::enforce_node_peer_fp_boundary(self, project_id, peer).await {
                    Ok(()) => {}
                    Err(ErrorCode::PeerRevoked | ErrorCode::ConsentRequired) => continue,
                    Err(code) => return Err(code),
                }
            }
            let sealed = match self.seal_for(project_id, peer, body.as_ref()) {
                Ok(Some(sealed)) => sealed,
                Ok(None) => continue,
                Err(ErrorCode::PeerRevoked) => continue,
                Err(code) => return Err(code),
            };
            self.enqueue_sealed_to_locked(enqueue_guard, project_id, peer, body.as_ref(), &sealed)
                .await?;
            queued = queued.saturating_add(1);
        }
        Ok(queued)
    }

    /// Seal `body` once per established peer in `project_id` and queue each copy
    /// in the outbox without calling [`Node::flush_outbox`].
    ///
    /// Safe to invoke from inbound handlers without risking an `outbox_flush_lock`
    /// deadlock.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode`] when sealing or enqueuing fails.
    pub async fn enqueue_frame(
        &self,
        project_id: &str,
        body: &PeerFrame,
    ) -> Result<usize, ErrorCode> {
        let mut peers = self.established_peers_for(project_id);
        peers.sort_by_key(|peer| peer.to_ascii_lowercase());
        peers.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        let mut peer_keys = HELD_INBOUND_PEER_LOCKS
            .try_with(|held| held.borrow().clone())
            .unwrap_or_default();
        let reentrant = !peer_keys.is_empty();
        let missing: Vec<String> = peers
            .iter()
            .filter(|peer| !peer_keys.contains(&peer.trim().to_ascii_lowercase()))
            .cloned()
            .collect();
        let mut _peer_access = Vec::with_capacity(missing.len());
        for peer in &missing {
            let access = if reentrant {
                self.peer_mutation_access(peer)
                    .map_err(|_| ErrorCode::RateLimited)?
            } else {
                self.peer_mutation_access_async(peer).await
            };
            _peer_access.push(access);
            peer_keys.insert(peer.trim().to_ascii_lowercase());
        }
        let enqueue_guard = self.peer.outbox_enqueue_lock.lock().await;
        HELD_INBOUND_PEER_LOCKS
            .scope(
                std::cell::RefCell::new(peer_keys),
                self.enqueue_frame_locked(&enqueue_guard, project_id, &peers, body),
            )
            .await
    }

    /// Seal `body` once per established peer in `project_id` and queue each copy in the outbox.
    ///
    /// The outbox is the durability point: a frame that is sealed but not queued is
    /// lost on a crash, while a queued frame is retried by [`Node::flush_outbox`]
    /// until its peer acknowledges it. Sealing once per peer rather than once overall
    /// is required — the counter is per direction, and two peers must not share one.
    ///
    /// Returns how many peers the frame was addressed to.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::PeerRevoked`] when every candidate peer was revoked.
    pub async fn send_frame(&self, project_id: &str, body: &PeerFrame) -> Result<usize, ErrorCode> {
        let queued = self.enqueue_frame(project_id, body).await?;
        if queued > 0 {
            let _flushed = self.flush_outbox().await;
        }
        Ok(queued)
    }

    /// Seal `body` for one specific established peer and queue it in the outbox
    /// without calling [`Node::flush_outbox`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::PeerRevoked`] if the peer was revoked or
    /// [`ErrorCode::NotPaired`] if no established session exists for `peer_fp`.
    pub async fn enqueue_frame_to(
        &self,
        project_id: &str,
        peer_fp: &str,
        body: &PeerFrame,
    ) -> Result<bool, ErrorCode> {
        self.enqueue_frame_to_inner(project_id, peer_fp, body, None)
            .await
    }

    pub(crate) async fn enqueue_graph_frame_to(
        &self,
        project_id: &str,
        observer: &PublicIdentity,
        body: &PeerFrame,
    ) -> Result<bool, ErrorCode> {
        self.enqueue_frame_to_inner(
            project_id,
            &observer.fingerprint.to_hex(),
            body,
            Some(observer),
        )
        .await
    }

    async fn enqueue_frame_to_inner(
        &self,
        project_id: &str,
        peer_fp: &str,
        body: &PeerFrame,
        expected: Option<&PublicIdentity>,
    ) -> Result<bool, ErrorCode> {
        let peer_key = peer_fp.trim().to_ascii_lowercase();
        let mut peer_keys = HELD_INBOUND_PEER_LOCKS
            .try_with(|held| held.borrow().clone())
            .unwrap_or_default();
        // Optional graph observations must not stall the normal outbox behind
        // a busy observer lock. Retry the durable stage in the existing tick.
        let _peer_access = if peer_keys.is_empty() && expected.is_none() {
            self.peer_mutation_access_async(&peer_key).await
        } else {
            self.peer_mutation_access(&peer_key)
                .map_err(|_| ErrorCode::RateLimited)?
        };
        if let Some(observer) = expected {
            // Exact destination recheck under the same peer lock as sealing.
            if !self
                .pinned_peer_identity(peer_fp)
                .is_ok_and(|(id, role, scope)| {
                    &id == observer
                        && scope == project_id
                        && matches!(role.as_str(), "collaborator" | "owner")
                })
            {
                return Err(ErrorCode::ConsentRequired);
            }
        }
        peer_keys.insert(peer_key);
        let enqueue_guard = self.peer.outbox_enqueue_lock.lock().await;
        HELD_INBOUND_PEER_LOCKS
            .scope(
                std::cell::RefCell::new(peer_keys),
                self.enqueue_frame_to_locked(&enqueue_guard, project_id, peer_fp, body),
            )
            .await
            .map(|msg_id| msg_id.is_some())
    }

    pub(crate) async fn enqueue_task_status_to(
        &self,
        project_id: &str,
        observer: &PublicIdentity,
        body: &PeerFrame,
    ) -> Result<String, ErrorCode> {
        let fp = observer.fingerprint.to_hex();
        let access = self
            .peer_mutation_access(&fp)
            .map_err(|_| ErrorCode::RateLimited)?;
        if !self
            .pinned_peer_identity(&fp)
            .is_ok_and(|(id, role, scope)| {
                &id == observer
                    && scope == project_id
                    && matches!(role.as_str(), "owner" | "collaborator")
            })
        {
            return Err(ErrorCode::ConsentRequired);
        }
        let mut peer_keys = HELD_INBOUND_PEER_LOCKS
            .try_with(|held| held.borrow().clone())
            .unwrap_or_default();
        peer_keys.insert(fp.clone());
        let enqueue_guard = self.peer.outbox_enqueue_lock.lock().await;
        let result = HELD_INBOUND_PEER_LOCKS
            .scope(
                std::cell::RefCell::new(peer_keys),
                self.enqueue_frame_to_locked(&enqueue_guard, project_id, &fp, body),
            )
            .await?;
        drop(access);
        result.ok_or(ErrorCode::NotPaired)
    }

    /// Seal `body` for one specific established peer, queue it in the outbox,
    /// and flush immediately.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::PeerRevoked`] if the peer was revoked or
    /// [`ErrorCode::NotPaired`] if no established session exists for `peer_fp`.
    pub async fn send_frame_to(
        &self,
        project_id: &str,
        peer_fp: &str,
        body: &PeerFrame,
    ) -> Result<bool, ErrorCode> {
        let queued = self.enqueue_frame_to(project_id, peer_fp, body).await?;
        if queued {
            let _flushed = self.flush_outbox().await;
        }
        Ok(queued)
    }

    /// Clear any cached sink cooldown, in-memory retry cooldown, delivery-offline
    /// flag, and SQLite `outbox.next_attempt_at` backoff for `peer_fp`.
    pub(crate) async fn clear_peer_backoff(&self, peer_fp: &str) {
        let norm = peer_fp.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return;
        }
        if let Some(sink) = self.sink() {
            sink.clear_peer_cooldown(&norm).await;
        }
        if let Ok(mut cooldowns) = self.peer.outbox_retry_until_ms.lock() {
            cooldowns.retain(|k, _| !k.trim().eq_ignore_ascii_case(&norm));
        }
        if let Ok(mut failed) = self.peer.delivery_failed_peers.lock() {
            failed.remove(&norm);
        }
        let now = peerpact_store::now_ms();
        let _reset = sqlx::query(
            "UPDATE outbox SET next_attempt_at = ?
             WHERE acked_at IS NULL
               AND peer_fp IS NOT NULL
               AND LOWER(peer_fp) = LOWER(?)
               AND next_attempt_at > ?",
        )
        .bind(now)
        .bind(&norm)
        .bind(now)
        .execute(self.store.pool())
        .await;
    }

    /// Look up a pinned peer's `(PublicIdentity, role, project_id)` if active (not revoked).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::PeerRevoked`] when revoked, or [`ErrorCode::NotPaired`] when unknown.
    pub fn pinned_peer_identity(
        &self,
        peer_fp: &str,
    ) -> Result<(PublicIdentity, String, String), ErrorCode> {
        let Ok(state) = self.peer.state.lock() else {
            return Err(ErrorCode::NotPaired);
        };
        let Some(peer_session) = state.find_session(peer_fp) else {
            return Err(ErrorCode::NotPaired);
        };
        if peer_session.state == SessionState::Revoked {
            return Err(ErrorCode::PeerRevoked);
        }
        Ok((
            peer_session.identity.clone(),
            peer_session.role.clone(),
            peer_session.project_id.clone(),
        ))
    }

    /// Record a `Hello` nonce as seen, returning `true` if it was not seen before.
    #[must_use]
    pub fn mark_hello_nonce_seen(&self, nonce: &str) -> bool {
        let Ok(mut state) = self.peer.state.lock() else {
            return false;
        };
        if state.seen_hello_nonces.contains(nonce) {
            return false;
        }
        if state.seen_hello_nonces.len() >= 256 {
            state.seen_hello_nonces.clear();
        }
        state.seen_hello_nonces.insert(nonce.to_owned())
    }

    /// Initiate a two-way ephemeral X25519 re-key `PeerFrame::Hello` (`v2:init`)
    /// toward an already-pinned peer `peer_fp`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Killed`] when the kill switch is engaged, or
    /// [`ErrorCode::NotPaired`] / [`ErrorCode::PeerRevoked`] when no active
    /// session exists for `peer_fp`.
    pub async fn initiate_hello_rekey(
        &self,
        project_id: &str,
        peer_fp: &str,
    ) -> Result<bool, ErrorCode> {
        let peer_fp_parsed =
            Fingerprint::parse(peer_fp.trim()).map_err(|_| ErrorCode::NotPaired)?;
        let peer_canon = peer_fp_parsed.to_hex();
        self.initiate_hello_rekey_locked(project_id, peer_canon)
            .await
    }

    async fn initiate_hello_rekey_locked(
        &self,
        project_id: &str,
        peer_canon: String,
    ) -> Result<bool, ErrorCode> {
        let peer_fp_parsed = Fingerprint::parse(&peer_canon).map_err(|_| ErrorCode::NotPaired)?;
        let (completed_tx, mut completed_rx) = tokio::sync::oneshot::channel();
        let waiter_id = self
            .peer
            .next_hello_waiter_id
            .fetch_add(1, Ordering::SeqCst)
            + 1;
        let epoch_changed = {
            let _access = self.peer_mutation_access_async(&peer_canon).await;
            HELD_INBOUND_PEER_LOCKS
                .scope(
                    std::cell::RefCell::new(HashSet::from([peer_canon.clone()])),
                    async {
                        let enqueue_guard = self.peer.outbox_enqueue_lock.lock().await;
                        let _workload_guard =
                            self.try_begin_workload().ok_or(ErrorCode::RateLimited)?;
                        self.kill_switch.guard()?;
                        self.ensure_unicast_session(project_id, &peer_canon)?;

                        let primary_probe_key = {
                            let unconfirmed_key = self.peer.state.lock().ok().and_then(|st| {
                                st.find_session(&peer_canon).and_then(|s| {
                                    s.unconfirmed_candidate_spec.as_ref().map(|sp| {
                                        (sp.peer_salt_hex.clone(), sp.own_salt_hex.clone())
                                    })
                                })
                            });
                            if let Some(k) = unconfirmed_key {
                                Some(k)
                            } else if self
                                .has_candidate_sessions_for_project(&peer_canon, project_id)
                            {
                                let peer_salt = self
                                    .store
                                    .get_local(&format!("auth_peer_salt.{project_id}.{peer_canon}"))
                                    .await
                                    .ok()
                                    .flatten();
                                let own_salt = self
                                    .store
                                    .get_local(&format!(
                                        "auth_peer_own_salt.{project_id}.{peer_canon}"
                                    ))
                                    .await
                                    .ok()
                                    .flatten();
                                peer_salt.map(|ps| (ps, own_salt))
                            } else {
                                None
                            }
                        };

                        let handshake = InitiatorHandshake::start(&self.identity, &peer_fp_parsed);
                        let eph_hex = hex::encode(handshake.public_key());
                        let nonce_id = Identity::generate();
                        let nonce = hex::encode(&nonce_id.fingerprint().as_bytes()[..4]);
                        let msg = format!(
                            "peerpact-hello-v2:init:{nonce}:{project_id}:{}:{eph_hex}",
                            self.device_fp
                        );
                        let sig_hex = hex::encode(self.identity.sign(msg.as_bytes()));
                        let frame = PeerFrame::Hello {
                            project_id: project_id.to_owned(),
                            ephemeral_key: eph_hex,
                            signature: format!("v2:init:{nonce}:{sig_hex}"),
                        };
                        let session_epoch = self
                            .peer
                            .state
                            .lock()
                            .ok()
                            .and_then(|st| st.find_session(&peer_canon).map(|s| s.session_epoch))
                            .unwrap_or(0);
                        let Some(sealed) = self.seal_for(project_id, &peer_canon, &frame)? else {
                            return Err(ErrorCode::NotPaired);
                        };
                        let msg_id = self
                            .enqueue_sealed_to_locked(
                                &enqueue_guard,
                                project_id,
                                &peer_canon,
                                &frame,
                                &sealed,
                            )
                            .await?;
                        let key = (peer_canon.to_owned(), nonce);
                        let mut epoch_changed = false;
                        {
                            let Ok(mut state) = self.peer.state.lock() else {
                                drop(enqueue_guard);
                                let _del = sqlx::query(
                                    "DELETE FROM outbox WHERE msg_id = ? AND acked_at IS NULL",
                                )
                                .bind(&msg_id)
                                .execute(self.store.pool())
                                .await;
                                return Err(ErrorCode::NotPaired);
                            };
                            let current_epoch = state
                                .find_session(&peer_canon)
                                .map_or(0, |s| s.session_epoch);
                            if current_epoch != session_epoch {
                                epoch_changed = true;
                                if let Ok(mut sup) = self.peer.superseded_outbox_msgs.lock() {
                                    sup.insert(msg_id.clone());
                                }
                            } else {
                                state.hello_waiters.insert(waiter_id, completed_tx);
                                state.pending_hello.insert(
                                    key,
                                    PendingHelloEntry {
                                        handshake,
                                        session_epoch,
                                        msg_id: msg_id.clone(),
                                        waiter_id,
                                        probe_key: primary_probe_key,
                                        cached_probe_bytes: None,
                                    },
                                );
                            }
                        }
                        if epoch_changed {
                            let _del = sqlx::query(
                                "DELETE FROM outbox WHERE msg_id = ? AND acked_at IS NULL",
                            )
                            .bind(&msg_id)
                            .execute(self.store.pool())
                            .await;
                            if let Ok(mut sup) = self.peer.superseded_outbox_msgs.lock() {
                                sup.remove(&msg_id);
                            }
                            if let Ok(mut meta_map) = self.peer.outbox_meta.lock() {
                                meta_map.remove(&msg_id);
                            }
                            if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
                                errs.remove(&msg_id);
                            }
                            if let Ok(mut attempts) = self.peer.hello_relay_attempts.lock() {
                                attempts.remove(&msg_id);
                            }
                            drop(enqueue_guard);
                        }
                        Ok::<bool, ErrorCode>(epoch_changed)
                    },
                )
                .await?
        };

        if self.kill_switch.guard().is_ok() {
            let _flushed = self.flush_outbox().await;
        }
        if epoch_changed {
            return Ok(true);
        }
        if completed_rx.try_recv().is_ok() {
            if self.kill_switch.guard().is_ok()
                && (self.graph_pending.load(Ordering::Acquire)
                    || self.store.pending_count().await.unwrap_or(0) > 0)
            {
                let _flushed = self.flush_outbox().await;
            }
            return Ok(true);
        }
        if self.peer_transport_path(project_id, &peer_canon) == "direct_tcp" {
            let active_msg_id = self.peer.state.lock().ok().and_then(|state| {
                state
                    .pending_hello
                    .values()
                    .find(|e| e.waiter_id == waiter_id)
                    .map(|e| e.msg_id.clone())
            });
            if let Some(check_msg_id) = active_msg_id {
                let acked: Option<i64> = sqlx::query_scalar::<_, i64>(
                    "SELECT 1 FROM outbox WHERE msg_id = ? AND acked_at IS NOT NULL LIMIT 1",
                )
                .bind(&check_msg_id)
                .fetch_optional(self.store.pool())
                .await
                .ok()
                .flatten();
                if acked.is_some() {
                    let _wait_res =
                        tokio::time::timeout(std::time::Duration::from_millis(300), completed_rx)
                            .await;
                    if self.kill_switch.guard().is_ok()
                        && (self.graph_pending.load(Ordering::Acquire)
                            || self.store.pending_count().await.unwrap_or(0) > 0)
                    {
                        let _flushed = self.flush_outbox().await;
                    }
                }
            }
        }
        Ok(true)
    }

    async fn enqueue_stale_reply_rekey(&self, project_id: &str, peer_fp: &str) -> bool {
        let enqueue_guard = self.peer.outbox_enqueue_lock.lock().await;
        self.enqueue_stale_reply_rekey_locked(&enqueue_guard, project_id, peer_fp)
            .await
    }

    async fn enqueue_stale_reply_rekey_locked(
        &self,
        enqueue_guard: &tokio::sync::MutexGuard<'_, ()>,
        project_id: &str,
        peer_fp: &str,
    ) -> bool {
        self.enqueue_recovery_rekey_locked(enqueue_guard, project_id, peer_fp, true)
            .await
    }

    /// Current exact pinned session epoch for an explicitly accepted artifact.
    pub(crate) fn artifact_session_epoch(
        &self,
        project: &str,
        peer: &PublicIdentity,
    ) -> Option<u64> {
        let state = self.peer.state.lock().ok()?;
        let s = state.find_session(&peer.fingerprint.to_hex())?;
        (s.project_id == project
            && s.identity == *peer
            && s.state == SessionState::Established
            && matches!(s.role.as_str(), "owner" | "collaborator"))
        .then_some(s.session_epoch)
    }

    /// Queue the existing signed Hello recovery handshake without invoking a
    /// recursive outbox flush. A locally accepted file retry is the only caller.
    pub(crate) async fn queue_artifact_rekey(
        &self,
        project: &str,
        peer: &PublicIdentity,
    ) -> Result<(), ErrorCode> {
        let fp = peer.fingerprint.to_hex();
        let _access = self.peer_mutation_access_async(&fp).await;
        HELD_INBOUND_PEER_LOCKS
            .scope(
                std::cell::RefCell::new(HashSet::from([fp.clone()])),
                async {
                    self.kill_switch.guard()?;
                    if self.artifact_session_epoch(project, peer).is_none() {
                        return Err(ErrorCode::ConsentRequired);
                    }
                    let guard = self.peer.outbox_enqueue_lock.lock().await;
                    // Reuse an already queued Hello for this exact pinned session.
                    if self
                        .peer
                        .state
                        .lock()
                        .ok()
                        .is_some_and(|state| state.pending_hello.keys().any(|(p, _)| p == &fp))
                    {
                        return Ok(());
                    }
                    if self
                        .enqueue_recovery_rekey_locked(&guard, project, &fp, false)
                        .await
                    {
                        Ok(())
                    } else {
                        Err(ErrorCode::NotPaired)
                    }
                },
            )
            .await
    }

    async fn enqueue_recovery_rekey_locked(
        &self,
        enqueue_guard: &tokio::sync::MutexGuard<'_, ()>,
        project_id: &str,
        peer_fp: &str,
        stale_only: bool,
    ) -> bool {
        let Some(_workload_guard) = self.try_begin_workload() else {
            return false;
        };
        let Ok(peer_fp_parsed) = Fingerprint::parse(peer_fp.trim()) else {
            return false;
        };
        let peer_canon = peer_fp_parsed.to_hex();
        if self.kill_switch.guard().is_err()
            || self
                .ensure_unicast_session(project_id, &peer_canon)
                .is_err()
        {
            return false;
        }
        let session_epoch = self.peer.state.lock().ok().and_then(|st| {
            st.find_session(&peer_canon)
                .and_then(|s| (!stale_only || !s.rotated_by_reply).then_some(s.session_epoch))
        });
        let Some(session_epoch) = session_epoch else {
            return false;
        };
        let handshake = InitiatorHandshake::start(&self.identity, &peer_fp_parsed);
        let eph_hex = hex::encode(handshake.public_key());
        let nonce_id = Identity::generate();
        let nonce = hex::encode(&nonce_id.fingerprint().as_bytes()[..4]);
        let msg = format!(
            "peerpact-hello-v2:init:{nonce}:{project_id}:{}:{eph_hex}",
            self.device_fp
        );
        let sig_hex = hex::encode(self.identity.sign(msg.as_bytes()));
        let frame = PeerFrame::Hello {
            project_id: project_id.to_owned(),
            ephemeral_key: eph_hex,
            signature: format!("v2:init:{nonce}:{sig_hex}"),
        };
        let Ok(Some(sealed)) = self.seal_for(project_id, &peer_canon, &frame) else {
            return false;
        };
        let Ok(msg_id) = self
            .enqueue_sealed_to_locked(enqueue_guard, project_id, &peer_canon, &frame, &sealed)
            .await
        else {
            return false;
        };
        if let Ok(mut state) = self.peer.state.lock() {
            state.pending_hello.insert(
                (peer_canon, nonce),
                PendingHelloEntry {
                    handshake,
                    session_epoch,
                    msg_id,
                    waiter_id: 0,
                    probe_key: None,
                    cached_probe_bytes: None,
                },
            );
        }
        true
    }

    /// Answer an inbound `v2:init` `PeerFrame::Hello`, resolving simultaneous
    /// initiation ties deterministically by fingerprint order, enqueuing `v2:reply`
    /// when yielding/responding, rotating with fallback, and enqueuing any
    /// pre-configured member tags without blocking on [`Node::flush_outbox`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::HashMismatch`] on malformed ephemeral key or
    /// [`ErrorCode::NotPaired`] / [`ErrorCode::PeerRevoked`] when not pinned.
    pub async fn handle_hello_v2_init(
        &self,
        sender_fp: &str,
        project_id: &str,
        nonce: &str,
        peer_eph_bytes: &[u8; 32],
    ) -> Result<(), ErrorCode> {
        self.handle_hello_v2_init_with_prev(sender_fp, project_id, nonce, peer_eph_bytes, None)
            .await
    }

    pub(crate) async fn handle_hello_v2_init_with_prev(
        &self,
        sender_fp: &str,
        project_id: &str,
        nonce: &str,
        peer_eph_bytes: &[u8; 32],
        opened_via_prev_id: Option<u64>,
    ) -> Result<(), ErrorCode> {
        let enqueue_guard = self.peer.outbox_enqueue_lock.lock().await;
        self.handle_hello_v2_init_with_prev_locked(
            &enqueue_guard,
            sender_fp,
            project_id,
            nonce,
            peer_eph_bytes,
            opened_via_prev_id,
        )
        .await
    }

    pub(crate) async fn handle_hello_v2_init_with_prev_locked(
        &self,
        enqueue_guard: &tokio::sync::MutexGuard<'_, ()>,
        sender_fp: &str,
        project_id: &str,
        nonce: &str,
        peer_eph_bytes: &[u8; 32],
        opened_via_prev_id: Option<u64>,
    ) -> Result<(), ErrorCode> {
        let _workload_guard = self.try_begin_workload().ok_or(ErrorCode::RateLimited)?;
        let sender_canon = Fingerprint::parse(sender_fp.trim())
            .map_err(|_| ErrorCode::NotPaired)?
            .to_hex();
        let (peer_pub, role, stored_project) = self.pinned_peer_identity(&sender_canon)?;

        let has_pending_with_peer = {
            let Ok(state) = self.peer.state.lock() else {
                return Err(ErrorCode::NotPaired);
            };
            // Opening a preserved primary can advance session_epoch before this
            // apply, while pending Hello epochs advance only after it succeeds.
            // Every outstanding initiation must therefore participate in the
            // simultaneous tie-break, regardless of its pre-apply epoch.
            state
                .pending_hello
                .iter()
                .any(|((fp, _), _)| fp.eq_ignore_ascii_case(&sender_canon))
        };
        if has_pending_with_peer && self.fingerprint() < peer_pub.fingerprint {
            self.clear_peer_backoff(&sender_canon).await;
            return Ok(());
        }

        let (superseded_waiters, superseded_msg_ids) = {
            let Ok(mut state) = self.peer.state.lock() else {
                return Err(ErrorCode::NotPaired);
            };
            let keys: Vec<(String, String)> = state
                .pending_hello
                .keys()
                .filter(|(fp, _)| fp.eq_ignore_ascii_case(&sender_canon))
                .cloned()
                .collect();
            let mut msg_ids = Vec::new();
            let mut wids = HashSet::new();
            for k in keys {
                if let Some(e) = state.pending_hello.remove(&k) {
                    if !e.msg_id.is_empty() && !msg_ids.contains(&e.msg_id) {
                        msg_ids.push(e.msg_id);
                    }
                    if e.waiter_id != 0 {
                        wids.insert(e.waiter_id);
                    }
                }
            }
            let waiters: Vec<tokio::sync::oneshot::Sender<()>> = wids
                .into_iter()
                .filter_map(|wid| state.hello_waiters.remove(&wid))
                .collect();
            (waiters, msg_ids)
        };

        let responder =
            ResponderHandshake::answer(&self.identity, &peer_pub.fingerprint, peer_eph_bytes)
                .map_err(|_| ErrorCode::HashMismatch)?;
        let reply_eph_hex = hex::encode(responder.public_key());
        let session = responder.finish().map_err(|_| ErrorCode::HashMismatch)?;
        let mut snap = session.snapshot();
        snap.send = direction_for_pair(&self.fingerprint(), &peer_pub.fingerprint);
        let aligned_session = Session::from_snapshot(&snap);

        let target_project = if project_id.is_empty() {
            stored_project.as_str()
        } else {
            project_id
        };
        let reply_msg = format!(
            "peerpact-hello-v2:reply:{nonce}:{target_project}:{}:{reply_eph_hex}",
            self.device_fp
        );
        let reply_sig = hex::encode(self.identity.sign(reply_msg.as_bytes()));
        let reply_frame = PeerFrame::Hello {
            project_id: target_project.to_owned(),
            ephemeral_key: reply_eph_hex,
            signature: format!("v2:reply:{nonce}:{reply_sig}"),
        };

        let outgoing_keep_snap = if let Some(prev_id) = opened_via_prev_id {
            let sealed_prev = {
                let Ok(mut state) = self.peer.state.lock() else {
                    return Err(ErrorCode::NotPaired);
                };
                let Some(sess) = state.find_session_mut(&sender_canon) else {
                    return Err(ErrorCode::NotPaired);
                };
                if sess.state == SessionState::Revoked {
                    return Err(ErrorCode::PeerRevoked);
                }
                if let Some(prev) = sess
                    .previous_sessions
                    .iter_mut()
                    .find(|p| p.prev_id == prev_id)
                {
                    let recipient =
                        Fingerprint::parse(&sender_canon).map_err(|_| ErrorCode::NotPaired)?;
                    let seq = self.peer.frame_seq.fetch_add(1, Ordering::SeqCst) + 1;
                    Some(seal_frame(
                        &mut prev.session,
                        &self.identity,
                        &recipient,
                        target_project,
                        seq,
                        peerpact_store::now_ms(),
                        &reply_frame,
                    )?)
                } else {
                    None
                }
            };
            if let Some(sealed) = sealed_prev {
                let _queued = self
                    .enqueue_sealed_to_locked(
                        enqueue_guard,
                        target_project,
                        &sender_canon,
                        &reply_frame,
                        &sealed,
                    )
                    .await?;
            } else if let Err(code) = self
                .enqueue_frame_to_locked(enqueue_guard, target_project, &sender_canon, &reply_frame)
                .await
            {
                tracing::debug!(code = code.as_str(), "hello reply frame not queued");
                if matches!(code, ErrorCode::PeerRevoked | ErrorCode::NotPaired) {
                    return Err(code);
                }
            }
            None
        } else {
            let keep_snap = self.peer.state.lock().ok().and_then(|st| {
                st.find_session(&sender_canon)
                    .and_then(|s| s.session.as_ref().map(Session::snapshot))
            });
            // Enqueue reply under the current active session before switching keys so the
            // initiator can open the reply with its current session.
            if let Err(code) = self
                .enqueue_frame_to_locked(enqueue_guard, target_project, &sender_canon, &reply_frame)
                .await
            {
                tracing::debug!(code = code.as_str(), "hello reply frame not queued");
                if matches!(code, ErrorCode::PeerRevoked | ErrorCode::NotPaired) {
                    return Err(code);
                }
            }
            keep_snap
        };

        let recovery_snaps = {
            let Ok(mut state) = self.peer.state.lock() else {
                return Err(ErrorCode::NotPaired);
            };
            let mut snaps = Vec::new();
            if let Some(s) = state.find_session_mut(&sender_canon) {
                for rsnap in std::mem::take(&mut s.pending_outbox_reseal_snapshots) {
                    push_unique_reseal_snapshot(&mut snaps, rsnap);
                }
                if let Some(rb) = s.probe_rollback.take() {
                    push_unique_reseal_snapshot(&mut snaps, rb.snapshot);
                }
                if opened_via_prev_id.is_some() || !superseded_msg_ids.is_empty() {
                    if let Some(ref primary) = s.session {
                        push_unique_reseal_snapshot(&mut snaps, primary.snapshot());
                    }
                }
                for prev in &s.previous_sessions {
                    push_unique_reseal_snapshot(&mut snaps, prev.session.snapshot());
                }
            }
            snaps
        };

        self.rotate_session_with_fallback(
            &peer_pub,
            target_project,
            &role,
            aligned_session,
            peerpact_store::now_ms(),
        )
        .await?;
        for stale_mid in &superseded_msg_ids {
            let _del = sqlx::query("DELETE FROM outbox WHERE msg_id = ? AND acked_at IS NULL")
                .bind(stale_mid)
                .execute(self.store.pool())
                .await;
            self.delete_outbox_revoked_marker(stale_mid).await;
            if let Ok(mut sup) = self.peer.superseded_outbox_msgs.lock() {
                sup.remove(stale_mid);
            }
            if let Ok(mut meta_map) = self.peer.outbox_meta.lock() {
                meta_map.remove(stale_mid);
            }
            if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
                errs.remove(stale_mid);
            }
            if let Ok(mut attempts) = self.peer.hello_relay_attempts.lock() {
                attempts.remove(stale_mid);
            }
        }
        let _synced = self
            .enqueue_local_member_tags_to_locked(enqueue_guard, target_project, &sender_canon)
            .await;
        let _synced_profile = self
            .enqueue_local_node_profile_to_locked(enqueue_guard, target_project, &sender_canon)
            .await;
        let _purged = self
            .purge_revoked_outbox_rows_locked(enqueue_guard, target_project, &sender_canon)
            .await;
        let effective_keep_snap = if superseded_msg_ids.is_empty() {
            outgoing_keep_snap.as_ref()
        } else {
            None
        };
        if !recovery_snaps.is_empty() {
            let _resealed = self
                .reseal_pending_non_hello_outbox_locked(
                    enqueue_guard,
                    target_project,
                    &sender_canon,
                    &recovery_snaps,
                    effective_keep_snap,
                    true,
                )
                .await;
        }
        self.save_peer_session(&sender_canon).await?;
        crate::manual_auth::clear_unconfirmed_peer_salts(self, target_project, &sender_canon).await;
        self.clear_peer_backoff(&sender_canon).await;
        for tx in superseded_waiters {
            let _sent = tx.send(());
        }
        Ok(())
    }

    /// Complete an inbound `v2:reply` `PeerFrame::Hello` for a pending handshake,
    /// rotating with fallback and persisting the derived ephemeral session and
    /// enqueuing any pre-configured member tags without blocking on [`Node::flush_outbox`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NotPaired`] when no matching `pending_hello` exists,
    /// or [`ErrorCode::HashMismatch`] if the peer ephemeral key is invalid.
    pub async fn handle_hello_v2_reply(
        &self,
        sender_fp: &str,
        project_id: &str,
        nonce: &str,
        peer_eph_bytes: &[u8; 32],
    ) -> Result<(), ErrorCode> {
        let enqueue_guard = self.peer.outbox_enqueue_lock.lock().await;
        self.handle_hello_v2_reply_locked(
            &enqueue_guard,
            sender_fp,
            project_id,
            nonce,
            peer_eph_bytes,
        )
        .await
    }

    pub(crate) async fn handle_hello_v2_reply_locked(
        &self,
        enqueue_guard: &tokio::sync::MutexGuard<'_, ()>,
        sender_fp: &str,
        project_id: &str,
        nonce: &str,
        peer_eph_bytes: &[u8; 32],
    ) -> Result<(), ErrorCode> {
        let _workload_guard = self.try_begin_workload().ok_or(ErrorCode::RateLimited)?;
        let sender_canon = Fingerprint::parse(sender_fp.trim())
            .map_err(|_| ErrorCode::NotPaired)?
            .to_hex();
        let (peer_pub, role, stored_project) = self.pinned_peer_identity(&sender_canon)?;
        let (entry, waiters, removed_msg_ids, recovery_snaps) = {
            let Ok(mut state) = self.peer.state.lock() else {
                return Err(ErrorCode::NotPaired);
            };
            let exact_key = state
                .pending_hello
                .keys()
                .find(|(fp, n)| fp.eq_ignore_ascii_case(&sender_canon) && n == nonce)
                .cloned();
            let Some(key) = exact_key else {
                return Err(ErrorCode::NotPaired);
            };
            let entry = state
                .pending_hello
                .remove(&key)
                .ok_or(ErrorCode::NotPaired)?;
            let older_keys: Vec<(String, String)> = state
                .pending_hello
                .iter()
                .filter(|((fp, _), e)| {
                    fp.eq_ignore_ascii_case(&sender_canon)
                        && (e.session_epoch <= entry.session_epoch
                            || (!entry.msg_id.is_empty() && e.msg_id == entry.msg_id)
                            || (entry.waiter_id != 0 && e.waiter_id == entry.waiter_id))
                })
                .map(|(k, _)| k.clone())
                .collect();
            let mut msg_ids = Vec::new();
            if !entry.msg_id.is_empty() {
                msg_ids.push(entry.msg_id.clone());
            }
            let mut wids = HashSet::new();
            if entry.waiter_id != 0 {
                wids.insert(entry.waiter_id);
            }
            for k in older_keys {
                if let Some(e) = state.pending_hello.remove(&k) {
                    if !e.msg_id.is_empty() && !msg_ids.contains(&e.msg_id) {
                        msg_ids.push(e.msg_id);
                    }
                    if e.waiter_id != 0 {
                        wids.insert(e.waiter_id);
                    }
                }
            }
            let still_active_wids: HashSet<u64> =
                state.pending_hello.values().map(|e| e.waiter_id).collect();
            let waiters: Vec<tokio::sync::oneshot::Sender<()>> = wids
                .into_iter()
                .filter(|wid| !still_active_wids.contains(wid))
                .filter_map(|wid| state.hello_waiters.remove(&wid))
                .collect();
            let mut snaps = Vec::new();
            if let Some(s) = state.find_session_mut(&sender_canon) {
                for rsnap in std::mem::take(&mut s.pending_outbox_reseal_snapshots) {
                    push_unique_reseal_snapshot(&mut snaps, rsnap);
                }
                if let Some(rb) = s.probe_rollback.take() {
                    push_unique_reseal_snapshot(&mut snaps, rb.snapshot);
                }
                if let Some(ref outgoing) = s.session {
                    push_unique_reseal_snapshot(&mut snaps, outgoing.snapshot());
                }
                for prev in &s.previous_sessions {
                    push_unique_reseal_snapshot(&mut snaps, prev.session.snapshot());
                }
            }
            (entry, waiters, msg_ids, snaps)
        };

        let session = entry
            .handshake
            .finish(peer_eph_bytes)
            .map_err(|_| ErrorCode::HashMismatch)?;
        let mut snap = session.snapshot();
        snap.send = direction_for_pair(&self.fingerprint(), &peer_pub.fingerprint);
        let aligned_session = Session::from_snapshot(&snap);

        let target_project = if project_id.is_empty() {
            stored_project.as_str()
        } else {
            project_id
        };
        self.rotate_session_with_fallback(
            &peer_pub,
            target_project,
            &role,
            aligned_session,
            peerpact_store::now_ms(),
        )
        .await?;
        if let Ok(mut state) = self.peer.state.lock() {
            if let Some(s) = state.find_session_mut(&sender_canon) {
                s.rotated_by_reply = true;
            }
        }
        for mid in &removed_msg_ids {
            let _del = sqlx::query("DELETE FROM outbox WHERE msg_id = ? AND acked_at IS NULL")
                .bind(mid)
                .execute(self.store.pool())
                .await;
            self.delete_outbox_revoked_marker(mid).await;
            if let Ok(mut sup) = self.peer.superseded_outbox_msgs.lock() {
                sup.remove(mid);
            }
            if let Ok(mut meta_map) = self.peer.outbox_meta.lock() {
                meta_map.remove(mid);
            }
            if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
                errs.remove(mid);
            }
            if let Ok(mut attempts) = self.peer.hello_relay_attempts.lock() {
                attempts.remove(mid);
            }
        }
        let _purged = self
            .purge_revoked_outbox_rows_locked(enqueue_guard, target_project, &sender_canon)
            .await;
        if !recovery_snaps.is_empty() {
            let _resealed = self
                .reseal_pending_non_hello_outbox_locked(
                    enqueue_guard,
                    target_project,
                    &sender_canon,
                    &recovery_snaps,
                    None,
                    false,
                )
                .await;
        }
        self.save_peer_session(&sender_canon).await?;
        crate::manual_auth::clear_unconfirmed_peer_salts(self, target_project, &sender_canon).await;
        let _synced = self
            .enqueue_local_member_tags_to_locked(enqueue_guard, target_project, &sender_canon)
            .await;
        let _synced_profile = self
            .enqueue_local_node_profile_to_locked(enqueue_guard, target_project, &sender_canon)
            .await;
        self.clear_peer_backoff(&sender_canon).await;
        for tx in waiters {
            let _sent = tx.send(());
        }
        Ok(())
    }

    /// The same as [`Node::send_frame`], under the name the brief uses.
    ///
    /// # Errors
    ///
    /// See [`Node::send_frame`].
    pub async fn broadcast(&self, project_id: &str, body: &PeerFrame) -> Result<usize, ErrorCode> {
        self.send_frame(project_id, body).await
    }

    /// Open and apply one inbound frame.
    ///
    /// Three refusals are distinguishable on purpose: no session is
    /// [`ErrorCode::NotPaired`], a revoked peer is [`ErrorCode::PeerRevoked`], and a
    /// bad signature or AEAD tag is [`ErrorCode::HashMismatch`]. A caller that
    /// collapsed them would not be able to tell "pair first" from "someone is trying
    /// to forge frames".
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Killed`] when the kill switch is engaged,
    /// [`ErrorCode::ConsentRequired`] when the sender's role is invalid or
    /// forbidden for the frame kind, [`ErrorCode::RateLimited`] when the peer
    /// exceeds the per-minute or per-hour quota, the session errors above, and
    /// whatever [`sync::apply`] reports when a body is malformed or its blob
    /// escapes the workspace.
    pub async fn handle_inbound_frame(
        &self,
        frame: &SealedFrame,
    ) -> Result<InboundOutcome, ErrorCode> {
        let key = frame.header.sender.trim().to_ascii_lowercase();
        let lock = self.inbound_peer_lock(&key);
        let _guard = lock.lock().await;
        HELD_INBOUND_PEER_LOCKS
            .scope(
                std::cell::RefCell::new(HashSet::from([key])),
                self.handle_inbound_frame_inner(frame),
            )
            .await
    }

    async fn handle_inbound_frame_inner(
        &self,
        frame: &SealedFrame,
    ) -> Result<InboundOutcome, ErrorCode> {
        if self.kill_switch.is_engaged() {
            return Err(ErrorCode::Killed);
        }
        let sender = frame.header.sender.clone();
        let rollback = self.peer.state.lock().ok().and_then(|state| {
            state
                .find_session(&sender)
                .map(InboundSessionRollback::capture)
        });
        let own = self.fingerprint();
        let now_ms = peerpact_store::now_ms();
        let needs_initial_enqueue_lock = frame.header.kind == peerpact_proto::FrameKind::Hello
            || self.peer.state.lock().ok().is_some_and(|st| {
                st.find_session(&sender).is_some_and(|s| {
                    !s.candidate_sessions.is_empty()
                        || s.unconfirmed_candidate_spec.is_some()
                        || s.probe_rollback.is_some()
                        || !s.pending_outbox_reseal_snapshots.is_empty()
                })
            });
        let mut enqueue_guard_opt = if needs_initial_enqueue_lock {
            Some(self.peer.outbox_enqueue_lock.lock().await)
        } else {
            None
        };
        // The cipher and the pin are read under the lock, then the lock is dropped
        // before any await. `Session` is not `Clone`, so the opened result is what
        // leaves the critical section — never the guard.
        let mut open_revision: Option<u64> = None;
        let mut opened_identity: Option<PublicIdentity> = None;
        struct OpenedLoopData {
            opened: crate::peer::frame::OpenedFrame,
            opened_prev_hello_id: Option<u64>,
            ignore_prev_hello: bool,
            role_str: String,
            session_project: String,
            promoted_meta: Option<PromotedCandidateMeta>,
            confirmed_meta: Option<PromotedCandidateMeta>,
            new_epoch_opt: Option<u64>,
            stale_hello_msg_ids: Vec<String>,
            stale_hello_waiters: Vec<u64>,
            update_hello_outbox_blobs: Vec<(String, Vec<u8>)>,
            cleared_candidates_on_primary: bool,
            matched_session_key_digest: String,
            matched_peer_signing_key: String,
        }
        enum OpenLoopExit {
            Opened(Box<OpenedLoopData>),
            Retransmit {
                peer_identity: PublicIdentity,
                role_str: String,
                session_project: String,
                candidate_key_digests: Vec<String>,
            },
        }
        let open_exit = loop {
            let step = {
                let Ok(mut state) = self.peer.state.lock() else {
                    return Err(ErrorCode::NotPaired);
                };
                let Some(session) = state.find_session_mut_untracked(&sender) else {
                    return Err(ErrorCode::NotPaired);
                };
                let has_transition_state = !session.candidate_sessions.is_empty()
                    || session.unconfirmed_candidate_spec.is_some()
                    || session.probe_rollback.is_some()
                    || !session.pending_outbox_reseal_snapshots.is_empty();
                if enqueue_guard_opt.is_none() && has_transition_state {
                    None
                } else {
                    let peer_identity = session.identity.clone();
                    let session_state = session.state;
                    let role_str = session.role.clone();
                    let session_project = session.project_id.clone();

                    session
                        .previous_sessions
                        .retain(|prev| prev.grace_until_ms.is_none_or(|until| until > now_ms));

                    let Some(cipher) = session.session.as_mut() else {
                        return Err(match session_state {
                            SessionState::Revoked => ErrorCode::PeerRevoked,
                            _ => ErrorCode::NotPaired,
                        });
                    };
                    let opened_tuple = match crate::peer::frame::open_frame_allow_hello_forward_gap(
                        cipher,
                        session_state,
                        &peer_identity,
                        &own,
                        frame,
                    ) {
                        Ok(opened) => {
                            let matched_key_digest =
                                crate::inbound_receipt::session_recv_key_commitment(cipher);
                            let matched_signing_key =
                                peer_identity.signing_key.trim().to_ascii_lowercase();
                            for prev in &mut session.previous_sessions {
                                if prev.grace_until_ms.is_none() {
                                    prev.grace_until_ms =
                                        Some(now_ms.saturating_add(PREVIOUS_SESSION_GRACE_MS));
                                }
                            }
                            if opened.header.project_id == session_project {
                                let confirmed_spec = session.unconfirmed_candidate_spec.take();
                                let confirmed_rb = session.probe_rollback.take();
                                let had_candidates = !session.candidate_sessions.is_empty()
                                    || confirmed_spec.is_some()
                                    || confirmed_rb.is_some();
                                session.candidate_sessions.clear();
                                let primary_epochs = if had_candidates {
                                    let old_epoch = session.session_epoch;
                                    session.session_epoch = old_epoch.saturating_add(1);
                                    let new_epoch = session.session_epoch;
                                    if let Some(rb) = confirmed_rb {
                                        push_unique_reseal_snapshot(
                                            &mut session.pending_outbox_reseal_snapshots,
                                            rb.snapshot,
                                        );
                                    }
                                    for prev in &session.previous_sessions {
                                        push_unique_reseal_snapshot(
                                            &mut session.pending_outbox_reseal_snapshots,
                                            prev.session.snapshot(),
                                        );
                                    }
                                    Some((old_epoch, new_epoch))
                                } else {
                                    None
                                };
                                let confirmed_meta =
                                    confirmed_spec.map(|spec| PromotedCandidateMeta {
                                        peer_fp: sender.clone(),
                                        spec,
                                    });
                                let cleared_only = had_candidates && confirmed_meta.is_none();
                                let new_epoch = primary_epochs.map(|(_, ne)| ne);
                                // Pending Hello epochs advance only after a
                                // non-transient apply outcome.
                                OpenLoopExit::Opened(Box::new(OpenedLoopData {
                                    opened,
                                    opened_prev_hello_id: None,
                                    ignore_prev_hello: false,
                                    role_str,
                                    session_project,
                                    promoted_meta: None,
                                    confirmed_meta,
                                    new_epoch_opt: new_epoch,
                                    stale_hello_msg_ids: Vec::new(),
                                    stale_hello_waiters: Vec::new(),
                                    update_hello_outbox_blobs: Vec::new(),
                                    cleared_candidates_on_primary: cleared_only,
                                    matched_session_key_digest: matched_key_digest,
                                    matched_peer_signing_key: matched_signing_key,
                                }))
                            } else {
                                OpenLoopExit::Opened(Box::new(OpenedLoopData {
                                    opened,
                                    opened_prev_hello_id: None,
                                    ignore_prev_hello: false,
                                    role_str,
                                    session_project,
                                    promoted_meta: None,
                                    confirmed_meta: None,
                                    new_epoch_opt: None,
                                    stale_hello_msg_ids: Vec::new(),
                                    stale_hello_waiters: Vec::new(),
                                    update_hello_outbox_blobs: Vec::new(),
                                    cleared_candidates_on_primary: false,
                                    matched_session_key_digest: matched_key_digest,
                                    matched_peer_signing_key: matched_signing_key,
                                }))
                            }
                        }
                        Err(ErrorCode::HashMismatch) => {
                            let mut fallback_opened = None;
                            for (rev_idx, prev) in
                                session.previous_sessions.iter_mut().rev().enumerate()
                            {
                                match open_frame(
                                    &mut prev.session,
                                    session_state,
                                    &peer_identity,
                                    &own,
                                    frame,
                                ) {
                                    Ok(opened) => {
                                        let key_digest =
                                            crate::inbound_receipt::session_recv_key_commitment(
                                                &prev.session,
                                            );
                                        fallback_opened =
                                            Some((opened, prev.prev_id, rev_idx, key_digest));
                                        break;
                                    }
                                    Err(ErrorCode::HashMismatch) => continue,
                                    Err(other) => return Err(other),
                                }
                            }
                            if let Some((opened, prev_id, rev_idx, matched_key_digest)) =
                                fallback_opened
                            {
                                let matched_signing_key =
                                    peer_identity.signing_key.trim().to_ascii_lowercase();
                                let (prev_hello_id, ignore_hello) = match &opened.body {
                                    PeerFrame::Hello { signature, .. } => {
                                        if signature.starts_with("v2:init:") {
                                            let is_unconfirmed = session.is_unconfirmed_candidate();
                                            let primary_unconfirmed = session
                                                .session
                                                .as_ref()
                                                .is_some_and(|s| s.received() == 0);
                                            let cur_epoch = session.session_epoch;
                                            let rot_reply = session.rotated_by_reply;
                                            let idx = session.previous_sessions.len() - 1 - rev_idx;
                                            let prev_ignored =
                                                session.previous_sessions[idx].prev_hello_ignored;
                                            let has_cur_pending =
                                                state.pending_hello.iter().any(|((fp, _), e)| {
                                                    fp.eq_ignore_ascii_case(&sender)
                                                        && e.session_epoch == cur_epoch
                                                });
                                            if (is_unconfirmed
                                                || (prev_ignored && primary_unconfirmed))
                                                && !rot_reply
                                                && !has_cur_pending
                                            {
                                                (Some(prev_id), false)
                                            } else {
                                                if let Some(sess_mut) =
                                                    state.find_session_mut(&sender)
                                                {
                                                    if let Some(prev_mut) =
                                                        sess_mut.previous_sessions.get_mut(idx)
                                                    {
                                                        prev_mut.prev_hello_ignored = true;
                                                    }
                                                }
                                                (None, true)
                                            }
                                        } else if let Some(nonce) = signature
                                            .strip_prefix("v2:reply:")
                                            .and_then(|r| r.split(':').next())
                                        {
                                            let has_matching_pending =
                                                state.pending_hello.iter().any(|((fp, n), _)| {
                                                    fp.eq_ignore_ascii_case(&sender) && n == nonce
                                                });
                                            (None, !has_matching_pending)
                                        } else {
                                            (None, true)
                                        }
                                    }
                                    _ => (None, false),
                                };
                                OpenLoopExit::Opened(Box::new(OpenedLoopData {
                                    opened,
                                    opened_prev_hello_id: prev_hello_id,
                                    ignore_prev_hello: ignore_hello,
                                    role_str,
                                    session_project,
                                    promoted_meta: None,
                                    confirmed_meta: None,
                                    new_epoch_opt: None,
                                    stale_hello_msg_ids: Vec::new(),
                                    stale_hello_waiters: Vec::new(),
                                    update_hello_outbox_blobs: Vec::new(),
                                    cleared_candidates_on_primary: false,
                                    matched_session_key_digest: matched_key_digest,
                                    matched_peer_signing_key: matched_signing_key,
                                }))
                            } else {
                                let mut cand_match = None;
                                for (idx, cand) in session.candidate_sessions.iter_mut().enumerate()
                                {
                                    let before_snap = cand.session.snapshot();
                                    let cand_project = cand.spec.project_id.clone();
                                    match crate::peer::frame::open_frame_allow_hello_forward_gap(
                                        &mut cand.session,
                                        session_state,
                                        &peer_identity,
                                        &own,
                                        frame,
                                    ) {
                                        Ok(opened) => {
                                            if opened.header.project_id == cand_project {
                                                let key_digest =
                                                    crate::inbound_receipt::session_recv_key_commitment(
                                                        &cand.session,
                                                    );
                                                cand_match = Some((idx, opened, key_digest));
                                                break;
                                            }
                                            cand.session = Session::from_snapshot(&before_snap);
                                        }
                                        Err(ErrorCode::HashMismatch) => continue,
                                        Err(other) => {
                                            cand.session = Session::from_snapshot(&before_snap);
                                            return Err(other);
                                        }
                                    }
                                }
                                let Some((idx, opened, matched_key_digest)) = cand_match else {
                                    if frame.header.kind == peerpact_proto::FrameKind::Hello
                                        || session_state != SessionState::Established
                                    {
                                        return Err(ErrorCode::HashMismatch);
                                    }
                                    let mut candidate_key_digests = Vec::new();
                                    if let Some(ref primary_s) = session.session {
                                        if frame.direction_tag == primary_s.recv_direction().tag()
                                            && frame.counter < primary_s.received()
                                        {
                                            candidate_key_digests.push(
                                                crate::inbound_receipt::session_recv_key_commitment(
                                                    primary_s,
                                                ),
                                            );
                                        }
                                    }
                                    for prev in &session.previous_sessions {
                                        if frame.direction_tag
                                            == prev.session.recv_direction().tag()
                                            && frame.counter < prev.session.received()
                                        {
                                            candidate_key_digests.push(
                                                crate::inbound_receipt::session_recv_key_commitment(
                                                    &prev.session,
                                                ),
                                            );
                                        }
                                    }
                                    if candidate_key_digests.is_empty() {
                                        return Err(ErrorCode::HashMismatch);
                                    }
                                    break OpenLoopExit::Retransmit {
                                        peer_identity,
                                        role_str,
                                        session_project,
                                        candidate_key_digests,
                                    };
                                };
                                let matched_signing_key =
                                    peer_identity.signing_key.trim().to_ascii_lowercase();
                                let cand = session.candidate_sessions.remove(idx);
                                session.candidate_sessions.clear();
                                let was_unconfirmed =
                                    session.unconfirmed_candidate_spec.take().is_some();
                                let taken_rb = session.probe_rollback.take();
                                let outgoing = session.session.take();
                                session.rotated_by_reply = false;
                                if let Some(rb) = taken_rb {
                                    push_unique_reseal_snapshot(
                                        &mut session.pending_outbox_reseal_snapshots,
                                        rb.snapshot,
                                    );
                                }
                                if let Some(ref out_s) = outgoing {
                                    push_unique_reseal_snapshot(
                                        &mut session.pending_outbox_reseal_snapshots,
                                        out_s.snapshot(),
                                    );
                                }
                                for prev in &session.previous_sessions {
                                    push_unique_reseal_snapshot(
                                        &mut session.pending_outbox_reseal_snapshots,
                                        prev.session.snapshot(),
                                    );
                                }
                                if cand.spec.retain_primary_on_promote && !was_unconfirmed {
                                    if let Some(prev_sess) = outgoing {
                                        let prev_id = self.alloc_prev_session_id();
                                        session.previous_sessions.push(PreviousSession {
                                            session: prev_sess,
                                            grace_until_ms: None,
                                            prev_id,
                                            prev_hello_ignored: false,
                                        });
                                        if session.previous_sessions.len() > MAX_PREVIOUS_SESSIONS {
                                            let excess = session.previous_sessions.len()
                                                - MAX_PREVIOUS_SESSIONS;
                                            session.previous_sessions.drain(..excess);
                                        }
                                    }
                                }
                                session.session = Some(cand.session);
                                session.project_id = cand.spec.project_id.clone();
                                session.role = cand.spec.role.clone();
                                session.session_epoch = session.session_epoch.saturating_add(1);
                                let new_epoch = session.session_epoch;
                                let promoted_role = session.role.clone();
                                let promoted_project = session.project_id.clone();
                                let meta = PromotedCandidateMeta {
                                    peer_fp: sender.clone(),
                                    spec: cand.spec,
                                };
                                let stale_keys: Vec<(String, String)> = state
                                    .pending_hello
                                    .iter()
                                    .filter(|((fp, _), e)| {
                                        fp.eq_ignore_ascii_case(&sender)
                                            && e.session_epoch < new_epoch
                                    })
                                    .map(|(k, _)| k.clone())
                                    .collect();
                                let mut stale_msg_ids = Vec::with_capacity(stale_keys.len());
                                let mut stale_wids = HashSet::new();
                                let mut update_blobs = Vec::new();
                                let promoted_key = (
                                    meta.spec.peer_salt_hex.clone(),
                                    meta.spec.own_salt_hex.clone(),
                                );
                                for k in stale_keys {
                                    let Some(e) = state.pending_hello.get(&k) else {
                                        continue;
                                    };
                                    let keep = matches!(opened.body, PeerFrame::Hello { .. })
                                        && e.probe_key.as_ref() == Some(&promoted_key);
                                    if keep {
                                        if let Some(ref bytes) = e.cached_probe_bytes {
                                            update_blobs.push((e.msg_id.clone(), bytes.clone()));
                                        }
                                        continue;
                                    }
                                    if !e.msg_id.is_empty() && !stale_msg_ids.contains(&e.msg_id) {
                                        stale_msg_ids.push(e.msg_id.clone());
                                    }
                                    if e.waiter_id != 0 {
                                        stale_wids.insert(e.waiter_id);
                                    }
                                }
                                let stale_waiters: Vec<u64> = stale_wids.into_iter().collect();
                                OpenLoopExit::Opened(Box::new(OpenedLoopData {
                                    opened,
                                    opened_prev_hello_id: None,
                                    ignore_prev_hello: false,
                                    role_str: promoted_role,
                                    session_project: promoted_project,
                                    promoted_meta: Some(meta),
                                    confirmed_meta: None,
                                    new_epoch_opt: Some(new_epoch),
                                    stale_hello_msg_ids: stale_msg_ids,
                                    stale_hello_waiters: stale_waiters,
                                    update_hello_outbox_blobs: update_blobs,
                                    cleared_candidates_on_primary: false,
                                    matched_session_key_digest: matched_key_digest,
                                    matched_peer_signing_key: matched_signing_key,
                                }))
                            }
                        }
                        Err(other) => return Err(other),
                    };
                    opened_identity = Some(peer_identity);
                    open_revision = Some(state.bump_session_revision(&sender));
                    Some(opened_tuple)
                }
            };
            if let Some(res) = step {
                break res;
            }
            enqueue_guard_opt = Some(self.peer.outbox_enqueue_lock.lock().await);
        };

        let (
            opened,
            opened_prev_hello_id,
            ignore_prev_hello,
            role_str,
            session_project,
            promoted_meta,
            confirmed_meta,
            new_epoch_opt,
            stale_hello_msg_ids,
            stale_hello_waiters,
            update_hello_outbox_blobs,
            cleared_candidates_on_primary,
            matched_session_key_digest,
            matched_peer_signing_key,
        ) = match open_exit {
            OpenLoopExit::Opened(data) => {
                let OpenedLoopData {
                    opened,
                    opened_prev_hello_id,
                    ignore_prev_hello,
                    role_str,
                    session_project,
                    promoted_meta,
                    confirmed_meta,
                    new_epoch_opt,
                    stale_hello_msg_ids,
                    stale_hello_waiters,
                    update_hello_outbox_blobs,
                    cleared_candidates_on_primary,
                    matched_session_key_digest,
                    matched_peer_signing_key,
                } = *data;
                (
                    opened,
                    opened_prev_hello_id,
                    ignore_prev_hello,
                    role_str,
                    session_project,
                    promoted_meta,
                    confirmed_meta,
                    new_epoch_opt,
                    stale_hello_msg_ids,
                    stale_hello_waiters,
                    update_hello_outbox_blobs,
                    cleared_candidates_on_primary,
                    matched_session_key_digest,
                    matched_peer_signing_key,
                )
            }
            OpenLoopExit::Retransmit {
                peer_identity,
                role_str,
                session_project,
                candidate_key_digests,
            } => {
                self.kill_switch.guard().map_err(|_| ErrorCode::Killed)?;
                // A committed-frame replay must obey the same current durable
                // project membership as a freshly opened frame.
                let role_str = self
                    .checked_durable_peer_role(&session_project, &peer_identity)
                    .await?
                    .unwrap_or(role_str);
                crate::roster::enforce_node_boundary(self, &session_project, &peer_identity)
                    .await?;
                crate::inbound_receipt::verify_committed_receipt(
                    &self.store,
                    frame,
                    &own,
                    &peer_identity,
                    &role_str,
                    &session_project,
                    &candidate_key_digests,
                    &self.rate_limiter,
                    peerpact_store::now_ms(),
                )
                .await?;
                self.touch_peer_last_seen(&session_project, &sender).await;
                let has_retry_backoff =
                    self.peer
                        .outbox_retry_until_ms
                        .lock()
                        .ok()
                        .is_some_and(|cooldowns| {
                            cooldowns
                                .keys()
                                .any(|k| k.trim().eq_ignore_ascii_case(&sender))
                        });
                if self.is_peer_delivery_offline(&sender)
                    || self.peer_transport_path(&session_project, &sender) == "offline_outbox"
                    || has_retry_backoff
                {
                    self.clear_peer_backoff(&sender).await;
                }
                return Ok(InboundOutcome::ignored(
                    "duplicate already-committed frame acknowledged",
                ));
            }
        };

        #[cfg(test)]
        if let Some((opened, resume)) = self
            .peer
            .test_inbound_after_open_barrier
            .lock()
            .ok()
            .and_then(|mut barrier| barrier.take())
        {
            let _opened = opened.send(());
            let _resumed = resume.await;
        }

        let is_hello_body = matches!(opened.body, PeerFrame::Hello { .. });
        if enqueue_guard_opt.is_none()
            && (promoted_meta.is_some() || confirmed_meta.is_some() || is_hello_body)
        {
            enqueue_guard_opt = Some(self.peer.outbox_enqueue_lock.lock().await);
        }

        let promoted_cleanup_max_rowid = if promoted_meta.is_some() && new_epoch_opt.is_some() {
            // `apply_hello` can enqueue a fresh v2:reply. Bound stale-Hello cleanup
            // to rows that existed before apply so the new reply is never mistaken
            // for an orphaned initiator (replies have no pending_hello entry).
            sqlx::query_scalar::<_, i64>(
                "SELECT COALESCE(MAX(rowid), 0) FROM outbox
                 WHERE acked_at IS NULL AND LOWER(peer_fp) = LOWER(?)",
            )
            .bind(&sender)
            .fetch_one(self.store.pool())
            .await
            .ok()
        } else {
            None
        };

        let storage_rollback = std::sync::atomic::AtomicBool::new(false);
        let apply_res: Result<InboundOutcome, ErrorCode> = async {
            let role_check = match opened_identity.as_ref() {
                Some(identity) => {
                    self.checked_durable_peer_role(&session_project, identity)
                        .await
                }
                None => Err(ErrorCode::NotPaired),
            };
            let (role_str, auth_res) = match role_check {
                Ok(durable_role) => {
                    let role_str = durable_role.unwrap_or_else(|| role_str.clone());
                    let auth = PeerRole::parse(&role_str).and_then(|role| {
                        authorize(
                            role,
                            &opened.body,
                            &opened.header.project_id,
                            &session_project,
                            &self.kill_switch,
                        )
                    });
                    let auth = if auth.is_ok()
                        && !matches!(
                            &opened.body,
                            PeerFrame::Telemetry { kind, .. }
                                if kind == crate::roster::MEMBERSHIP_RECORD_KIND
                        ) {
                        if let Some(identity) = opened_identity.as_ref() {
                            crate::roster::enforce_node_boundary(self, &session_project, identity)
                                .await
                        } else {
                            Err(ErrorCode::NotPaired)
                        }
                    } else {
                        auth
                    };
                    (role_str, auth)
                }
                Err(code) => (role_str.clone(), Err(code)),
            };
            let (kind_label, ch_opt, ref_opt, summary_base, tags) = frame_flow_meta(&opened.body);
            if let Err(code) = auth_res {
                let detail = json!({
                    "sender": sender,
                    "role": role_str,
                    "session_project": session_project,
                    "header_project": opened.header.project_id,
                    "frame_project": opened.body.project_id(),
                    "code": code.as_str(),
                })
                .to_string();
                if let Err(err) = self
                    .store
                    .audit(
                        "peer",
                        "frame.authorize",
                        Some(&sender),
                        AuditResult::Denied,
                        Some(&detail),
                    )
                    .await
                {
                    tracing::warn!(
                        error = %err,
                        sender = %sender,
                        "failed to record denied frame audit"
                    );
                }
                let evidence = if matches!(
                    code,
                    ErrorCode::RateLimited | ErrorCode::Killed | ErrorCode::LeaseHeld
                ) {
                    DeliveryEvidence::DeferredLocal
                } else {
                    DeliveryEvidence::RecipientRejectedLocal
                };
                self.record_flow_event_with_evidence(
                    &session_project,
                    "frame_denied",
                    &sender,
                    Some(&self.device_fp),
                    ch_opt.as_deref(),
                    &format!("{kind_label}: {} ({})", evidence.label(), code.as_str()),
                    ref_opt.as_deref(),
                    self.peer_transport_path(&session_project, &sender),
                    Vec::new(),
                    Some(evidence),
                );
                return Err(code);
            }
            self.touch_peer_last_seen(&session_project, &sender).await;
            let has_retry_backoff =
                self.peer
                    .outbox_retry_until_ms
                    .lock()
                    .ok()
                    .is_some_and(|cooldowns| {
                        cooldowns
                            .keys()
                            .any(|k| k.trim().eq_ignore_ascii_case(&sender))
                    });
            if is_hello_body
                || self.is_peer_delivery_offline(&sender)
                || self.peer_transport_path(&session_project, &sender) == "offline_outbox"
                || has_retry_backoff
            {
                self.clear_peer_backoff(&sender).await;
            }
            if ignore_prev_hello {
                return Ok(InboundOutcome::ignored(
                    "superseded hello frame on previous session ignored",
                ));
            }
            let wake_auth =
                opened_identity
                    .clone()
                    .map(|identity| crate::direct_wake::AuthenticatedBoard {
                        identity,
                        role: role_str.clone(),
                        project_id: session_project.clone(),
                        frame_digest: blake3::hash(frame.signature.as_bytes())
                            .to_hex()
                            .to_string(),
                    });
            let file_bulk = match &opened.body {
                PeerFrame::Artifact { project_id, packet } => {
                    crate::artifact_transfer::admit_bulk(
                        self,
                        project_id,
                        packet,
                        wake_auth.as_ref(),
                    )
                    .await?
                }
                _ => false,
            };
            if !is_hello_body && !file_bulk {
                self.rate_limiter
                    .admit(&sender, &session_project, peerpact_store::now_ms())
                    .map_err(|_| {
                        if matches!(
                            &opened.body,
                            PeerFrame::Probe { .. } | PeerFrame::ProbeAck { .. }
                        ) {
                            tracing::debug!(probe_stage = "receiver_quota", "probe rate limited");
                        }
                        ErrorCode::RateLimited
                    })?;
            }
            let outcome = match sync::apply_with_prev_hello_locked(
                self,
                &sender,
                &opened.body,
                opened_prev_hello_id,
                enqueue_guard_opt.as_ref(),
                wake_auth.as_ref(),
                Some(&storage_rollback),
            )
            .await
            {
                Ok(out) => out,
                Err(ErrorCode::NotPaired)
                    if matches!(
                        &opened.body,
                        PeerFrame::Hello { signature, .. } if signature.starts_with("v2:reply:")
                    ) && self.kill_switch.guard().is_ok() =>
                {
                    let _queued = if let Some(ref eg) = enqueue_guard_opt {
                        self.enqueue_stale_reply_rekey_locked(eg, &session_project, &sender)
                            .await
                    } else {
                        self.enqueue_stale_reply_rekey(&session_project, &sender)
                            .await
                    };
                    return Ok(InboundOutcome::ignored(
                        "stale hello v2 reply triggered fresh rekey",
                    ));
                }
                Err(code) => {
                    let evidence = if matches!(
                        code,
                        ErrorCode::RateLimited | ErrorCode::Killed | ErrorCode::LeaseHeld
                    ) {
                        DeliveryEvidence::DeferredLocal
                    } else {
                        DeliveryEvidence::RecipientRejectedLocal
                    };
                    self.record_flow_event_with_evidence(
                        &session_project,
                        if evidence == DeliveryEvidence::DeferredLocal {
                            "frame_deferred"
                        } else {
                            "frame_denied"
                        },
                        &sender,
                        Some(&self.device_fp),
                        ch_opt.as_deref(),
                        &format!("{summary_base}: {} ({})", evidence.label(), code.as_str()),
                        ref_opt.as_deref(),
                        self.peer_transport_path(&session_project, &sender),
                        Vec::new(),
                        Some(evidence),
                    );
                    return Err(code);
                }
            };
            if !matches!(opened.body, PeerFrame::MemberTags { .. }) {
                let evidence = DeliveryEvidence::inbound(&outcome);
                self.record_flow_event_with_evidence(
                    &session_project,
                    "frame_received",
                    &sender,
                    Some(&self.device_fp),
                    ch_opt.as_deref(),
                    &format!("{summary_base}: {}", evidence.label()),
                    ref_opt.as_deref(),
                    self.peer_transport_path(&session_project, &sender),
                    tags,
                    Some(evidence),
                );
            }
            Ok(outcome)
        }
        .await;

        let transient_failure = matches!(
            &apply_res,
            Err(ErrorCode::RateLimited | ErrorCode::Killed | ErrorCode::LeaseHeld)
        ) || (matches!(&apply_res, Err(ErrorCode::HashMismatch))
            && storage_rollback.load(std::sync::atomic::Ordering::Relaxed)
            && !is_hello_body
            && promoted_meta.is_none()
            && confirmed_meta.is_none());
        if !transient_failure {
            if let Some(new_epoch) = new_epoch_opt {
                let promoted_key = promoted_meta.as_ref().map(|meta| {
                    (
                        meta.spec.peer_salt_hex.clone(),
                        meta.spec.own_salt_hex.clone(),
                    )
                });
                let mut completed_waiters = Vec::new();
                if let Ok(mut state) = self.peer.state.lock() {
                    if promoted_meta.is_some() {
                        state.pending_hello.retain(|(fp, _), entry| {
                            if !fp.eq_ignore_ascii_case(&sender) || entry.session_epoch >= new_epoch
                            {
                                return true;
                            }
                            if is_hello_body && entry.probe_key.as_ref() == promoted_key.as_ref() {
                                entry.session_epoch = new_epoch;
                                true
                            } else {
                                false
                            }
                        });
                    } else {
                        for ((fp, _), entry) in &mut state.pending_hello {
                            if fp.eq_ignore_ascii_case(&sender) && entry.session_epoch < new_epoch {
                                entry.session_epoch = new_epoch;
                            }
                        }
                    }
                    for waiter_id in stale_hello_waiters {
                        if let Some(waiter) = state.hello_waiters.remove(&waiter_id) {
                            completed_waiters.push(waiter);
                        }
                    }
                }
                for waiter in completed_waiters {
                    let _sent = waiter.send(());
                }
            }
            if !stale_hello_msg_ids.is_empty() {
                if let Ok(mut superseded) = self.peer.superseded_outbox_msgs.lock() {
                    if superseded.len() > 1024 {
                        superseded.clear();
                    }
                    for msg_id in &stale_hello_msg_ids {
                        superseded.insert(msg_id.clone());
                    }
                }
            }
            if apply_res.is_ok()
                && frame.header.kind != peerpact_proto::FrameKind::Hello
                && frame.header.kind == opened.body.kind()
                && !is_hello_body
                && !ignore_prev_hello
            {
                if let Ok(frame_digest) = crate::inbound_receipt::committed_frame_digest(frame) {
                    let (durable_board_msg_id, durable_task_id) =
                        crate::inbound_receipt::durable_ids_for_frame(&opened.body);
                    let receipt = crate::inbound_receipt::CommittedFrameReceipt {
                        frame_digest,
                        sender_fp: sender.trim().to_ascii_lowercase(),
                        recipient_fp: own.to_hex().to_ascii_lowercase(),
                        project_id: session_project.clone(),
                        peer_signing_key: matched_peer_signing_key,
                        session_key_digest: matched_session_key_digest,
                        counter: frame.counter,
                        kind: frame.header.kind,
                        durable_board_msg_id,
                        durable_task_id,
                        committed_at_ms: peerpact_store::now_ms(),
                    };
                    if let Err(code) =
                        crate::inbound_receipt::record_committed_receipt(&self.store, receipt).await
                    {
                        tracing::warn!(
                            code = code.as_str(),
                            sender = %sender,
                            counter = frame.counter,
                            "failed to persist committed inbound frame receipt"
                        );
                    }
                }
            }
            if promoted_meta.is_some() || confirmed_meta.is_some() {
                if let Some(ref eg) = enqueue_guard_opt {
                    if let Err(code) = self.save_peer_session(&sender).await {
                        tracing::debug!(
                            code = code.as_str(),
                            sender = %sender,
                            "failed to persist peer session after candidate transition"
                        );
                    }
                    if let Some(meta) = promoted_meta.as_ref().or(confirmed_meta.as_ref()) {
                        if let Err(err) =
                            crate::manual_auth::commit_promoted_candidate_metadata(self, meta).await
                        {
                            tracing::debug!(
                                sender = %sender,
                                error = %err,
                                "failed to commit promoted candidate salt metadata"
                            );
                        }
                    }
                    for stale_mid in &stale_hello_msg_ids {
                        let _del =
                            sqlx::query("DELETE FROM outbox WHERE msg_id = ? AND acked_at IS NULL")
                                .bind(stale_mid)
                                .execute(self.store.pool())
                                .await;
                        self.delete_outbox_revoked_marker(stale_mid).await;
                        if let Ok(mut sup) = self.peer.superseded_outbox_msgs.lock() {
                            sup.remove(stale_mid);
                        }
                        if let Ok(mut meta_map) = self.peer.outbox_meta.lock() {
                            meta_map.remove(stale_mid);
                        }
                        if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
                            errs.remove(stale_mid);
                        }
                        if let Ok(mut attempts) = self.peer.hello_relay_attempts.lock() {
                            attempts.remove(stale_mid);
                        }
                    }
                    for (kept_mid, probe_bytes) in &update_hello_outbox_blobs {
                        let _upd = sqlx::query(
                            "UPDATE outbox SET frame_blob = ?, attempts = 0
                             WHERE msg_id = ? AND acked_at IS NULL",
                        )
                        .bind(probe_bytes)
                        .bind(kept_mid)
                        .execute(self.store.pool())
                        .await;
                    }
                    if let (Some(new_epoch), Some(max_rowid)) = (
                        new_epoch_opt.filter(|_| promoted_meta.is_some()),
                        promoted_cleanup_max_rowid,
                    ) {
                        use sqlx::Row;
                        let active_hello_msg_ids: HashSet<String> = self
                            .peer
                            .state
                            .lock()
                            .ok()
                            .map(|st| {
                                st.pending_hello
                                    .iter()
                                    .filter(|((fp, _), e)| {
                                        fp.eq_ignore_ascii_case(&sender)
                                            && e.session_epoch >= new_epoch
                                    })
                                    .map(|(_, e)| e.msg_id.clone())
                                    .collect()
                            })
                            .unwrap_or_default();
                        if let Ok(rows) = sqlx::query(
                            "SELECT msg_id, frame_blob FROM outbox
                             WHERE acked_at IS NULL AND LOWER(peer_fp) = LOWER(?)
                               AND rowid <= ?",
                        )
                        .bind(&sender)
                        .bind(max_rowid)
                        .fetch_all(self.store.pool())
                        .await
                        {
                            for row in rows {
                                let Ok(mid) = row.try_get::<String, _>("msg_id") else {
                                    continue;
                                };
                                if active_hello_msg_ids.contains(&mid) {
                                    continue;
                                }
                                let Ok(blob) = row.try_get::<Vec<u8>, _>("frame_blob") else {
                                    continue;
                                };
                                if serde_json::from_slice::<SealedFrame>(&blob).is_ok_and(|s| {
                                    s.header.kind == peerpact_proto::FrameKind::Hello
                                }) {
                                    let _del = sqlx::query(
                                        "DELETE FROM outbox WHERE msg_id = ? AND acked_at IS NULL",
                                    )
                                    .bind(&mid)
                                    .execute(self.store.pool())
                                    .await;
                                    self.delete_outbox_revoked_marker(&mid).await;
                                    if let Ok(mut sup) = self.peer.superseded_outbox_msgs.lock() {
                                        sup.remove(&mid);
                                    }
                                    if let Ok(mut meta_map) = self.peer.outbox_meta.lock() {
                                        meta_map.remove(&mid);
                                    }
                                    if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
                                        errs.remove(&mid);
                                    }
                                    if let Ok(mut attempts) = self.peer.hello_relay_attempts.lock()
                                    {
                                        attempts.remove(&mid);
                                    }
                                }
                            }
                        }
                    }
                    let _purged = self
                        .purge_revoked_outbox_rows_locked(eg, &session_project, &sender)
                        .await;
                    if !is_hello_body {
                        let _resealed = self
                            .flush_remaining_reseal_snapshots_locked(eg, &session_project, &sender)
                            .await;
                    }
                }
                if !is_hello_body {
                    enqueue_guard_opt = None;
                }
            } else {
                if let Err(code) = self.save_peer_session(&sender).await {
                    tracing::debug!(
                        code = code.as_str(),
                        sender = %sender,
                        "failed to persist peer session after opening frame"
                    );
                }
                if cleared_candidates_on_primary {
                    crate::manual_auth::clear_unconfirmed_peer_salts(
                        self,
                        &session_project,
                        &sender,
                    )
                    .await;
                }
                if !is_hello_body {
                    if let Some(ref eg) = enqueue_guard_opt {
                        let _resealed = self
                            .flush_remaining_reseal_snapshots_locked(eg, &session_project, &sender)
                            .await;
                    }
                    enqueue_guard_opt = None;
                }
            }
        }
        if transient_failure {
            if let Some(rollback) = rollback {
                let restored = self.peer.state.lock().ok().is_some_and(|mut state| {
                    if Some(state.session_revision(&sender)) != open_revision {
                        return false;
                    }
                    state
                        .find_session_mut_untracked(&sender)
                        .is_some_and(|session| {
                            rollback.restore(session);
                            true
                        })
                });
                if restored {
                    if let Err(code) = self.save_peer_session(&sender).await {
                        tracing::warn!(
                            code = code.as_str(),
                            sender = %sender,
                            "failed to persist rolled-back peer session after transient inbound rejection"
                        );
                    }
                }
            }
        } else if let Some(ref eg) = enqueue_guard_opt {
            let _resealed = self
                .flush_remaining_reseal_snapshots_locked(eg, &session_project, &sender)
                .await;
        }
        drop(enqueue_guard_opt);
        apply_res
    }

    fn peer_session_epoch(&self, peer_fp: &str) -> u64 {
        self.peer
            .state
            .lock()
            .ok()
            .and_then(|st| st.find_session(peer_fp).map(|s| s.session_epoch))
            .unwrap_or(0)
    }

    fn has_candidate_sessions_for_project(&self, peer_fp: &str, project_id: &str) -> bool {
        let Ok(state) = self.peer.state.lock() else {
            return false;
        };
        state.find_session(peer_fp).is_some_and(|s| {
            s.state == SessionState::Established
                && s.candidate_sessions
                    .iter()
                    .any(|c| c.spec.project_id == project_id)
        })
    }

    fn has_unconfirmed_candidate(&self, peer_fp: &str) -> bool {
        let Ok(state) = self.peer.state.lock() else {
            return false;
        };
        state.find_session(peer_fp).is_some_and(|s| {
            s.state == SessionState::Established && s.unconfirmed_candidate_spec.is_some()
        })
    }

    fn is_msg_superseded_or_epoch_shifted(
        &self,
        peer_fp: &str,
        msg_id: &str,
        expected_epoch: Option<u64>,
    ) -> bool {
        let Ok(state) = self.peer.state.lock() else {
            return false;
        };
        if let Some(exp) = expected_epoch {
            if state.find_session(peer_fp).map_or(0, |s| s.session_epoch) != exp {
                return true;
            }
        }
        self.peer
            .superseded_outbox_msgs
            .lock()
            .ok()
            .is_some_and(|sup| sup.contains(msg_id))
    }

    fn classify_hello_mismatch_action(
        &self,
        peer_fp: &str,
        project_id: &str,
        msg_id: &str,
        expected_epoch: u64,
        code: ErrorCode,
        is_hello: bool,
    ) -> HelloMismatchAction {
        let Ok(state) = self.peer.state.lock() else {
            return HelloMismatchAction::RecordFailure;
        };
        if self
            .peer
            .superseded_outbox_msgs
            .lock()
            .ok()
            .is_some_and(|sup| sup.contains(msg_id))
        {
            return HelloMismatchAction::Superseded;
        }
        let Some(session) = state.find_session(peer_fp) else {
            return HelloMismatchAction::EpochShifted;
        };
        if session.session_epoch != expected_epoch {
            return HelloMismatchAction::EpochShifted;
        }
        if code == ErrorCode::HashMismatch && is_hello && session.state == SessionState::Established
        {
            if session
                .candidate_sessions
                .iter()
                .any(|c| c.spec.project_id == project_id)
            {
                return HelloMismatchAction::PromoteCandidate;
            }
            if session.probe_rollback.is_some() || session.unconfirmed_candidate_spec.is_some() {
                return HelloMismatchAction::RollbackSpeculative;
            }
        }
        HelloMismatchAction::RecordFailure
    }

    fn should_defer_non_hello_while_hello_unconfirmed(
        &self,
        project_id: &str,
        peer_fp: &str,
    ) -> bool {
        let Ok(state) = self.peer.state.lock() else {
            return false;
        };
        let Some(session) = state.find_session(peer_fp) else {
            return false;
        };
        if session.state != SessionState::Established || session.project_id != project_id {
            return false;
        }
        let has_pending_hello = state.pending_hello.iter().any(|((fp, _), e)| {
            fp.eq_ignore_ascii_case(peer_fp) && e.session_epoch == session.session_epoch
        });
        if !has_pending_hello {
            return false;
        }
        session.unconfirmed_candidate_spec.is_some()
            || !session.pending_outbox_reseal_snapshots.is_empty()
            || session
                .candidate_sessions
                .iter()
                .any(|c| c.spec.project_id == project_id)
    }

    fn pending_reconcile_peers(&self) -> Vec<(String, String)> {
        let Ok(state) = self.peer.state.lock() else {
            return Vec::new();
        };
        state
            .sessions
            .iter()
            .filter(|(_, s)| {
                s.state == SessionState::Established
                    && (!s.pending_outbox_reseal_snapshots.is_empty()
                        || s.pending_outbox_purge_revoked)
            })
            .map(|(fp, s)| (s.project_id.clone(), fp.clone()))
            .collect()
    }

    async fn record_outbox_failure_for_row(
        &self,
        project_id: &str,
        to: &str,
        to_norm: &str,
        msg_id: &str,
        code: ErrorCode,
        expected_epoch: Option<u64>,
    ) {
        if self.is_msg_superseded_or_epoch_shifted(to_norm, msg_id, expected_epoch) {
            return;
        }
        tracing::debug!(code = code.as_str(), peer = %to, "outbox row will be retried");
        let fail_now = peerpact_store::now_ms();
        let next = fail_now.saturating_add(1_000);
        if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
            if errs.len() > 1024 {
                errs.clear();
            }
            errs.insert(msg_id.to_owned(), code);
        }
        if let Ok(mut cooldowns) = self.peer.outbox_retry_until_ms.lock() {
            if cooldowns.len() > 256 {
                cooldowns.retain(|_, &mut until| until > fail_now);
            }
            cooldowns.insert(to_norm.to_owned(), next);
        }
        if let Ok(mut failed) = self.peer.delivery_failed_peers.lock() {
            if failed.len() > 1024 {
                failed.clear();
            }
            failed.insert(to_norm.to_owned());
        }
        if self.is_msg_superseded_or_epoch_shifted(to_norm, msg_id, expected_epoch) {
            if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
                errs.remove(msg_id);
            }
            if let Ok(mut cooldowns) = self.peer.outbox_retry_until_ms.lock() {
                cooldowns.remove(to_norm);
            }
            if let Ok(mut failed) = self.peer.delivery_failed_peers.lock() {
                failed.remove(to_norm);
            }
            return;
        }
        if code == ErrorCode::PeerRevoked {
            let _saved = self
                .store
                .set_local(&format!("{KEY_OUTBOX_REVOKED_PREFIX}{msg_id}"), "1")
                .await;
        }
        let meta = self
            .peer
            .outbox_meta
            .lock()
            .ok()
            .and_then(|m| m.get(msg_id).cloned())
            .unwrap_or_else(|| OutboxMeta {
                kind: "frame".to_owned(),
                channel: None,
                ref_id: None,
                is_hello_init: false,
            });
        let deferred_reason = if code == ErrorCode::NotPaired {
            let pinned: Option<String> = sqlx::query_scalar(
                "SELECT trust_state FROM peers WHERE project_id = ? AND LOWER(fingerprint) = LOWER(?) LIMIT 1",
            )
            .bind(project_id)
            .bind(to)
            .fetch_optional(self.store.pool())
            .await
            .ok()
            .flatten();
            if pinned.as_deref() == Some("pinned") {
                "transport_unavailable"
            } else {
                code.as_str()
            }
        } else {
            code.as_str()
        };
        self.record_flow_event(
            project_id,
            "frame_deferred",
            &self.device_fp,
            Some(to),
            meta.channel.as_deref(),
            &format!("{} deferred ({deferred_reason})", meta.kind),
            meta.ref_id.as_deref(),
            "offline_outbox",
            Vec::new(),
        );
        let _deferred = self.store.record_attempt(msg_id, next).await;
    }

    async fn promote_next_candidate_for_hello(
        &self,
        project_id: &str,
        peer_fp: &str,
        failed_msg_id: &str,
        expected_epoch: u64,
    ) -> Result<CandidatePromoteOutcome, ErrorCode> {
        let peer_fp_parsed =
            Fingerprint::parse(peer_fp.trim()).map_err(|_| ErrorCode::NotPaired)?;
        let peer_canon = peer_fp_parsed.to_hex();
        let enqueue_guard = self.peer.outbox_enqueue_lock.lock().await;
        self.kill_switch.guard()?;

        let failed_blob: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT frame_blob FROM outbox WHERE msg_id = ? AND acked_at IS NULL LIMIT 1",
        )
        .bind(failed_msg_id)
        .fetch_optional(self.store.pool())
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;
        let Some(failed_blob) = failed_blob else {
            return Ok(CandidatePromoteOutcome::AlreadyResolved);
        };
        let failed_sealed_opt = serde_json::from_slice::<SealedFrame>(&failed_blob).ok();
        let is_hello = failed_sealed_opt
            .as_ref()
            .is_some_and(|s| s.header.kind == peerpact_proto::FrameKind::Hello);

        enum SpeculativeAction {
            Promote {
                cand_spec: PersistedCandidateSpec,
                outgoing_snap: Option<SessionSnapshot>,
                old_role: String,
                old_project: String,
                promoted_snap: SessionSnapshot,
            },
            Rollback {
                rb: PersistedProbeRollback,
                restored_snap: SessionSnapshot,
            },
        }

        // Phase 1: Inspect and build the replacement SealedFrame without mutating live PeerSession or pending_hello.
        let (
            action,
            sealed,
            new_msg_id,
            handshake_opt,
            nonce_opt,
            old_waiter_id,
            recovered_source_snap,
        ) = {
            let Ok(state) = self.peer.state.lock() else {
                return Err(ErrorCode::NotPaired);
            };
            if self
                .peer
                .superseded_outbox_msgs
                .lock()
                .ok()
                .is_some_and(|sup| sup.contains(failed_msg_id))
            {
                return Ok(CandidatePromoteOutcome::AlreadyResolved);
            }
            let Some(session) = state.find_session(&peer_canon) else {
                return Ok(CandidatePromoteOutcome::Exhausted {
                    msg_id: failed_msg_id.to_owned(),
                    epoch: expected_epoch,
                });
            };
            if session.state == SessionState::Revoked {
                return Err(ErrorCode::PeerRevoked);
            }
            if session.state != SessionState::Established {
                return Ok(CandidatePromoteOutcome::Exhausted {
                    msg_id: failed_msg_id.to_owned(),
                    epoch: expected_epoch,
                });
            }
            if session.session_epoch != expected_epoch {
                return Ok(CandidatePromoteOutcome::AlreadyResolved);
            }

            let old_waiter_id = if is_hello {
                state
                    .pending_hello
                    .iter()
                    .find(|((fp, _), e)| {
                        fp.eq_ignore_ascii_case(&peer_canon) && e.msg_id == failed_msg_id
                    })
                    .map_or(0, |(_, e)| e.waiter_id)
            } else {
                0
            };

            let own_pub = self.public_identity();
            let recover_non_hello = |sess: &PeerSession| -> Option<(PeerFrame, SessionSnapshot)> {
                let failed_sealed = failed_sealed_opt.as_ref()?;
                if let Some(ref cur) = sess.session {
                    let snap = cur.snapshot();
                    if let Some(body) =
                        crate::peer::frame::recover_own_sealed_frame(&snap, &own_pub, failed_sealed)
                    {
                        return Some((body, snap));
                    }
                }
                if let Some(ref rb) = sess.probe_rollback {
                    if let Some(body) = crate::peer::frame::recover_own_sealed_frame(
                        &rb.snapshot,
                        &own_pub,
                        failed_sealed,
                    ) {
                        return Some((body, rb.snapshot.clone()));
                    }
                }
                for prev in sess.previous_sessions.iter().rev() {
                    let snap = prev.session.snapshot();
                    if let Some(body) =
                        crate::peer::frame::recover_own_sealed_frame(&snap, &own_pub, failed_sealed)
                    {
                        return Some((body, snap));
                    }
                }
                for rsnap in sess.pending_outbox_reseal_snapshots.iter().rev() {
                    if let Some(body) =
                        crate::peer::frame::recover_own_sealed_frame(rsnap, &own_pub, failed_sealed)
                    {
                        return Some((body, rsnap.clone()));
                    }
                }
                None
            };

            if let Some(cand) = session
                .candidate_sessions
                .iter()
                .find(|c| c.spec.project_id == project_id)
            {
                let cand_snap = cand.session.snapshot();
                let mut sess_copy = Session::from_snapshot(&cand_snap);
                let (sealed, handshake_opt, nonce_opt, src_snap) = if is_hello {
                    let handshake = InitiatorHandshake::start(&self.identity, &peer_fp_parsed);
                    let eph_hex = hex::encode(handshake.public_key());
                    let nonce_id = Identity::generate();
                    let nonce = hex::encode(&nonce_id.fingerprint().as_bytes()[..4]);
                    let msg = format!(
                        "peerpact-hello-v2:init:{nonce}:{project_id}:{}:{eph_hex}",
                        self.device_fp
                    );
                    let sig_hex = hex::encode(self.identity.sign(msg.as_bytes()));
                    let frame = PeerFrame::Hello {
                        project_id: project_id.to_owned(),
                        ephemeral_key: eph_hex,
                        signature: format!("v2:init:{nonce}:{sig_hex}"),
                    };
                    let seq = self.peer.frame_seq.fetch_add(1, Ordering::SeqCst) + 1;
                    let sealed = seal_frame(
                        &mut sess_copy,
                        &self.identity,
                        &peer_fp_parsed,
                        project_id,
                        seq,
                        peerpact_store::now_ms(),
                        &frame,
                    )?;
                    (sealed, Some(handshake), Some(nonce), None)
                } else {
                    let Some((body, src_snap)) = recover_non_hello(session) else {
                        return Ok(CandidatePromoteOutcome::Exhausted {
                            msg_id: failed_msg_id.to_owned(),
                            epoch: expected_epoch,
                        });
                    };
                    let seq = self.peer.frame_seq.fetch_add(1, Ordering::SeqCst) + 1;
                    let sealed = seal_frame(
                        &mut sess_copy,
                        &self.identity,
                        &peer_fp_parsed,
                        project_id,
                        seq,
                        peerpact_store::now_ms(),
                        &body,
                    )?;
                    (sealed, None, None, Some(src_snap))
                };
                let new_msg_id = if is_hello {
                    format!(
                        "{}-{}-{}",
                        self.device_fp,
                        sealed.header.seq,
                        peerpact_store::now_ms()
                    )
                } else {
                    failed_msg_id.to_owned()
                };
                let action = SpeculativeAction::Promote {
                    cand_spec: cand.spec.clone(),
                    outgoing_snap: session.session.as_ref().map(Session::snapshot),
                    old_role: session.role.clone(),
                    old_project: session.project_id.clone(),
                    promoted_snap: sess_copy.snapshot(),
                };
                (
                    action,
                    sealed,
                    new_msg_id,
                    handshake_opt,
                    nonce_opt,
                    old_waiter_id,
                    src_snap,
                )
            } else if let Some(ref rb) = session.probe_rollback {
                let mut sess_copy = Session::from_snapshot(&rb.snapshot);
                let (sealed, handshake_opt, nonce_opt, src_snap) = if is_hello {
                    let handshake = InitiatorHandshake::start(&self.identity, &peer_fp_parsed);
                    let eph_hex = hex::encode(handshake.public_key());
                    let nonce_id = Identity::generate();
                    let nonce = hex::encode(&nonce_id.fingerprint().as_bytes()[..4]);
                    let msg = format!(
                        "peerpact-hello-v2:init:{nonce}:{project_id}:{}:{eph_hex}",
                        self.device_fp
                    );
                    let sig_hex = hex::encode(self.identity.sign(msg.as_bytes()));
                    let frame = PeerFrame::Hello {
                        project_id: project_id.to_owned(),
                        ephemeral_key: eph_hex,
                        signature: format!("v2:init:{nonce}:{sig_hex}"),
                    };
                    let seq = self.peer.frame_seq.fetch_add(1, Ordering::SeqCst) + 1;
                    let sealed = seal_frame(
                        &mut sess_copy,
                        &self.identity,
                        &peer_fp_parsed,
                        project_id,
                        seq,
                        peerpact_store::now_ms(),
                        &frame,
                    )?;
                    (sealed, Some(handshake), Some(nonce), None)
                } else {
                    let Some((body, src_snap)) = recover_non_hello(session) else {
                        return Ok(CandidatePromoteOutcome::Exhausted {
                            msg_id: failed_msg_id.to_owned(),
                            epoch: expected_epoch,
                        });
                    };
                    let seq = self.peer.frame_seq.fetch_add(1, Ordering::SeqCst) + 1;
                    let sealed = seal_frame(
                        &mut sess_copy,
                        &self.identity,
                        &peer_fp_parsed,
                        project_id,
                        seq,
                        peerpact_store::now_ms(),
                        &body,
                    )?;
                    (sealed, None, None, Some(src_snap))
                };
                let new_msg_id = if is_hello {
                    format!(
                        "{}-{}-{}",
                        self.device_fp,
                        sealed.header.seq,
                        peerpact_store::now_ms()
                    )
                } else {
                    failed_msg_id.to_owned()
                };
                let action = SpeculativeAction::Rollback {
                    rb: rb.clone(),
                    restored_snap: sess_copy.snapshot(),
                };
                (
                    action,
                    sealed,
                    new_msg_id,
                    handshake_opt,
                    nonce_opt,
                    old_waiter_id,
                    src_snap,
                )
            } else {
                return Ok(CandidatePromoteOutcome::Exhausted {
                    msg_id: failed_msg_id.to_owned(),
                    epoch: expected_epoch,
                });
            }
        };

        // Phase 2: Update the SQLite outbox row before mutating in-memory PeerSession / pending_hello.
        let bytes = serde_json::to_vec(&sealed).map_err(|_| ErrorCode::HashMismatch)?;
        let now = peerpact_store::now_ms();
        let updated = sqlx::query(
            "UPDATE outbox
             SET msg_id = ?, frame_blob = ?, attempts = 0, next_attempt_at = ?
             WHERE msg_id = ? AND acked_at IS NULL",
        )
        .bind(&new_msg_id)
        .bind(&bytes)
        .bind(now)
        .bind(failed_msg_id)
        .execute(self.store.pool())
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;
        if updated.rows_affected() == 0 {
            return Ok(CandidatePromoteOutcome::AlreadyResolved);
        }

        #[cfg(test)]
        if let Some((entered_tx, proceed_rx)) = self
            .peer
            .test_promote_phase2_barrier
            .lock()
            .ok()
            .and_then(|mut g| g.take())
        {
            let _sent = entered_tx.send(());
            let _waited = proceed_rx.await;
        }

        // Phase 3: Verify invariants under peer.state and commit atomically (or abort & restore/delete cleanly).
        enum CommitResult {
            Committed { is_promotion: bool, new_epoch: u64 },
            Abort { revoked: bool },
        }
        let commit_res = {
            let Ok(mut state) = self.peer.state.lock() else {
                return Err(ErrorCode::NotPaired);
            };
            let was_superseded = self
                .peer
                .superseded_outbox_msgs
                .lock()
                .ok()
                .is_some_and(|mut sup| sup.remove(failed_msg_id));
            state.bump_session_revision(&peer_canon);
            if let Some(session) = state.find_session_mut(&peer_canon) {
                if session.state == SessionState::Revoked {
                    CommitResult::Abort { revoked: true }
                } else if was_superseded
                    || session.state != SessionState::Established
                    || session.session_epoch != expected_epoch
                {
                    if !is_hello && session.state == SessionState::Established {
                        if let Some(ref src_snap) = recovered_source_snap {
                            push_unique_reseal_snapshot(
                                &mut session.pending_outbox_reseal_snapshots,
                                src_snap.clone(),
                            );
                        }
                    }
                    CommitResult::Abort { revoked: false }
                } else {
                    let applied = match action {
                        SpeculativeAction::Promote {
                            cand_spec,
                            outgoing_snap,
                            old_role,
                            old_project,
                            promoted_snap,
                        } => {
                            let cand_pos = session.candidate_sessions.iter().position(|c| {
                                c.spec.project_id == cand_spec.project_id
                                    && c.spec.peer_salt_hex == cand_spec.peer_salt_hex
                                    && c.spec.own_salt_hex == cand_spec.own_salt_hex
                            });
                            if let Some(idx) = cand_pos {
                                let cand = session.candidate_sessions.remove(idx);
                                if session.probe_rollback.is_none() {
                                    if let Some(snap) = outgoing_snap {
                                        session.probe_rollback = Some(PersistedProbeRollback {
                                            snapshot: snap,
                                            role: old_role,
                                            project_id: old_project,
                                        });
                                    }
                                }
                                let was_unconfirmed = session.is_unconfirmed_candidate();
                                let outgoing = session.session.take();
                                if cand.spec.retain_primary_on_promote && !was_unconfirmed {
                                    let now_ms = peerpact_store::now_ms();
                                    session.previous_sessions.retain(|prev| {
                                        prev.grace_until_ms.is_none_or(|until| until > now_ms)
                                    });
                                    if let Some(prev_sess) = outgoing {
                                        let prev_id = self.alloc_prev_session_id();
                                        session.previous_sessions.push(PreviousSession {
                                            session: prev_sess,
                                            grace_until_ms: None,
                                            prev_id,
                                            prev_hello_ignored: false,
                                        });
                                    }
                                    if session.previous_sessions.len() > MAX_PREVIOUS_SESSIONS {
                                        let excess =
                                            session.previous_sessions.len() - MAX_PREVIOUS_SESSIONS;
                                        session.previous_sessions.drain(..excess);
                                    }
                                }
                                session.session = Some(Session::from_snapshot(&promoted_snap));
                                session.role = cand.spec.role.clone();
                                session.project_id = cand.spec.project_id.clone();
                                session.unconfirmed_candidate_spec = Some(cand.spec);
                                session.rotated_by_reply = false;
                                session.session_epoch = session.session_epoch.saturating_add(1);
                                Some((true, session.session_epoch))
                            } else {
                                None
                            }
                        }
                        SpeculativeAction::Rollback { rb, restored_snap } => {
                            if session.probe_rollback.is_some() {
                                session.probe_rollback = None;
                                session.unconfirmed_candidate_spec = None;
                                session.rotated_by_reply = false;
                                session.session = Some(Session::from_snapshot(&restored_snap));
                                session.role = rb.role;
                                session.project_id = rb.project_id;
                                session.session_epoch = session.session_epoch.saturating_add(1);
                                Some((false, session.session_epoch))
                            } else {
                                None
                            }
                        }
                    };
                    if let Some((is_promotion, new_epoch)) = applied {
                        if is_hello {
                            let old_keys: Vec<(String, String)> = state
                                .pending_hello
                                .iter()
                                .filter(|((fp, _), e)| {
                                    fp.eq_ignore_ascii_case(&peer_canon)
                                        && e.msg_id == failed_msg_id
                                })
                                .map(|(k, _)| k.clone())
                                .collect();
                            let mut probe_key = None;
                            for k in old_keys {
                                state.pending_hello.remove(&k);
                            }
                            if let Some(sess) = state.find_session(&peer_canon) {
                                probe_key = sess
                                    .unconfirmed_candidate_spec
                                    .as_ref()
                                    .map(|sp| (sp.peer_salt_hex.clone(), sp.own_salt_hex.clone()));
                            }
                            if let (Some(handshake), Some(nonce)) = (handshake_opt, nonce_opt) {
                                state.pending_hello.insert(
                                    (peer_canon.clone(), nonce),
                                    PendingHelloEntry {
                                        handshake,
                                        session_epoch: new_epoch,
                                        msg_id: new_msg_id.clone(),
                                        waiter_id: old_waiter_id,
                                        probe_key,
                                        cached_probe_bytes: None,
                                    },
                                );
                            }
                        }
                        CommitResult::Committed {
                            is_promotion,
                            new_epoch,
                        }
                    } else {
                        if !is_hello && session.state == SessionState::Established {
                            if let Some(ref src_snap) = recovered_source_snap {
                                push_unique_reseal_snapshot(
                                    &mut session.pending_outbox_reseal_snapshots,
                                    src_snap.clone(),
                                );
                            }
                        }
                        CommitResult::Abort { revoked: false }
                    }
                }
            } else {
                CommitResult::Abort { revoked: false }
            }
        };

        match commit_res {
            CommitResult::Abort { revoked } => {
                if is_hello {
                    let _del =
                        sqlx::query("DELETE FROM outbox WHERE msg_id = ? AND acked_at IS NULL")
                            .bind(&new_msg_id)
                            .execute(self.store.pool())
                            .await;
                    self.delete_outbox_revoked_marker(failed_msg_id).await;
                    self.delete_outbox_revoked_marker(&new_msg_id).await;
                    if let Ok(mut meta) = self.peer.outbox_meta.lock() {
                        meta.remove(failed_msg_id);
                        meta.remove(&new_msg_id);
                    }
                    if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
                        errs.remove(failed_msg_id);
                        errs.remove(&new_msg_id);
                    }
                    if let Ok(mut attempts) = self.peer.hello_relay_attempts.lock() {
                        attempts.remove(failed_msg_id);
                        attempts.remove(&new_msg_id);
                    }
                } else if self.is_outbox_revoked_rejected(failed_msg_id).await {
                    let _del =
                        sqlx::query("DELETE FROM outbox WHERE msg_id = ? AND acked_at IS NULL")
                            .bind(&new_msg_id)
                            .execute(self.store.pool())
                            .await;
                    self.delete_outbox_revoked_marker(failed_msg_id).await;
                    if let Ok(mut meta) = self.peer.outbox_meta.lock() {
                        meta.remove(failed_msg_id);
                    }
                    if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
                        errs.remove(failed_msg_id);
                    }
                    if let Ok(mut attempts) = self.peer.hello_relay_attempts.lock() {
                        attempts.remove(failed_msg_id);
                    }
                } else {
                    let restore_now = peerpact_store::now_ms();
                    if let Err(err) = sqlx::query(
                        "UPDATE outbox
                         SET msg_id = ?, frame_blob = ?, attempts = 0, next_attempt_at = ?
                         WHERE msg_id = ? AND acked_at IS NULL",
                    )
                    .bind(failed_msg_id)
                    .bind(&failed_blob)
                    .bind(restore_now)
                    .bind(&new_msg_id)
                    .execute(self.store.pool())
                    .await
                    {
                        tracing::warn!(
                            error = %err,
                            msg_id = %failed_msg_id,
                            "failed to restore non-hello outbox blob after concurrent epoch shift"
                        );
                        return Err(ErrorCode::HashMismatch);
                    }
                    if !revoked {
                        if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
                            errs.remove(failed_msg_id);
                        }
                    }
                }
                if revoked {
                    return Err(ErrorCode::PeerRevoked);
                }
                Ok(CandidatePromoteOutcome::AlreadyResolved)
            }
            CommitResult::Committed {
                is_promotion,
                new_epoch,
            } => {
                if let Ok(mut meta) = self.peer.outbox_meta.lock() {
                    if is_hello {
                        meta.remove(failed_msg_id);
                        meta.insert(
                            new_msg_id.clone(),
                            OutboxMeta {
                                kind: "hello".to_owned(),
                                channel: None,
                                ref_id: None,
                                is_hello_init: true,
                            },
                        );
                    } else if new_msg_id != failed_msg_id {
                        let prev_meta = meta.remove(failed_msg_id).unwrap_or_else(|| OutboxMeta {
                            kind: "frame".to_owned(),
                            channel: None,
                            ref_id: None,
                            is_hello_init: false,
                        });
                        meta.insert(new_msg_id.clone(), prev_meta);
                    }
                }
                if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
                    errs.remove(failed_msg_id);
                }
                if let Ok(mut attempts) = self.peer.hello_relay_attempts.lock() {
                    attempts.remove(failed_msg_id);
                }
                drop(enqueue_guard);
                self.save_peer_session(&peer_canon).await?;
                if is_promotion {
                    self.clear_peer_backoff(&peer_canon).await;
                    Ok(CandidatePromoteOutcome::Promoted)
                } else {
                    Ok(CandidatePromoteOutcome::Exhausted {
                        msg_id: new_msg_id,
                        epoch: new_epoch,
                    })
                }
            }
        }
    }

    async fn reseal_orphaned_hello_init(
        &self,
        project_id: &str,
        peer_fp: &str,
        old_msg_id: &str,
    ) -> bool {
        let Some(_workload_guard) = self.try_begin_workload() else {
            return false;
        };
        let Ok(peer_fp_parsed) = Fingerprint::parse(peer_fp.trim()) else {
            return false;
        };
        let peer_canon = peer_fp_parsed.to_hex();
        let enqueue_guard = self.peer.outbox_enqueue_lock.lock().await;
        if self.kill_switch.guard().is_err() {
            return false;
        }
        let still_unacked: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM outbox WHERE msg_id = ? AND acked_at IS NULL LIMIT 1",
        )
        .bind(old_msg_id)
        .fetch_optional(self.store.pool())
        .await
        .ok()
        .flatten();
        if still_unacked.is_none() {
            return false;
        }
        let has_entry_already = self.peer.state.lock().ok().is_some_and(|st| {
            st.pending_hello
                .iter()
                .any(|((fp, _), e)| fp.eq_ignore_ascii_case(&peer_canon) && e.msg_id == old_msg_id)
        });
        if has_entry_already {
            return false;
        }
        let primary_probe_key = {
            let unconfirmed_key = self.peer.state.lock().ok().and_then(|st| {
                st.find_session(&peer_canon).and_then(|s| {
                    s.unconfirmed_candidate_spec
                        .as_ref()
                        .map(|sp| (sp.peer_salt_hex.clone(), sp.own_salt_hex.clone()))
                })
            });
            if let Some(k) = unconfirmed_key {
                Some(k)
            } else if self.has_candidate_sessions_for_project(&peer_canon, project_id) {
                let peer_salt = self
                    .store
                    .get_local(&format!("auth_peer_salt.{project_id}.{peer_canon}"))
                    .await
                    .ok()
                    .flatten();
                let own_salt = self
                    .store
                    .get_local(&format!("auth_peer_own_salt.{project_id}.{peer_canon}"))
                    .await
                    .ok()
                    .flatten();
                peer_salt.map(|ps| (ps, own_salt))
            } else {
                None
            }
        };

        let (sealed, handshake, nonce, session_epoch, before_snap, after_snap) = {
            let Ok(state) = self.peer.state.lock() else {
                return false;
            };
            let Some(session) = state.find_session(&peer_canon) else {
                return false;
            };
            if session.state != SessionState::Established || session.project_id != project_id {
                return false;
            }
            let Some(ref cipher) = session.session else {
                return false;
            };
            let before_snap = cipher.snapshot();
            let mut probe_cipher = Session::from_snapshot(&before_snap);
            let handshake = InitiatorHandshake::start(&self.identity, &peer_fp_parsed);
            let eph_hex = hex::encode(handshake.public_key());
            let nonce_id = Identity::generate();
            let nonce = hex::encode(&nonce_id.fingerprint().as_bytes()[..4]);
            let msg = format!(
                "peerpact-hello-v2:init:{nonce}:{project_id}:{}:{eph_hex}",
                self.device_fp
            );
            let sig_hex = hex::encode(self.identity.sign(msg.as_bytes()));
            let frame = PeerFrame::Hello {
                project_id: project_id.to_owned(),
                ephemeral_key: eph_hex,
                signature: format!("v2:init:{nonce}:{sig_hex}"),
            };
            let seq = self.peer.frame_seq.fetch_add(1, Ordering::SeqCst) + 1;
            let Ok(sealed) = seal_frame(
                &mut probe_cipher,
                &self.identity,
                &peer_fp_parsed,
                project_id,
                seq,
                peerpact_store::now_ms(),
                &frame,
            ) else {
                return false;
            };
            let after_snap = probe_cipher.snapshot();
            (
                sealed,
                handshake,
                nonce,
                session.session_epoch,
                before_snap,
                after_snap,
            )
        };
        let new_msg_id = format!(
            "{}-{}-{}",
            self.device_fp,
            sealed.header.seq,
            peerpact_store::now_ms()
        );
        let Ok(bytes) = serde_json::to_vec(&sealed) else {
            return false;
        };
        let now = peerpact_store::now_ms();
        let updated = sqlx::query(
            "UPDATE outbox
             SET msg_id = ?, frame_blob = ?, attempts = 0, next_attempt_at = ?
             WHERE msg_id = ? AND acked_at IS NULL",
        )
        .bind(&new_msg_id)
        .bind(&bytes)
        .bind(now)
        .bind(old_msg_id)
        .execute(self.store.pool())
        .await
        .map(|r| r.rows_affected() > 0)
        .unwrap_or(false);
        if !updated {
            return false;
        }
        let committed = {
            let Ok(mut state) = self.peer.state.lock() else {
                return false;
            };
            state.bump_session_revision(&peer_canon);
            let valid = state.find_session_mut(&peer_canon).is_some_and(|session| {
                let same_cipher = session.state == SessionState::Established
                    && session.project_id == project_id
                    && session.session_epoch == session_epoch
                    && session.session.as_ref().is_some_and(|c| {
                        let cs = c.snapshot();
                        same_session_keys(&cs, &after_snap)
                            && cs.send_counter == before_snap.send_counter
                    });
                if same_cipher {
                    if let Some(cipher) = session.session.as_mut() {
                        let mut updated_snap = cipher.snapshot();
                        updated_snap.send_counter = after_snap.send_counter;
                        *cipher = Session::from_snapshot(&updated_snap);
                        return true;
                    }
                }
                false
            });
            if valid {
                state.pending_hello.insert(
                    (peer_canon.clone(), nonce),
                    PendingHelloEntry {
                        handshake,
                        session_epoch,
                        msg_id: new_msg_id.clone(),
                        waiter_id: 0,
                        probe_key: primary_probe_key,
                        cached_probe_bytes: None,
                    },
                );
                true
            } else {
                false
            }
        };
        if !committed {
            let _del = sqlx::query("DELETE FROM outbox WHERE msg_id = ? AND acked_at IS NULL")
                .bind(&new_msg_id)
                .execute(self.store.pool())
                .await;
            self.delete_outbox_revoked_marker(old_msg_id).await;
            self.delete_outbox_revoked_marker(&new_msg_id).await;
            if let Ok(mut meta) = self.peer.outbox_meta.lock() {
                meta.remove(old_msg_id);
                meta.remove(&new_msg_id);
            }
            if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
                errs.remove(old_msg_id);
                errs.remove(&new_msg_id);
            }
            if let Ok(mut attempts) = self.peer.hello_relay_attempts.lock() {
                attempts.remove(old_msg_id);
                attempts.remove(&new_msg_id);
            }
            return false;
        }
        if let Ok(mut meta) = self.peer.outbox_meta.lock() {
            meta.remove(old_msg_id);
            meta.insert(
                new_msg_id,
                OutboxMeta {
                    kind: "hello".to_owned(),
                    channel: None,
                    ref_id: None,
                    is_hello_init: true,
                },
            );
        }
        if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
            errs.remove(old_msg_id);
        }
        if let Ok(mut attempts) = self.peer.hello_relay_attempts.lock() {
            attempts.remove(old_msg_id);
        }
        drop(enqueue_guard);
        let _saved = self.save_peer_session(&peer_canon).await;
        true
    }

    async fn flush_outbox_once(&self) -> FlushOnceReport {
        use sqlx::Row;
        let empty = FlushOnceReport {
            sent: 0,
            retry_candidates: Vec::new(),
            orphaned_hello_inits: Vec::new(),
            epoch_shifted: false,
        };
        if self.kill_switch.guard().is_err() {
            return empty;
        }
        let _flush_guard = self.peer.outbox_flush_lock.lock().await;
        if self.kill_switch.guard().is_err() {
            return empty;
        }
        // Clone the `Arc` out and drop the guard before the first await: holding a
        // `std::sync::MutexGuard` across an await is the deadlock this repo forbids.
        let Ok(sink) = self.peer.sink.lock().map(|guard| guard.clone()) else {
            return empty;
        };
        let Some(sink) = sink else {
            return empty;
        };
        let now = peerpact_store::now_ms();
        if self.peer.outbox_reset_backoff.swap(false, Ordering::SeqCst) {
            let _reset = sqlx::query(
                "UPDATE outbox SET next_attempt_at = ?
                 WHERE acked_at IS NULL AND next_attempt_at > ?",
            )
            .bind(now)
            .bind(now)
            .execute(self.store.pool())
            .await;
        }
        let rows = sqlx::query(
            "WITH ranked AS (
                SELECT o.rowid, o.msg_id, o.project_id, o.peer_fp, o.next_attempt_at,
                       (instr(CAST(o.frame_blob AS TEXT), '\"kind\":\"hello\"') > 0) AS maybe_hello,
                       ROW_NUMBER() OVER (PARTITION BY LOWER(COALESCE(o.peer_fp,'')) ORDER BY o.rowid ASC) AS peer_rank
                FROM outbox o
                WHERE o.acked_at IS NULL
             )
             SELECT msg_id, project_id, peer_fp, next_attempt_at, maybe_hello
             FROM ranked WHERE peer_rank <= 64 OR maybe_hello = 1
             ORDER BY rowid ASC LIMIT 4096",
        )
        .fetch_all(self.store.pool())
        .await;
        let Ok(rows) = rows else {
            return empty;
        };
        let mut skip_peers: HashSet<String> = self
            .peer
            .outbox_retry_until_ms
            .lock()
            .map(|guard| {
                guard
                    .iter()
                    .filter(|(_, &until)| now < until)
                    .map(|(fp, _)| fp.trim().to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();

        #[derive(Clone)]
        struct CandidateRow {
            msg_id: String,
            project_id: String,
            peer_fp: String,
            next_attempt_at: i64,
            maybe_hello: bool,
        }
        let mut parsed_rows = Vec::with_capacity(rows.len());
        for row in rows {
            let Ok(msg_id) = row.try_get::<String, _>("msg_id") else {
                continue;
            };
            let project_id: String = row.try_get("project_id").unwrap_or_default();
            let Ok(Some(peer_fp)) = row.try_get::<Option<String>, _>("peer_fp") else {
                continue;
            };
            let next_attempt_at: i64 = row.try_get("next_attempt_at").unwrap_or(0);
            let maybe_hello: i64 = row.try_get("maybe_hello").unwrap_or(0);
            parsed_rows.push(CandidateRow {
                msg_id,
                project_id,
                peer_fp,
                next_attempt_at,
                maybe_hello: maybe_hello != 0,
            });
        }

        let mut sent = 0usize;
        let mut retry_candidates: Vec<(String, String, String, u64)> = Vec::new();
        let mut orphaned_hello_inits: Vec<(String, String, String)> = Vec::new();
        let mut epoch_shifted = false;
        let mut prior_unacked_by_peer: HashMap<String, Vec<String>> = HashMap::new();
        let mut deferred_for_hello_msgs: HashSet<String> = HashSet::new();
        let mut peers_with_hello_behind: HashSet<String> = HashSet::new();
        for (idx, r) in parsed_rows.iter().enumerate() {
            if r.maybe_hello
                && parsed_rows[..idx]
                    .iter()
                    .any(|p| p.peer_fp.eq_ignore_ascii_case(&r.peer_fp))
            {
                peers_with_hello_behind.insert(r.peer_fp.trim().to_ascii_lowercase());
            }
        }

        for row in parsed_rows {
            let msg_id = row.msg_id;
            let project_id = row.project_id;
            let to = row.peer_fp;
            let to_norm = to.trim().to_ascii_lowercase();

            if skip_peers.contains(&to_norm) {
                prior_unacked_by_peer
                    .entry(to_norm)
                    .or_default()
                    .push(msg_id);
                continue;
            }
            if row.next_attempt_at > now {
                prior_unacked_by_peer
                    .entry(to_norm)
                    .or_default()
                    .push(msg_id);
                continue;
            }
            let is_superseded_before = self
                .peer
                .superseded_outbox_msgs
                .lock()
                .ok()
                .is_some_and(|mut sup| sup.remove(&msg_id));
            if is_superseded_before {
                let _del = sqlx::query("DELETE FROM outbox WHERE msg_id = ? AND acked_at IS NULL")
                    .bind(&msg_id)
                    .execute(self.store.pool())
                    .await;
                self.delete_outbox_revoked_marker(&msg_id).await;
                if let Ok(mut meta_map) = self.peer.outbox_meta.lock() {
                    meta_map.remove(&msg_id);
                }
                if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
                    errs.remove(&msg_id);
                }
                if let Ok(mut attempts) = self.peer.hello_relay_attempts.lock() {
                    attempts.remove(&msg_id);
                }
                epoch_shifted = true;
                continue;
            }
            let is_membership_record_msg = self
                .peer
                .membership_record_outbox_msgs
                .lock()
                .ok()
                .is_some_and(|msgs| msgs.contains(&msg_id));
            if !is_membership_record_msg {
                match crate::roster::check_outbox_send_allowed(self, &project_id, &to).await {
                    crate::roster::OutboxMembershipCheck::Allowed => {}
                    crate::roster::OutboxMembershipCheck::PurgeTerminal => {
                        let _del =
                            sqlx::query("DELETE FROM outbox WHERE msg_id = ? AND acked_at IS NULL")
                                .bind(&msg_id)
                                .execute(self.store.pool())
                                .await;
                        self.delete_outbox_revoked_marker(&msg_id).await;
                        if let Ok(mut meta_map) = self.peer.outbox_meta.lock() {
                            meta_map.remove(&msg_id);
                        }
                        if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
                            errs.remove(&msg_id);
                        }
                        if let Ok(mut attempts) = self.peer.hello_relay_attempts.lock() {
                            attempts.remove(&msg_id);
                        }
                        epoch_shifted = true;
                        continue;
                    }
                    crate::roster::OutboxMembershipCheck::DeferTransient => {
                        prior_unacked_by_peer
                            .entry(to_norm.clone())
                            .or_default()
                            .push(msg_id);
                        skip_peers.insert(to_norm);
                        continue;
                    }
                }
            }

            if !row.maybe_hello
                && peers_with_hello_behind.contains(&to_norm)
                && self.is_outbox_revoked_rejected(&msg_id).await
            {
                prior_unacked_by_peer
                    .entry(to_norm)
                    .or_default()
                    .push(msg_id);
                continue;
            }

            let prior_for_peer = prior_unacked_by_peer
                .get(&to_norm)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if !prior_for_peer.is_empty() && !row.maybe_hello {
                prior_unacked_by_peer
                    .entry(to_norm)
                    .or_default()
                    .push(msg_id);
                continue;
            }

            if !row.maybe_hello
                && self.should_defer_non_hello_while_hello_unconfirmed(&project_id, &to_norm)
            {
                deferred_for_hello_msgs.insert(msg_id.clone());
                prior_unacked_by_peer
                    .entry(to_norm)
                    .or_default()
                    .push(msg_id);
                continue;
            }

            // Acquire outbox_enqueue_lock briefly to validate prior-row bypass, read fresh frame_blob,
            // inspect v2:init / orphaned state, and register in_flight_outbox_msg before network I/O.
            enum PreSubmitAction {
                Proceed {
                    frame: Vec<u8>,
                    is_hello: bool,
                    is_hello_init: bool,
                    peer_epoch_before: u64,
                },
                SkipKeepPrior,
                SkipEpochShifted,
                OrphanedHelloInit,
                SkipPeerDeferred,
            }
            let _row_access = self.peer_mutation_access_async(&to_norm).await;
            let pre_action = HELD_INBOUND_PEER_LOCKS
                .scope(
                    std::cell::RefCell::new(HashSet::from([to_norm.clone()])),
                    async {
                        let _enqueue_guard = self.peer.outbox_enqueue_lock.lock().await;
                        let still_sup = self
                    .peer
                    .superseded_outbox_msgs
                    .lock()
                    .ok()
                    .is_some_and(|mut sup| sup.remove(&msg_id));
                if still_sup {
                    let _del =
                        sqlx::query("DELETE FROM outbox WHERE msg_id = ? AND acked_at IS NULL")
                            .bind(&msg_id)
                            .execute(self.store.pool())
                            .await;
                    self.delete_outbox_revoked_marker(&msg_id).await;
                    if let Ok(mut meta_map) = self.peer.outbox_meta.lock() {
                        meta_map.remove(&msg_id);
                    }
                    if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
                        errs.remove(&msg_id);
                    }
                    PreSubmitAction::SkipEpochShifted
                } else {
                    let mut inline_abort = false;
                    if !row.maybe_hello {
                        let inline_plan = self.peer.state.lock().ok().and_then(|mut st| {
                            let s = st.find_session_mut(&to_norm)?;
                            if s.state != SessionState::Established
                                || s.project_id != project_id
                                || s.is_unconfirmed_candidate()
                                || (s.pending_outbox_reseal_snapshots.is_empty()
                                    && !s.pending_outbox_purge_revoked)
                            {
                                return None;
                            }
                            let do_purge = s.pending_outbox_purge_revoked;
                            s.pending_outbox_purge_revoked = false;
                            let mut snaps = std::mem::take(&mut s.pending_outbox_reseal_snapshots);
                            if !snaps.is_empty() {
                                if let Some(ref rb) = s.probe_rollback {
                                    push_unique_reseal_snapshot(&mut snaps, rb.snapshot.clone());
                                }
                                for prev in &s.previous_sessions {
                                    push_unique_reseal_snapshot(
                                        &mut snaps,
                                        prev.session.snapshot(),
                                    );
                                }
                            }
                            Some((do_purge, snaps))
                        });
                        if let Some((do_purge, snaps)) = inline_plan {
                            let purged = if do_purge {
                                self.purge_revoked_outbox_rows_locked(
                                    &_enqueue_guard,
                                    &project_id,
                                    &to_norm,
                                )
                                .await
                            } else {
                                false
                            };
                            let outcome = if snaps.is_empty() {
                                ResealOutcome::default()
                            } else {
                                self.reseal_pending_non_hello_outbox_locked(
                                    &_enqueue_guard,
                                    &project_id,
                                    &to_norm,
                                    &snaps,
                                    None,
                                    false,
                                )
                                .await
                            };
                            if purged || outcome.reordered_tail {
                                skip_peers.insert(to_norm.clone());
                                inline_abort = true;
                            }
                        }
                    }
                    if inline_abort {
                        PreSubmitAction::SkipEpochShifted
                    } else {
                        let row_blob: Option<(Vec<u8>, Option<i64>)> = sqlx::query_as(
                            "SELECT frame_blob, acked_at FROM outbox WHERE msg_id = ? LIMIT 1",
                        )
                        .bind(&msg_id)
                        .fetch_optional(self.store.pool())
                        .await
                        .ok()
                        .flatten();
                        match row_blob {
                            None | Some((_, Some(_))) => PreSubmitAction::SkipEpochShifted,
                            Some((frame, None)) => {
                                let sealed_opt = serde_json::from_slice::<SealedFrame>(&frame).ok();
                                let is_hello = sealed_opt.as_ref().is_some_and(|s| {
                                    s.header.kind == peerpact_proto::FrameKind::Hello
                                });
                                let mut can_send = true;
                                if !prior_for_peer.is_empty() {
                                    if !is_hello {
                                        can_send = false;
                                    } else {
                                        // Allow Hello to bypass prior unacked rows unless EVERY prior row
                                        // is healthy and sealed under current_session (preserving S0 order).
                                        let own_pub = self.public_identity();
                                        let current_snap_opt =
                                            self.peer.state.lock().ok().and_then(|st| {
                                                st.find_session(&to_norm).and_then(|s| {
                                                    s.session.as_ref().map(Session::snapshot)
                                                })
                                            });
                                        let mut all_prior_valid_current = true;
                                        for prev_mid in prior_for_peer {
                                            if deferred_for_hello_msgs.contains(prev_mid) {
                                                all_prior_valid_current = false;
                                                break;
                                            }
                                            let is_err =
                                                self.is_outbox_revoked_rejected(prev_mid).await
                                                    || self
                                                        .peer
                                                        .outbox_last_error
                                                        .lock()
                                                        .ok()
                                                        .is_some_and(|errs| {
                                                            matches!(
                                                                errs.get(prev_mid),
                                                                Some(
                                                                    ErrorCode::HashMismatch
                                                                        | ErrorCode::PeerRevoked
                                                                )
                                                            )
                                                        });
                                            if is_err {
                                                all_prior_valid_current = false;
                                                break;
                                            }
                                            let prev_blob: Option<Vec<u8>> = sqlx::query_scalar(
                                            "SELECT frame_blob FROM outbox WHERE msg_id = ? AND acked_at IS NULL LIMIT 1",
                                        )
                                        .bind(prev_mid)
                                        .fetch_optional(self.store.pool())
                                        .await
                                        .ok()
                                        .flatten();
                                            let valid_current = match (
                                                &current_snap_opt,
                                                prev_blob.and_then(|b| {
                                                    serde_json::from_slice::<SealedFrame>(&b).ok()
                                                }),
                                            ) {
                                                (Some(snap), Some(prev_sealed)) => {
                                                    crate::peer::frame::recover_own_sealed_frame(
                                                        snap,
                                                        &own_pub,
                                                        &prev_sealed,
                                                    )
                                                    .is_some()
                                                }
                                                _ => false,
                                            };
                                            if !valid_current {
                                                all_prior_valid_current = false;
                                                break;
                                            }
                                        }
                                        if all_prior_valid_current {
                                            can_send = false;
                                        }
                                    }
                                }
                                if !can_send {
                                    PreSubmitAction::SkipKeepPrior
                                } else if !is_hello
                                    && self.should_defer_non_hello_while_hello_unconfirmed(
                                        &project_id,
                                        &to_norm,
                                    )
                                {
                                    PreSubmitAction::SkipPeerDeferred
                                } else {
                                    let meta_init = self
                                        .peer
                                        .outbox_meta
                                        .lock()
                                        .ok()
                                        .and_then(|m| m.get(&msg_id).map(|meta| meta.is_hello_init))
                                        .unwrap_or(false);
                                    let is_hello_init = if meta_init {
                                        true
                                    } else if is_hello {
                                        if let Some(ref sealed) = sealed_opt {
                                            let own_pub = self.public_identity();
                                            let snaps: Vec<SessionSnapshot> = self
                                                .peer
                                                .state
                                                .lock()
                                                .ok()
                                                .and_then(|st| {
                                                    st.find_session(&to_norm).map(|s| {
                                                        let mut v = Vec::new();
                                                        if let Some(ref cur) = s.session {
                                                            v.push(cur.snapshot());
                                                        }
                                                        if let Some(ref rb) = s.probe_rollback {
                                                            v.push(rb.snapshot.clone());
                                                        }
                                                        for p in &s.previous_sessions {
                                                            v.push(p.session.snapshot());
                                                        }
                                                        v
                                                    })
                                                })
                                                .unwrap_or_default();
                                            snaps.iter().any(|snap| {
                                                matches!(
                                                    crate::peer::frame::recover_own_sealed_frame(
                                                        snap, &own_pub, sealed
                                                    ),
                                                    Some(PeerFrame::Hello { signature, .. })
                                                        if signature.starts_with("v2:init:")
                                                )
                                            })
                                        } else {
                                            false
                                        }
                                    } else {
                                        false
                                    };
                                    let is_orphaned_hello_init = is_hello_init
                                        && self.peer.state.lock().ok().is_some_and(|st| {
                                            !st.pending_hello.iter().any(|((fp, _), e)| {
                                                fp.eq_ignore_ascii_case(&to_norm)
                                                    && e.msg_id == msg_id
                                            })
                                        });
                                    if is_orphaned_hello_init {
                                        PreSubmitAction::OrphanedHelloInit
                                    } else {
                                        let peer_epoch_before = self.peer_session_epoch(&to_norm);
                                        if let Ok(mut inflight) =
                                            self.peer.in_flight_outbox_msg.lock()
                                        {
                                            *inflight = Some((
                                                msg_id.clone(),
                                                project_id.clone(),
                                                to_norm.clone(),
                                                peer_epoch_before,
                                            ));
                                        }
                                        PreSubmitAction::Proceed {
                                            frame,
                                            is_hello,
                                            is_hello_init,
                                            peer_epoch_before,
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                    },
                )
                .await;
            drop(_row_access);

            let (frame, is_hello, is_hello_init, peer_epoch_before) = match pre_action {
                PreSubmitAction::Proceed {
                    frame,
                    is_hello,
                    is_hello_init,
                    peer_epoch_before,
                } => (frame, is_hello, is_hello_init, peer_epoch_before),
                PreSubmitAction::SkipKeepPrior | PreSubmitAction::SkipPeerDeferred => {
                    prior_unacked_by_peer
                        .entry(to_norm)
                        .or_default()
                        .push(msg_id);
                    continue;
                }
                PreSubmitAction::SkipEpochShifted => {
                    epoch_shifted = true;
                    continue;
                }
                PreSubmitAction::OrphanedHelloInit => {
                    orphaned_hello_inits.push((project_id, to_norm.clone(), msg_id));
                    skip_peers.insert(to_norm);
                    continue;
                }
            };

            let submit_res = sink.submit_with_outcome(&project_id, &to, &frame).await;

            // Clear in-flight guard under outbox_enqueue_lock and handle outcome.
            enum PostSubmitFollowup {
                RelayCandidateProbes(Vec<Vec<u8>>),
                PromoteRetry(u64),
                DeferQuietly,
                RecordRevokedAndPromote { hello_msg_id: String },
                RecordFailure(ErrorCode),
                Done,
            }
            let _row_access = self.peer_mutation_access_async(&to_norm).await;
            let post_followup = HELD_INBOUND_PEER_LOCKS
                .scope(
                    std::cell::RefCell::new(HashSet::from([to_norm.clone()])),
                    async {
                        let enqueue_guard = self.peer.outbox_enqueue_lock.lock().await;
                if let Ok(mut inflight) = self.peer.in_flight_outbox_msg.lock() {
                    *inflight = None;
                }
                match submit_res {
                    Ok(receipt) => {
                        let hold_relay_init = is_hello_init
                            && receipt == crate::peer::server::SubmitReceipt::RelayQueued
                            && (self.has_candidate_sessions_for_project(&to_norm, &project_id)
                                || self.has_unconfirmed_candidate(&to_norm));
                        if hold_relay_init {
                            let attempt_idx = self
                                .peer
                                .hello_relay_attempts
                                .lock()
                                .ok()
                                .map(|mut map| {
                                    if map.len() > 1024 {
                                        map.clear();
                                    }
                                    let entry = map.entry(msg_id.clone()).or_insert(0);
                                    let cur = *entry;
                                    *entry = cur.saturating_add(1);
                                    cur
                                })
                                .unwrap_or(0);
                            let has_immediate_cold_candidates =
                                self.peer.state.lock().ok().is_some_and(|st| {
                                    st.find_session(&to_norm).is_some_and(|s| {
                                        s.unconfirmed_candidate_spec.is_some()
                                            || s.candidate_sessions.iter().any(|c| {
                                                c.spec.project_id == project_id
                                                    && !c.spec.retain_primary_on_promote
                                            })
                                    })
                                });
                            let backoff_ms = if attempt_idx == 0 && !has_immediate_cold_candidates {
                                1_000
                            } else {
                                HELLO_RELAY_BACKOFF_MS
                                    [usize::try_from(attempt_idx).unwrap_or(usize::MAX).min(3)]
                            };
                            let retry_at = peerpact_store::now_ms().saturating_add(backoff_ms);
                            let _upd = sqlx::query(
                                "UPDATE outbox SET next_attempt_at = ?
                                 WHERE msg_id = ? AND acked_at IS NULL",
                            )
                            .bind(retry_at)
                            .bind(&msg_id)
                            .execute(self.store.pool())
                            .await;
                            skip_peers.insert(to_norm.clone());
                            prior_unacked_by_peer
                                .entry(to_norm.clone())
                                .or_default()
                                .push(msg_id.clone());

                            let fanout_retained_candidates = attempt_idx >= 1;
                            let probe_blobs = if !has_immediate_cold_candidates
                                && !fanout_retained_candidates
                            {
                                Vec::new()
                            } else if let Ok(peer_fp_parsed) = Fingerprint::parse(&to) {
                                let mut created_or_cached = Vec::new();
                                let mut created_new_probe = false;
                                if let Ok(mut state) = self.peer.state.lock() {
                                    let cur_epoch =
                                        state.find_session(&to_norm).map_or(0, |s| s.session_epoch);
                                    let primary_waiter_id = state
                                        .pending_hello
                                        .iter()
                                        .find(|((fp, _), e)| {
                                            fp.eq_ignore_ascii_case(&to_norm) && e.msg_id == msg_id
                                        })
                                        .map_or(0, |(_, e)| e.waiter_id);
                                    let existing_by_key: HashMap<
                                        (String, Option<String>),
                                        Vec<u8>,
                                    > = state
                                        .pending_hello
                                        .iter()
                                        .filter(|((fp, _), e)| {
                                            fp.eq_ignore_ascii_case(&to_norm)
                                                && e.session_epoch == cur_epoch
                                                && e.msg_id == msg_id
                                        })
                                        .filter_map(|(_, e)| {
                                            e.probe_key.clone().zip(e.cached_probe_bytes.clone())
                                        })
                                        .collect();
                                    let mut new_entries: Vec<(
                                        (String, String),
                                        PendingHelloEntry,
                                    )> = Vec::new();
                                    if let Some(session) = state.find_session_mut(&to_norm) {
                                        if session.state == SessionState::Established {
                                            for cand in &mut session.candidate_sessions {
                                                if cand.spec.project_id != project_id {
                                                    continue;
                                                }
                                                if cand.spec.retain_primary_on_promote
                                                    && !fanout_retained_candidates
                                                {
                                                    continue;
                                                }
                                                let pkey = (
                                                    cand.spec.peer_salt_hex.clone(),
                                                    cand.spec.own_salt_hex.clone(),
                                                );
                                                if let Some(bytes) = existing_by_key.get(&pkey) {
                                                    created_or_cached.push(bytes.clone());
                                                } else {
                                                    let handshake = InitiatorHandshake::start(
                                                        &self.identity,
                                                        &peer_fp_parsed,
                                                    );
                                                    let eph_hex =
                                                        hex::encode(handshake.public_key());
                                                    let nonce_id = Identity::generate();
                                                    let nonce = hex::encode(
                                                        &nonce_id.fingerprint().as_bytes()[..4],
                                                    );
                                                    let msg = format!(
                                                        "peerpact-hello-v2:init:{nonce}:{project_id}:{}:{eph_hex}",
                                                        self.device_fp
                                                    );
                                                    let sig_hex = hex::encode(
                                                        self.identity.sign(msg.as_bytes()),
                                                    );
                                                    let probe_frame = PeerFrame::Hello {
                                                        project_id: project_id.to_owned(),
                                                        ephemeral_key: eph_hex,
                                                        signature: format!(
                                                            "v2:init:{nonce}:{sig_hex}"
                                                        ),
                                                    };
                                                    let seq = self
                                                        .peer
                                                        .frame_seq
                                                        .fetch_add(1, Ordering::SeqCst)
                                                        + 1;
                                                    if let Ok(sealed) = seal_frame(
                                                        &mut cand.session,
                                                        &self.identity,
                                                        &peer_fp_parsed,
                                                        &project_id,
                                                        seq,
                                                        peerpact_store::now_ms(),
                                                        &probe_frame,
                                                    ) {
                                                        if let Ok(bytes) =
                                                            serde_json::to_vec(&sealed)
                                                        {
                                                            created_or_cached.push(bytes.clone());
                                                            new_entries.push((
                                                                (to_norm.clone(), nonce),
                                                                PendingHelloEntry {
                                                                    handshake,
                                                                    session_epoch: cur_epoch,
                                                                    msg_id: msg_id.clone(),
                                                                    waiter_id: primary_waiter_id,
                                                                    probe_key: Some(pkey),
                                                                    cached_probe_bytes: Some(bytes),
                                                                },
                                                            ));
                                                            created_new_probe = true;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    for (k, v) in new_entries {
                                        state.pending_hello.insert(k, v);
                                    }
                                }
                                if created_new_probe {
                                    let _saved = self.save_peer_session(&to_norm).await;
                                }
                                created_or_cached
                            } else {
                                Vec::new()
                            };
                            PostSubmitFollowup::RelayCandidateProbes(probe_blobs)
                        } else {
                            let _acked = self.store.ack(&msg_id).await;
                            self.delete_outbox_revoked_marker(&msg_id).await;
                            if let Ok(mut cooldowns) = self.peer.outbox_retry_until_ms.lock() {
                                cooldowns.remove(&to_norm);
                            }
                            if let Ok(mut failed) = self.peer.delivery_failed_peers.lock() {
                                failed.remove(&to_norm);
                            }
                            if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
                                errs.remove(&msg_id);
                            }
                            if let Ok(mut attempts) = self.peer.hello_relay_attempts.lock() {
                                attempts.remove(&msg_id);
                            }
                            if receipt == crate::peer::server::SubmitReceipt::PeerAcked {
                                let confirmed_info =
                                    self.peer.state.lock().ok().and_then(|mut st| {
                                        let (info, epochs) = {
                                            let s = st.find_session_mut(&to_norm)?;
                                            let spec = s.unconfirmed_candidate_spec.take()?;
                                            let rb = s.probe_rollback.take();
                                            s.candidate_sessions.clear();
                                            let old_epoch = s.session_epoch;
                                            s.session_epoch = old_epoch.saturating_add(1);
                                            let new_epoch = s.session_epoch;
                                            let mut snaps = Vec::new();
                                            for rsnap in std::mem::take(
                                                &mut s.pending_outbox_reseal_snapshots,
                                            ) {
                                                push_unique_reseal_snapshot(&mut snaps, rsnap);
                                            }
                                            if let Some(rb) = rb {
                                                push_unique_reseal_snapshot(
                                                    &mut snaps,
                                                    rb.snapshot,
                                                );
                                            }
                                            for prev in &s.previous_sessions {
                                                push_unique_reseal_snapshot(
                                                    &mut snaps,
                                                    prev.session.snapshot(),
                                                );
                                            }
                                            (
                                                (
                                                    PromotedCandidateMeta {
                                                        peer_fp: to_norm.clone(),
                                                        spec,
                                                    },
                                                    snaps,
                                                ),
                                                (old_epoch, new_epoch),
                                            )
                                        };
                                        for ((fp, _), e) in &mut st.pending_hello {
                                            if fp.eq_ignore_ascii_case(&to_norm)
                                                && e.session_epoch == epochs.0
                                            {
                                                e.session_epoch = epochs.1;
                                            }
                                        }
                                        Some(info)
                                    });
                                if let Some((meta, snaps)) = confirmed_info {
                                    let _committed =
                                        crate::manual_auth::commit_promoted_candidate_metadata(
                                            self, &meta,
                                        )
                                        .await;
                                    let _purged = self
                                        .purge_revoked_outbox_rows_locked(
                                            &enqueue_guard,
                                            &project_id,
                                            &to_norm,
                                        )
                                        .await;
                                    if !snaps.is_empty() {
                                        let outcome = self
                                            .reseal_pending_non_hello_outbox_locked(
                                                &enqueue_guard,
                                                &project_id,
                                                &to_norm,
                                                &snaps,
                                                None,
                                                false,
                                            )
                                            .await;
                                        if outcome.reordered_tail {
                                            skip_peers.insert(to_norm.clone());
                                            epoch_shifted = true;
                                        }
                                    }
                                    let _saved = self.save_peer_session(&to_norm).await;
                                }
                            }
                            let meta = self
                                .peer
                                .outbox_meta
                                .lock()
                                .ok()
                                .and_then(|mut m| m.remove(&msg_id))
                                .unwrap_or_else(|| OutboxMeta {
                                    kind: "frame".to_owned(),
                                    channel: None,
                                    ref_id: None,
                                    is_hello_init,
                                });
                            let evidence = receipt.delivery_evidence();
                            self.record_flow_event_with_evidence(
                                &project_id,
                                "frame_sent",
                                &self.device_fp,
                                Some(&to),
                                meta.channel.as_deref(),
                                &format!("{}: {}", meta.kind, evidence.label()),
                                meta.ref_id.as_deref(),
                                match receipt {
                                    crate::peer::server::SubmitReceipt::RelayQueued => "relay_ws_http",
                                    crate::peer::server::SubmitReceipt::PeerAcked => self.peer_transport_path(&project_id, &to),
                                },
                                Vec::new(),
                                Some(evidence),
                            );
                            sent = sent.saturating_add(1);
                            PostSubmitFollowup::Done
                        }
                    }
                    Err(code) => {
                        let is_superseded_after = self
                            .peer
                            .superseded_outbox_msgs
                            .lock()
                            .ok()
                            .is_some_and(|mut sup| sup.remove(&msg_id));
                        if is_superseded_after {
                            let _del = sqlx::query(
                                "DELETE FROM outbox WHERE msg_id = ? AND acked_at IS NULL",
                            )
                            .bind(&msg_id)
                            .execute(self.store.pool())
                            .await;
                            self.delete_outbox_revoked_marker(&msg_id).await;
                            if let Ok(mut meta_map) = self.peer.outbox_meta.lock() {
                                meta_map.remove(&msg_id);
                            }
                            if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
                                errs.remove(&msg_id);
                            }
                            epoch_shifted = true;
                            PostSubmitFollowup::Done
                        } else if self.peer_session_epoch(&to_norm) != peer_epoch_before {
                            if !is_hello {
                                if self.is_outbox_revoked_rejected(&msg_id).await {
                                    let _del = sqlx::query(
                                        "DELETE FROM outbox WHERE msg_id = ? AND acked_at IS NULL",
                                    )
                                    .bind(&msg_id)
                                    .execute(self.store.pool())
                                    .await;
                                    self.delete_outbox_revoked_marker(&msg_id).await;
                                    if let Ok(mut meta_map) = self.peer.outbox_meta.lock() {
                                        meta_map.remove(&msg_id);
                                    }
                                    if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
                                        errs.remove(&msg_id);
                                    }
                                } else {
                                    let snaps_opt =
                                        self.peer.state.lock().ok().and_then(|mut st| {
                                            let s = st.find_session_mut(&to_norm)?;
                                            if s.state != SessionState::Established
                                                || s.project_id != project_id
                                                || s.is_unconfirmed_candidate()
                                            {
                                                return None;
                                            }
                                            let mut v = Vec::new();
                                            for rsnap in std::mem::take(
                                                &mut s.pending_outbox_reseal_snapshots,
                                            ) {
                                                push_unique_reseal_snapshot(&mut v, rsnap);
                                            }
                                            if let Some(ref rb) = s.probe_rollback {
                                                push_unique_reseal_snapshot(
                                                    &mut v,
                                                    rb.snapshot.clone(),
                                                );
                                            }
                                            for prev in &s.previous_sessions {
                                                push_unique_reseal_snapshot(
                                                    &mut v,
                                                    prev.session.snapshot(),
                                                );
                                            }
                                            Some(v)
                                        });
                                    if let Some(snaps) = snaps_opt {
                                        if !snaps.is_empty() {
                                            let _resealed = self
                                                .reseal_pending_non_hello_outbox_locked(
                                                    &enqueue_guard,
                                                    &project_id,
                                                    &to_norm,
                                                    &snaps,
                                                    None,
                                                    false,
                                                )
                                                .await;
                                        }
                                    }
                                }
                            }
                            skip_peers.insert(to_norm.clone());
                            epoch_shifted = true;
                            PostSubmitFollowup::Done
                        } else if is_hello {
                            match self.classify_hello_mismatch_action(
                                &to_norm,
                                &project_id,
                                &msg_id,
                                peer_epoch_before,
                                code,
                                true,
                            ) {
                                HelloMismatchAction::Superseded => {
                                    let _del = sqlx::query(
                                        "DELETE FROM outbox WHERE msg_id = ? AND acked_at IS NULL",
                                    )
                                    .bind(&msg_id)
                                    .execute(self.store.pool())
                                    .await;
                                    if let Ok(mut sup) = self.peer.superseded_outbox_msgs.lock() {
                                        sup.remove(&msg_id);
                                    }
                                    if let Ok(mut meta_map) = self.peer.outbox_meta.lock() {
                                        meta_map.remove(&msg_id);
                                    }
                                    if let Ok(mut errs) = self.peer.outbox_last_error.lock() {
                                        errs.remove(&msg_id);
                                    }
                                    epoch_shifted = true;
                                    PostSubmitFollowup::Done
                                }
                                HelloMismatchAction::EpochShifted => {
                                    skip_peers.insert(to_norm.clone());
                                    epoch_shifted = true;
                                    PostSubmitFollowup::Done
                                }
                                HelloMismatchAction::PromoteCandidate
                                | HelloMismatchAction::RollbackSpeculative => {
                                    skip_peers.insert(to_norm.clone());
                                    retry_candidates.push((
                                        project_id.clone(),
                                        to_norm.clone(),
                                        msg_id.clone(),
                                        peer_epoch_before,
                                    ));
                                    PostSubmitFollowup::Done
                                }
                                HelloMismatchAction::RecordFailure => {
                                    let still_exists: Option<i64> = sqlx::query_scalar(
                                        "SELECT 1 FROM outbox WHERE msg_id = ? AND acked_at IS NULL LIMIT 1",
                                    )
                                    .bind(&msg_id)
                                    .fetch_optional(self.store.pool())
                                    .await
                                    .ok()
                                    .flatten();
                                    if still_exists.is_none() {
                                        skip_peers.insert(to_norm.clone());
                                        epoch_shifted = true;
                                        PostSubmitFollowup::Done
                                    } else {
                                        PostSubmitFollowup::RecordFailure(code)
                                    }
                                }
                            }
                        } else if matches!(code, ErrorCode::HashMismatch | ErrorCode::PeerRevoked) {
                            let has_cands_or_rb = self.peer.state.lock().ok().is_some_and(|st| {
                                st.find_session(&to_norm).is_some_and(|s| {
                                    s.state == SessionState::Established
                                        && s.project_id == project_id
                                        && (s
                                            .candidate_sessions
                                            .iter()
                                            .any(|c| c.spec.project_id == project_id)
                                            || (code == ErrorCode::HashMismatch
                                                && (s.probe_rollback.is_some()
                                                    || s.unconfirmed_candidate_spec.is_some())))
                                })
                            });
                            if has_cands_or_rb {
                                // Check whether an unacked FrameKind::Hello row exists for (project_id, to_norm).
                                let hello_msg_id: Option<String> = sqlx::query_scalar(
                                    "SELECT msg_id FROM outbox
                                     WHERE acked_at IS NULL
                                       AND project_id = ?
                                       AND LOWER(peer_fp) = LOWER(?)
                                       AND instr(CAST(frame_blob AS TEXT), '\"kind\":\"hello\"') > 0
                                     ORDER BY rowid ASC LIMIT 1",
                                )
                                .bind(&project_id)
                                .bind(&to_norm)
                                .fetch_optional(self.store.pool())
                                .await
                                .ok()
                                .flatten();
                                if let Some(h_mid) = hello_msg_id {
                                    if code == ErrorCode::PeerRevoked {
                                        PostSubmitFollowup::RecordRevokedAndPromote {
                                            hello_msg_id: h_mid,
                                        }
                                    } else {
                                        let next_def =
                                            peerpact_store::now_ms().saturating_add(5_000);
                                        let _upd = sqlx::query(
                                            "UPDATE outbox SET next_attempt_at = ?
                                             WHERE msg_id = ? AND acked_at IS NULL",
                                        )
                                        .bind(next_def)
                                        .bind(&msg_id)
                                        .execute(self.store.pool())
                                        .await;
                                        skip_peers.insert(to_norm.clone());
                                        retry_candidates.push((
                                            project_id.clone(),
                                            to_norm.clone(),
                                            h_mid,
                                            peer_epoch_before,
                                        ));
                                        PostSubmitFollowup::DeferQuietly
                                    }
                                } else if code == ErrorCode::HashMismatch {
                                    PostSubmitFollowup::PromoteRetry(peer_epoch_before)
                                } else {
                                    PostSubmitFollowup::RecordFailure(code)
                                }
                            } else {
                                PostSubmitFollowup::RecordFailure(code)
                            }
                        } else {
                            PostSubmitFollowup::RecordFailure(code)
                        }
                    }
                }
                    },
                )
                .await;
            drop(_row_access);

            match post_followup {
                PostSubmitFollowup::Done | PostSubmitFollowup::DeferQuietly => {}
                PostSubmitFollowup::RelayCandidateProbes(probe_blobs) => {
                    for probe_bytes in probe_blobs {
                        let _res = sink
                            .submit_with_outcome(&project_id, &to, &probe_bytes)
                            .await;
                    }
                }
                PostSubmitFollowup::PromoteRetry(epoch_before) => {
                    skip_peers.insert(to_norm.clone());
                    retry_candidates.push((project_id, to_norm, msg_id, epoch_before));
                }
                PostSubmitFollowup::RecordRevokedAndPromote { hello_msg_id } => {
                    self.record_outbox_failure_for_row(
                        &project_id,
                        &to,
                        &to_norm,
                        &msg_id,
                        ErrorCode::PeerRevoked,
                        Some(peer_epoch_before),
                    )
                    .await;
                    skip_peers.insert(to_norm.clone());
                    retry_candidates.push((project_id, to_norm, hello_msg_id, peer_epoch_before));
                }
                PostSubmitFollowup::RecordFailure(code) => {
                    self.record_outbox_failure_for_row(
                        &project_id,
                        &to,
                        &to_norm,
                        &msg_id,
                        code,
                        Some(peer_epoch_before),
                    )
                    .await;
                    skip_peers.insert(to_norm);
                }
            }
        }
        FlushOnceReport {
            sent,
            retry_candidates,
            orphaned_hello_inits,
            epoch_shifted,
        }
    }

    /// Send every due outbox row through the installed sink.
    ///
    /// Returns how many rows were acknowledged. A row whose submit fails is left
    /// unacked and its `next_attempt_at` is pushed forward, so one dead peer cannot
    /// spin the loop or block the rows behind it.
    pub async fn flush_outbox(&self) -> usize {
        crate::graph_observation::reconcile(self).await;
        crate::task_status::reconcile(self).await;
        crate::artifact_transfer::reconcile(self).await;
        let mut total_sent = 0usize;
        for _ in 0..=(crate::manual_auth::MAX_EXPORT_SALTS + 4) {
            for (proj, peer_fp) in self.pending_reconcile_peers() {
                self.reconcile_replaced_session_outbox_with_extra(&proj, &peer_fp, &[], false)
                    .await;
            }
            let report = self.flush_outbox_once().await;
            total_sent = total_sent.saturating_add(report.sent);
            if self.kill_switch.guard().is_err() {
                break;
            }
            let mut should_reflush = report.epoch_shifted;
            for (project_id, peer_fp, msg_id) in report.orphaned_hello_inits {
                if self
                    .reseal_orphaned_hello_init(&project_id, &peer_fp, &msg_id)
                    .await
                {
                    should_reflush = true;
                }
            }
            for (project_id, peer_fp, msg_id, expected_epoch) in report.retry_candidates {
                match self
                    .promote_next_candidate_for_hello(
                        &project_id,
                        &peer_fp,
                        &msg_id,
                        expected_epoch,
                    )
                    .await
                {
                    Ok(
                        CandidatePromoteOutcome::Promoted
                        | CandidatePromoteOutcome::AlreadyResolved,
                    ) => {
                        should_reflush = true;
                    }
                    Ok(CandidatePromoteOutcome::Exhausted {
                        msg_id: eff_msg_id,
                        epoch: eff_epoch,
                    }) => {
                        self.record_outbox_failure_for_row(
                            &project_id,
                            &peer_fp,
                            &peer_fp,
                            &eff_msg_id,
                            ErrorCode::HashMismatch,
                            Some(eff_epoch),
                        )
                        .await;
                    }
                    Err(code) => {
                        self.record_outbox_failure_for_row(
                            &project_id,
                            &peer_fp,
                            &peer_fp,
                            &msg_id,
                            code,
                            Some(expected_epoch),
                        )
                        .await;
                    }
                }
            }
            if !should_reflush {
                break;
            }
        }
        total_sent
    }

    // A legacy SPAKE proof carries only the signature. Fence it against
    // the actual subscription project using the local pending pairing scope,
    // not remote JSON or a default project. Old unconfigured projects keep
    // their wire behavior; explicit modes never use cross-project pairing.
    pub(crate) async fn observe_relay_bytes_scoped(
        &self,
        bytes: &[u8],
        relay_project: &str,
    ) -> Result<(), ErrorCode> {
        if let Ok(value) = serde_json::from_slice::<Value>(bytes) {
            if value.get("signature").is_some() && value.get("project_id").is_none() {
                let pending = self
                    .peer
                    .state
                    .lock()
                    .map_err(|_| ErrorCode::NotPaired)?
                    .pending
                    .as_ref()
                    .map(|p| p.project_id.clone());
                if let Some(project) = pending {
                    if project != relay_project
                        && (!matches!(
                            crate::project_transport_policy::load_runtime(&self.store, &project)
                                .await,
                            Ok(None)
                        ) || !matches!(
                            crate::project_transport_policy::load_runtime(
                                &self.store,
                                relay_project
                            )
                            .await,
                            Ok(None)
                        ))
                    {
                        return Err(ErrorCode::HashMismatch);
                    }
                }
            }
        }
        self.observe_relay_bytes(bytes).await
    }

    /// Feed a relay-delivered payload that is not a sealed frame to the pairing layer.
    ///
    /// The relay carries four kinds of JSON: the three pairing messages and sealed
    /// frames. This handles the three and ignores the rest, which is why it can be
    /// called on every byte the relay hands over without a discriminator on the wire.
    ///
    /// # Errors
    ///
    /// Returns the pairing layer's refusal, so a host that is mid-exchange can report
    /// a bad share rather than dropping it silently.
    pub async fn observe_relay_bytes(&self, bytes: &[u8]) -> Result<(), ErrorCode> {
        let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
            return Ok(());
        };
        let Some(object) = value.as_object() else {
            return Ok(());
        };
        // A sealed frame also has a `signature`, so it would decode as a
        // `PairingProof` — serde ignores unknown fields. Checking for the frame's own
        // routing header first is what keeps the two shapes apart.
        if object.contains_key("header") {
            return Ok(());
        }
        // A host's answer: the joiner cannot complete the exchange inside this loop
        // (that needs the tool call, and the tool result), so the answer is stashed and
        // `peerpact_pair_join` picks it up on its next invocation.
        if object.contains_key("spake2_share") && object.contains_key("role") {
            let Ok(response) = serde_json::from_value::<PairingResponse>(value) else {
                return Ok(());
            };
            let _membership_guard = self.auth_membership_lock.lock().await;
            self.verify_legacy_pair_scope(&response.project_id, &response.identity)
                .await?;
            crate::roster::enforce_re_admission_allowed(
                &self.store,
                &response.project_id,
                &response.identity,
            )
            .await?;
            {
                let mut state = self.peer.state.lock().map_err(|_| ErrorCode::NotPaired)?;
                if !state.pending.as_ref().is_some_and(|pending| {
                    pending.side == crate::peer::pairing::Spake2Side::Joiner
                        && pending.project_id == response.project_id
                        && pending.is_live(peerpact_store::now_ms())
                }) {
                    return Ok(());
                }
                if let Some(slot) = state.relay_pair_reply.as_ref() {
                    if slot.host == response.fingerprint().to_hex()
                        && slot.project == response.project_id
                    {
                        if let Some(slot) = state.relay_pair_reply.take() {
                            let _delivered = slot.sender.send(response);
                        }
                    }
                    return Ok(());
                }
            }
            if let Ok(encoded) = serde_json::to_string(&response) {
                let _saved = self
                    .store
                    .set_local(KEY_PAIR_JOINER_RESPONSE, &encoded)
                    .await;
            }
            if let Ok(mut state) = self.peer.state.lock() {
                state.pairing_response = Some(response);
            }
            return Ok(());
        }
        // A joiner's opening message: the host can answer without any further input,
        // so it does so here and leaves the response for the relay client to send.
        if object.contains_key("spake2_share") {
            let Ok(request) = serde_json::from_value::<PairingRequest>(value) else {
                return Ok(());
            };
            let answer = self.host_pair_answer(&request).await?;
            let body = serde_json::to_vec(&answer).map_err(|_| ErrorCode::HashMismatch)?;
            if let Some(sink) = self.sink() {
                let _sent = sink
                    .submit(&request.project_id, &request.fingerprint().to_hex(), &body)
                    .await;
            }
            return Ok(());
        }
        if object.contains_key("signature") {
            let Ok(proof) = serde_json::from_value::<PairingProof>(value) else {
                return Ok(());
            };
            let _outcome = self.host_pair_complete(&proof).await?;
            if self.kill_switch.guard().is_ok()
                && (self.graph_pending.load(Ordering::Acquire)
                    || self.store.pending_count().await.unwrap_or(0) > 0)
            {
                let _flushed = self.flush_outbox().await;
            }
        }
        Ok(())
    }

    /// Answer a joiner's [`PairingRequest`] as the host.
    ///
    /// The request is stashed because the host needs it again at proof time: it holds
    /// the joiner's GitHub handle and the repo to check, neither of which is carried
    /// by the proof.
    ///
    /// # Errors
    ///
    /// * [`ErrorCode::NotPaired`] when this node has no pairing in flight, or the
    ///   request names another project.
    /// * [`ErrorCode::HashMismatch`] when the joiner's share is malformed.
    pub async fn host_pair_answer(
        &self,
        request: &PairingRequest,
    ) -> Result<PairingResponse, ErrorCode> {
        let _membership_guard = self.auth_membership_lock.lock().await;
        self.verify_single_peer_scope(&request.project_id, &request.identity)
            .await?;
        crate::roster::enforce_re_admission_allowed(
            &self.store,
            &request.project_id,
            &request.identity,
        )
        .await?;
        let (mut pending, role) = {
            let Ok(mut state) = self.peer.state.lock() else {
                return Err(ErrorCode::NotPaired);
            };
            let Some(pending) = state.pending.take() else {
                return Err(ErrorCode::NotPaired);
            };
            let role = state.next_role.clone();
            (pending, role)
        };
        let now = peerpact_store::now_ms();
        let answered = exchange::host_answer(&mut pending, &self.identity, request, &role, now);
        let updated_code = pending.code.clone();
        let updated_attempts = pending.attempts;
        let still_live = pending.is_live(now);
        // Put the exchange back either way: a malformed share must leave the host able
        // to accept a well-formed retry, and the attempts counter has already moved.
        if let Ok(mut state) = self.peer.state.lock() {
            if let Some(session) = state.codes.get_mut(&updated_code) {
                session.attempts = updated_attempts;
            }
            if !still_live {
                state.codes.remove(&updated_code);
                state.code_roles.remove(&updated_code);
            }
            if answered.is_ok() {
                state.host_request = Some(request.clone());
            }
            state.pending = Some(pending);
        }
        if let Err(err) = self.persist_host_sessions().await {
            tracing::warn!(error = %err, "failed to persist host pairing attempts");
        }
        match answered {
            Ok(mut response) => {
                if response.display_name.is_none() {
                    response.display_name = self.local_display_name().await;
                }
                if let Ok(encoded) = serde_json::to_string(request) {
                    if let Err(err) = self.store.set_local(KEY_PAIR_HOST_REQUEST, &encoded).await {
                        tracing::warn!(error = %err, "failed to persist host pairing request");
                    }
                }
                Ok(response)
            }
            Err(code) => {
                if let Err(err) = self
                    .store
                    .audit(
                        "peer",
                        "pair.host",
                        Some(&request.identity.fingerprint.to_hex()),
                        AuditResult::Denied,
                        Some(&json!({ "code": code.as_str() }).to_string()),
                    )
                    .await
                {
                    tracing::warn!(error = %err, "failed to record host_pair_answer denial audit");
                }
                Err(code)
            }
        }
    }

    /// Verify the joiner's [`PairingProof`] and establish the host's session.
    ///
    /// # Errors
    ///
    /// * [`ErrorCode::NotPaired`] when no request was answered first.
    /// * [`ErrorCode::HashMismatch`] when the proof does not verify.
    /// * [`ErrorCode::PeerRevoked`] when GitHub reports a hard failure.
    pub async fn host_pair_complete(&self, proof: &PairingProof) -> Result<HostOutcome, ErrorCode> {
        {
            let _membership_guard = self.auth_membership_lock.lock().await;
            let request = self
                .peer
                .state
                .lock()
                .map_err(|_| ErrorCode::NotPaired)?
                .host_request
                .clone()
                .ok_or(ErrorCode::NotPaired)?;
            self.verify_legacy_pair_scope(&request.project_id, &request.identity)
                .await?;
            crate::roster::enforce_re_admission_allowed(
                &self.store,
                &request.project_id,
                &request.identity,
            )
            .await?;
        }
        let (pending, request, role) = {
            let Ok(mut state) = self.peer.state.lock() else {
                return Err(ErrorCode::NotPaired);
            };
            let Some(pending) = state.pending.take() else {
                return Err(ErrorCode::NotPaired);
            };
            let Some(request) = state.host_request.clone() else {
                state.pending = Some(pending);
                return Err(ErrorCode::NotPaired);
            };
            let role = state.next_role.clone();
            (pending, request, role)
        };
        let spent_code = pending.code.clone();

        let client = reqwest::Client::new();
        let endpoints = github_endpoints();
        // The PAT never travels on the wire, so the host has none to offer: the
        // contributor check runs unauthenticated and a private repo degrades to
        // `step_up`, which is exactly the case `peerpact_pair_approve` exists for.
        let context = GithubContext {
            repo: request.repo.clone(),
            pat: None,
        };
        match exchange::host_complete(
            &pending,
            &self.identity,
            proof,
            &role,
            &client,
            &endpoints,
            &context,
            &request,
        )
        .await
        {
            Ok(established) => {
                let membership_guard = self.auth_membership_lock.lock().await;
                let fingerprint = established.peer.fingerprint.to_hex();
                if let Err(code) = self
                    .verify_legacy_pair_scope(&request.project_id, &established.peer)
                    .await
                {
                    // A different local action may have paired this fp while
                    // the external GitHub verification was pending. Leave
                    // the established membership and all durable state intact.
                    if let Ok(mut state) = self.peer.state.lock() {
                        if state.pending.is_none() {
                            state.pending = Some(pending);
                        }
                    }
                    return Err(code);
                }
                if let Err(code) = crate::roster::enforce_re_admission_allowed(
                    &self.store,
                    &request.project_id,
                    &established.peer,
                )
                .await
                {
                    if let Ok(mut state) = self.peer.state.lock() {
                        if state.pending.is_none() {
                            state.pending = Some(pending);
                        }
                    }
                    return Err(code);
                }
                if let Ok(mut state) = self.peer.state.lock() {
                    state.host_request = None;
                    state.codes.remove(&spent_code);
                    state.code_roles.remove(&spent_code);
                }
                let _cleared = self.clear_local_key(KEY_PAIR_HOST_REQUEST).await;
                let _persisted = self.persist_host_sessions().await;
                let (persisted_extra_snaps, persisted_was_revoked) = self
                    .load_persisted_session_snapshots_for_reconcile(
                        &fingerprint,
                        &request.project_id,
                    )
                    .await;
                self.install_session(
                    &established.peer,
                    &request.project_id,
                    &established.role,
                    established.session,
                )
                .await;
                if let Err(code) = self.save_peer_session(&fingerprint).await {
                    tracing::warn!(
                        code = code.as_str(),
                        peer = %fingerprint,
                        "failed to persist host peer session"
                    );
                }
                self.reconcile_replaced_session_outbox_with_extra(
                    &request.project_id,
                    &fingerprint,
                    &persisted_extra_snaps,
                    persisted_was_revoked,
                )
                .await;
                self.record_peer(
                    &request.project_id,
                    &established.peer,
                    &established.trust_state,
                    &established.role,
                    request.display_name.as_deref(),
                    request.github_username.as_deref(),
                )
                .await;
                drop(membership_guard);
                if self.kill_switch.guard().is_ok() {
                    let _synced = self
                        .enqueue_local_member_tags_to(&request.project_id, &fingerprint)
                        .await;
                    let _synced_profile = self
                        .enqueue_local_node_profile_to(&request.project_id, &fingerprint)
                        .await;
                }
                let _audit = self
                    .store
                    .audit(
                        "peer",
                        "pair.host",
                        Some(&fingerprint),
                        AuditResult::Ok,
                        Some(&format!("{{\"trust\":\"{}\"}}", established.trust_state)),
                    )
                    .await;
                let _telemetry = self
                    .record_telemetry(
                        &request.project_id,
                        "pairing",
                        "info",
                        &json!({
                            "fingerprint": fingerprint,
                            "trust_state": established.trust_state,
                            "github": established.github.verdict(),
                        })
                        .to_string(),
                    )
                    .await;
                Ok(HostOutcome {
                    fingerprint,
                    role: established.role,
                    trust_state: established.trust_state,
                    github_verdict: established.github.verdict(),
                    github: established.github,
                })
            }
            Err(code) => {
                // The exchange is not restored: a proof that failed verification must
                // burn the offers, or a guess could be retried against a live key.
                if let Ok(mut state) = self.peer.state.lock() {
                    state.host_request = None;
                    state.codes.remove(&spent_code);
                    state.code_roles.remove(&spent_code);
                }
                let _cleared = self.clear_local_key(KEY_PAIR_HOST_REQUEST).await;
                let _persisted = self.persist_host_sessions().await;
                if let Err(err) = self
                    .store
                    .audit(
                        "peer",
                        "pair.host",
                        Some(&request.identity.fingerprint.to_hex()),
                        AuditResult::Denied,
                        Some(&json!({ "code": code.as_str() }).to_string()),
                    )
                    .await
                {
                    tracing::warn!(error = %err, "failed to audit host_pair_complete denial");
                }
                Err(code)
            }
        }
    }

    /// Build the event a board post produces, for the hook queue.
    #[must_use]
    pub fn event_for(&self, seq: i64, body: &str) -> Event {
        Event {
            seq,
            project_id: "default".to_owned(),
            channel_id: "general".to_owned(),
            kind: "board.post".to_owned(),
            author_fp: self.device_fp.clone(),
            author_name: "local".to_owned(),
            body: body.to_owned(),
            received_at: peerpact_store::now_ms(),
            mentions: Vec::new(),
            tags: Vec::new(),
            ref_seq: None,
            thread_id: None,
            channel_subscribed: None,
        }
    }

    pub(crate) async fn local_role_for_project(&self, project_id: &str) -> Option<String> {
        if let Ok(Some(role)) = self
            .store
            .get_local(&format!("local_role.{project_id}"))
            .await
        {
            let trimmed = role.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
        std::env::var("PEERPACT_LOCAL_ROLE")
            .ok()
            .map(|r| r.trim().to_owned())
            .filter(|r| !r.is_empty())
    }

    pub(crate) async fn local_group_for_project(&self, project_id: &str) -> Option<String> {
        if let Ok(Some(group)) = self
            .store
            .get_local(&format!("local_group.{project_id}"))
            .await
        {
            let trimmed = group.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
        std::env::var("PEERPACT_LOCAL_GROUP")
            .ok()
            .map(|g| g.trim().to_owned())
            .filter(|g| !g.is_empty())
    }

    pub(crate) async fn record_artifact_blob(
        &self,
        hash: &str,
        size_bytes: u64,
        mime: Option<&str>,
        rel_path_hint: Option<&str>,
        complete: bool,
    ) -> Result<(), StoreError> {
        let size_i64 = i64::try_from(size_bytes).unwrap_or(i64::MAX);
        let complete_i64 = i64::from(complete);
        sqlx::query(
            "INSERT INTO artifact_blobs
               (hash, size_bytes, mime, rel_path_hint, complete, created_at)
             VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT(hash) DO UPDATE SET
               mime = COALESCE(artifact_blobs.mime, excluded.mime),
               rel_path_hint = COALESCE(artifact_blobs.rel_path_hint, excluded.rel_path_hint),
               complete = MAX(artifact_blobs.complete, excluded.complete)",
        )
        .bind(hash)
        .bind(size_i64)
        .bind(mime)
        .bind(rel_path_hint)
        .bind(complete_i64)
        .bind(peerpact_store::now_ms())
        .execute(self.store.pool())
        .await?;
        Ok(())
    }

    pub(crate) async fn channel_subscription_state(
        &self,
        project_id: &str,
        channel: &str,
    ) -> Option<String> {
        let pid_t = project_id.trim();
        let ch_t = channel.trim();
        if pid_t.is_empty() || ch_t.is_empty() {
            return None;
        }
        let v2_key = crate::graph::format_channel_sub_v2_key(project_id, ch_t);
        if let Ok(Some(val)) = self.store.get_local(&v2_key).await {
            return Some(val);
        }
        let legacy_key = format!("channel_sub.{project_id}.{ch_t}");
        let legacy_val = self.store.get_local(&legacy_key).await.ok().flatten()?;
        let raw_tail = format!("{project_id}.{ch_t}");

        let v2_keys = sqlx::query_scalar::<_, String>(
            "SELECT k FROM local_device WHERE k LIKE 'channel_sub_v2.%'",
        )
        .fetch_all(self.store.pool())
        .await
        .ok()?;
        for k in v2_keys {
            if let Some((owner, ch)) = crate::graph::parse_channel_sub_v2_key(&k) {
                if (owner != project_id || ch != ch_t) && format!("{owner}.{ch}") == raw_tail {
                    return None;
                }
            }
        }

        let raw_channel_pairs: Vec<(String, String)> =
            sqlx::query_as::<_, (String, String)>("SELECT project_id, name FROM channels")
                .fetch_all(self.store.pool())
                .await
                .ok()?;
        let db_known_projects: Vec<String> =
            sqlx::query_scalar::<_, String>("SELECT project_id FROM projects")
                .fetch_all(self.store.pool())
                .await
                .ok()?
                .into_iter()
                .filter(|pid| !pid.trim().is_empty())
                .collect();
        let channel_pairs = crate::graph::augment_channel_pairs_from_known_projects(
            &raw_channel_pairs,
            &db_known_projects,
            &[raw_tail.as_str()],
        );
        let mut known_projects = db_known_projects;
        if !known_projects.iter().any(|p| p.trim() == project_id) {
            known_projects.push(project_id.to_owned());
        }

        let (owner, ch) = crate::graph::resolve_legacy_channel_sub_owner(
            &raw_tail,
            &channel_pairs,
            &known_projects,
            false,
        )?;
        (owner == project_id && ch == ch_t).then_some(legacy_val)
    }

    pub(crate) async fn resolve_thread_id_for_ref_seq(
        &self,
        project_id: &str,
        channel_id: &str,
        start_ref_seq: i64,
    ) -> Option<String> {
        let mut cur = start_ref_seq;
        let mut seen = HashSet::new();
        for _ in 0..64 {
            if !seen.insert(cur) {
                break;
            }
            let row: Option<(Option<i64>, String)> = sqlx::query_as(
                "SELECT ref_seq, body_json FROM messages
                 WHERE project_id = ? AND channel_id = ? AND seq = ?
                 ORDER BY rowid DESC LIMIT 1",
            )
            .bind(project_id)
            .bind(channel_id)
            .bind(cur)
            .fetch_optional(self.store.pool())
            .await
            .ok()
            .flatten();
            let (parent_opt, body_json) = row?;
            match parent_opt {
                Some(parent) => cur = parent,
                None => {
                    if let Ok(val) = serde_json::from_str::<Value>(&body_json) {
                        if let Some(tid) = val
                            .get("thread_id")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            return Some(tid.to_owned());
                        }
                    }
                    return Some(cur.to_string());
                }
            }
        }
        Some(cur.to_string())
    }

    pub(crate) async fn extract_and_resolve_mentions(
        &self,
        project_id: &str,
        text: &str,
        explicit: &[String],
    ) -> Vec<String> {
        let mut candidates: Vec<String> = Vec::new();
        for raw in explicit {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                candidates.push(trimmed.to_owned());
            }
        }
        for tok in extract_raw_mention_tokens(text) {
            candidates.push(tok);
        }
        if candidates.is_empty() {
            return Vec::new();
        }

        let online_for_project: HashSet<String> = self
            .online_sessions()
            .into_iter()
            .filter(|(_, proj)| proj == project_id)
            .map(|(fp, _)| fp.to_ascii_lowercase())
            .collect();
        let local_alias = self
            .store
            .get_local("alias")
            .await
            .ok()
            .flatten()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let local_role = self.local_role_for_project(project_id).await;
        let mut local_tags_cache: Option<Vec<String>> = None;
        let mut peer_tags_cache: Option<HashMap<String, crate::member_tags::PeerMemberTagsRecord>> =
            None;
        let mut project_fps_cache: Option<Vec<String>> = None;
        let local_group = self.local_group_for_project(project_id).await;

        let mut resolved = Vec::new();
        let mut seen = HashSet::new();
        let mut push_unique = |val: String| {
            if seen.insert(val.clone()) {
                resolved.push(val);
            }
        };

        for raw in candidates {
            if raw.eq_ignore_ascii_case("@all") || raw.eq_ignore_ascii_case("all") {
                push_unique("@all".to_owned());
                continue;
            }
            let tag_opt = if raw
                .get(..5)
                .is_some_and(|p| p.eq_ignore_ascii_case("@tag:"))
            {
                Some(&raw[5..])
            } else if raw.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("tag:")) {
                Some(&raw[4..])
            } else {
                None
            };
            if let Some(tag_raw) = tag_opt {
                if let Ok(norm_tag) = crate::member_tags::normalize_member_tag(tag_raw) {
                    if local_tags_cache.is_none() {
                        local_tags_cache = Some(
                            crate::member_tags::load_local_member_tags(&self.store, project_id)
                                .await
                                .map(|r| r.tags)
                                .unwrap_or_default(),
                        );
                    }
                    if local_tags_cache
                        .as_deref()
                        .is_some_and(|tags| tags.iter().any(|t| t == &norm_tag))
                    {
                        push_unique(format!("@{}", self.device_fp));
                    }
                    if project_fps_cache.is_none() {
                        project_fps_cache = Some(
                            sqlx::query_scalar::<_, String>(
                                "SELECT fingerprint FROM peers
                                 WHERE project_id = ? AND trust_state != 'revoked'
                                 ORDER BY fingerprint",
                            )
                            .bind(project_id)
                            .fetch_all(self.store.pool())
                            .await
                            .unwrap_or_default(),
                        );
                    }
                    if peer_tags_cache.is_none() {
                        peer_tags_cache = Some(
                            crate::member_tags::load_project_peer_tags(&self.store, project_id)
                                .await
                                .unwrap_or_default(),
                        );
                    }
                    if let (Some(fps), Some(tag_map)) =
                        (project_fps_cache.as_deref(), peer_tags_cache.as_ref())
                    {
                        for fp in fps {
                            if let Some(rec) = tag_map.get(&fp.to_ascii_lowercase()) {
                                let merged = crate::member_tags::merge_member_tags(
                                    &rec.self_tags,
                                    &rec.local_tags,
                                );
                                if merged.iter().any(|t| t == &norm_tag) {
                                    push_unique(format!("@{fp}"));
                                }
                            }
                        }
                    }
                }
                continue;
            }
            if let Some(role_raw) = raw
                .strip_prefix("@role:")
                .or_else(|| raw.strip_prefix("role:"))
            {
                let role = role_raw.trim();
                if role.is_empty() {
                    continue;
                }
                if local_role.as_deref() == Some(role) {
                    push_unique(format!("@{}", self.device_fp));
                }
                if let Ok(fps) = sqlx::query_scalar::<_, String>(
                    "SELECT fingerprint FROM peers
                     WHERE project_id = ? AND role = ? AND trust_state != 'revoked'",
                )
                .bind(project_id)
                .bind(role)
                .fetch_all(self.store.pool())
                .await
                {
                    for fp in fps {
                        if online_for_project.contains(&fp.to_ascii_lowercase()) {
                            push_unique(format!("@{fp}"));
                        }
                    }
                }
                continue;
            }
            if let Some(ch_raw) = raw.strip_prefix("@#").or_else(|| raw.strip_prefix('#')) {
                let ch = ch_raw.trim();
                if ch.is_empty() {
                    continue;
                }
                let exists: Option<i64> = sqlx::query_scalar(
                    "SELECT 1 FROM channels WHERE project_id = ? AND name = ? LIMIT 1",
                )
                .bind(project_id)
                .bind(ch)
                .fetch_optional(self.store.pool())
                .await
                .ok()
                .flatten();
                if exists.is_some() {
                    push_unique(format!("@#{ch}"));
                }
                continue;
            }

            let ident = raw.strip_prefix('@').unwrap_or(&raw).trim();
            if ident.is_empty() {
                continue;
            }
            if ident.eq_ignore_ascii_case(&self.device_fp) {
                push_unique(format!("@{}", self.device_fp));
                continue;
            }
            if let Ok(Some(fp)) = sqlx::query_scalar::<_, String>(
                "SELECT fingerprint FROM peers
                 WHERE project_id = ? AND LOWER(fingerprint) = LOWER(?) AND trust_state != 'revoked'
                 LIMIT 1",
            )
            .bind(project_id)
            .bind(ident)
            .fetch_optional(self.store.pool())
            .await
            {
                push_unique(format!("@{fp}"));
                continue;
            }
            if local_alias.as_deref() == Some(ident) {
                push_unique(format!("@{}", self.device_fp));
                continue;
            }
            if let Ok(fps) = sqlx::query_scalar::<_, String>(
                "SELECT fingerprint FROM peers
                 WHERE project_id = ? AND display_name = ?
                   AND LOWER(display_name) != LOWER(fingerprint)
                   AND trust_state != 'revoked'",
            )
            .bind(project_id)
            .bind(ident)
            .fetch_all(self.store.pool())
            .await
            {
                let mut matched_peer = false;
                for fp in fps {
                    push_unique(format!("@{fp}"));
                    matched_peer = true;
                }
                if matched_peer {
                    continue;
                }
            }
            if let Some(ref lg) = local_group {
                if group_matches_mention(lg, ident) {
                    push_unique(format!("@{ident}"));
                }
            }
        }
        resolved
    }

    pub(crate) async fn resolve_peer_targets(
        &self,
        project_id: &str,
        raw_targets: &[String],
    ) -> Result<Vec<String>, ErrorCode> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut push_unique = |fp: String| {
            if seen.insert(fp.clone()) {
                out.push(fp);
            }
        };

        let mut project_peers_cache: Option<Vec<(String, String, String)>> = None;
        let mut peer_tags_cache: Option<HashMap<String, crate::member_tags::PeerMemberTagsRecord>> =
            None;
        let mut local_alias_cache: Option<Option<String>> = None;

        for raw in raw_targets {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let tag_opt = if trimmed
                .get(..5)
                .is_some_and(|p| p.eq_ignore_ascii_case("@tag:"))
            {
                Some(&trimmed[5..])
            } else if trimmed
                .get(..4)
                .is_some_and(|p| p.eq_ignore_ascii_case("tag:"))
            {
                Some(&trimmed[4..])
            } else {
                None
            };
            if let Some(tag_raw) = tag_opt {
                let norm_tag =
                    crate::member_tags::normalize_member_tag(tag_raw).map_err(|err| err.code)?;
                if project_peers_cache.is_none() {
                    let rows: Vec<(String, String, String)> = sqlx::query_as(
                        "SELECT fingerprint, display_name, role FROM peers
                         WHERE project_id = ? AND trust_state != 'revoked'
                         ORDER BY fingerprint",
                    )
                    .bind(project_id)
                    .fetch_all(self.store.pool())
                    .await
                    .unwrap_or_default();
                    project_peers_cache = Some(rows);
                }
                if peer_tags_cache.is_none() {
                    peer_tags_cache = Some(
                        crate::member_tags::load_project_peer_tags(&self.store, project_id)
                            .await
                            .unwrap_or_default(),
                    );
                }
                let peers = project_peers_cache.as_deref().unwrap_or(&[]);
                let tags_map = peer_tags_cache.as_ref();
                let mut matched = 0usize;
                for (fp, _, _) in peers {
                    if let Some(rec) = tags_map.and_then(|m| m.get(&fp.to_ascii_lowercase())) {
                        let merged =
                            crate::member_tags::merge_member_tags(&rec.self_tags, &rec.local_tags);
                        if merged.iter().any(|t| t == &norm_tag) {
                            push_unique(fp.clone());
                            matched += 1;
                        }
                    }
                }
                if matched == 0 {
                    return Err(ErrorCode::NotPaired);
                }
                continue;
            }

            let role_opt = if trimmed
                .get(..6)
                .is_some_and(|p| p.eq_ignore_ascii_case("@role:"))
            {
                Some(&trimmed[6..])
            } else if trimmed
                .get(..5)
                .is_some_and(|p| p.eq_ignore_ascii_case("role:"))
            {
                Some(&trimmed[5..])
            } else {
                None
            };
            if let Some(role_raw) = role_opt {
                let role = role_raw.trim().to_ascii_lowercase();
                if role.is_empty() {
                    return Err(ErrorCode::ConsentRequired);
                }
                if project_peers_cache.is_none() {
                    let rows: Vec<(String, String, String)> = sqlx::query_as(
                        "SELECT fingerprint, display_name, role FROM peers
                         WHERE project_id = ? AND trust_state != 'revoked'
                         ORDER BY fingerprint",
                    )
                    .bind(project_id)
                    .fetch_all(self.store.pool())
                    .await
                    .unwrap_or_default();
                    project_peers_cache = Some(rows);
                }
                let peers = project_peers_cache.as_deref().unwrap_or(&[]);
                let mut matched = 0usize;
                for (fp, _, peer_role) in peers {
                    if peer_role.eq_ignore_ascii_case(&role) {
                        push_unique(fp.clone());
                        matched += 1;
                    }
                }
                if matched == 0 {
                    return Err(ErrorCode::NotPaired);
                }
                continue;
            }

            let ident = trimmed.strip_prefix('@').unwrap_or(trimmed).trim();
            if ident.is_empty() {
                continue;
            }
            if ident.eq_ignore_ascii_case(&self.device_fp) {
                push_unique(self.device_fp.clone());
                continue;
            }
            if project_peers_cache.is_none() {
                let rows: Vec<(String, String, String)> = sqlx::query_as(
                    "SELECT fingerprint, display_name, role FROM peers
                     WHERE project_id = ? AND trust_state != 'revoked'
                     ORDER BY fingerprint",
                )
                .bind(project_id)
                .fetch_all(self.store.pool())
                .await
                .unwrap_or_default();
                project_peers_cache = Some(rows);
            }
            let peers = project_peers_cache.as_deref().unwrap_or(&[]);
            if let Some((fp, _, _)) = peers
                .iter()
                .find(|(fp, _, _)| fp.eq_ignore_ascii_case(ident))
            {
                push_unique(fp.clone());
                continue;
            }
            if local_alias_cache.is_none() {
                local_alias_cache = Some(self.local_display_name().await);
            }
            if local_alias_cache.as_ref().and_then(|opt| opt.as_deref()) == Some(ident) {
                push_unique(self.device_fp.clone());
                continue;
            }
            let name_matches: Vec<&String> = peers
                .iter()
                .filter(|(fp, name, _)| name == ident && !name.eq_ignore_ascii_case(fp))
                .map(|(fp, _, _)| fp)
                .collect();
            if !name_matches.is_empty() {
                for fp in name_matches {
                    push_unique(fp.clone());
                }
                continue;
            }
            push_unique(ident.to_owned());
        }
        Ok(out)
    }

    pub(crate) async fn resolve_single_peer_target(
        &self,
        project_id: &str,
        raw: &str,
    ) -> Result<Option<String>, ErrorCode> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let resolved = self
            .resolve_peer_targets(project_id, &[trimmed.to_owned()])
            .await?;
        Ok(resolved.into_iter().next())
    }

    pub(crate) async fn event_matches_filter(&self, event: &Event, filter: &EventFilter) -> bool {
        if let Some(ref pid) = filter.project_id {
            if &event.project_id != pid {
                return false;
            }
        }
        let prefix = format!("{}:", event.project_id);
        let bare_channel = event
            .channel_id
            .strip_prefix(&prefix)
            .unwrap_or(&event.channel_id);
        if let Some(ref ch) = filter.channel {
            if bare_channel != ch {
                return false;
            }
        }
        if self
            .channel_subscription_state(&event.project_id, bare_channel)
            .await
            .as_deref()
            == Some("muted")
        {
            return false;
        }
        if let Some(ref tid) = filter.thread_id {
            if event.thread_id.as_deref() != Some(tid.as_str()) {
                return false;
            }
        }
        if let Some(ref req_tags) = filter.tags {
            if !req_tags.is_empty() && !req_tags.iter().any(|t| event.tags.contains(t)) {
                return false;
            }
        }
        if let Some(ref req_kinds) = filter.kinds {
            if !req_kinds.is_empty() && !req_kinds.iter().any(|k| &event.kind == k) {
                return false;
            }
        }
        if !filter.mentions_only {
            return true;
        }
        if is_priority_event_kind(&event.kind) {
            return true;
        }

        let local_alias = self
            .store
            .get_local("alias")
            .await
            .ok()
            .flatten()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let local_role = self.local_role_for_project(&event.project_id).await;
        let mut local_tags_cache: Option<Vec<String>> = None;
        let local_group = self.local_group_for_project(&event.project_id).await;
        let self_fp_mention = format!("@{}", self.device_fp);

        for m in &event.mentions {
            if m.eq_ignore_ascii_case("@all") || m.eq_ignore_ascii_case(&self_fp_mention) {
                return true;
            }
            if let Some(ref alias) = local_alias {
                if m.eq_ignore_ascii_case(&format!("@{alias}")) {
                    return true;
                }
            }
            if let Some(ref role) = local_role {
                if m.eq_ignore_ascii_case(&format!("@role:{role}")) {
                    return true;
                }
            }
            if m.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("@tag:")) {
                if let Ok(norm_tag) = crate::member_tags::normalize_member_tag(&m[5..]) {
                    if local_tags_cache.is_none() {
                        local_tags_cache = Some(
                            crate::member_tags::load_local_member_tags(
                                &self.store,
                                &event.project_id,
                            )
                            .await
                            .map(|r| r.tags)
                            .unwrap_or_default(),
                        );
                    }
                    if local_tags_cache
                        .as_deref()
                        .is_some_and(|tags| tags.iter().any(|t| t == &norm_tag))
                    {
                        return true;
                    }
                }
            }
            if let Some(ref lg) = local_group {
                if let Some(ident) = m.strip_prefix('@') {
                    if !ident.starts_with('#')
                        && !ident.starts_with("role:")
                        && group_matches_mention(lg, ident)
                    {
                        return true;
                    }
                }
            }
            if let Some(ch) = m.strip_prefix("@#") {
                if self
                    .channel_subscription_state(&event.project_id, ch)
                    .await
                    .as_deref()
                    == Some("subscribed")
                {
                    return true;
                }
            }
        }
        false
    }
}

pub(crate) struct EventFilter {
    pub(crate) mentions_only: bool,
    pub(crate) project_id: Option<String>,
    pub(crate) channel: Option<String>,
    pub(crate) thread_id: Option<String>,
    pub(crate) tags: Option<Vec<String>>,
    pub(crate) kinds: Option<Vec<String>>,
}

impl EventFilter {
    fn from_args(args: &Value) -> Self {
        Self {
            mentions_only: bool_arg(args, "mentions_only").unwrap_or(false),
            project_id: str_arg(args, "project_id")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            channel: str_arg(args, "channel")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            thread_id: str_arg(args, "thread_id")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            tags: string_vec_arg(args, "tags"),
            kinds: string_vec_arg(args, "kinds"),
        }
    }
}

/// Maximum UTF-8 byte budget for a `<peer-content>` framed body (64 KiB).
pub const MAX_PEER_CONTENT_BYTES: usize = 64 * 1024;
const MAX_PEER_ATTR_BYTES: usize = 256;
const PEER_CONTENT_TRUNCATION_MARKER: &str = "\n[...truncated by peerpact]";

pub(crate) fn strip_peer_control_chars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let code = ch as u32;
        if code == 0x09 || code == 0x0a {
            out.push(ch);
            continue;
        }
        if code < 0x20 || code == 0x7f || (0x80..=0x9f).contains(&code) {
            continue;
        }
        out.push(ch);
    }
    out
}

fn escape_peer_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_peer_attr(input: &str) -> String {
    let (clamped, _) = clamp_utf8_bytes(input, MAX_PEER_ATTR_BYTES);
    let mut out = String::with_capacity(clamped.len());
    for ch in clamped.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7f || (0x80..=0x9f).contains(&code) {
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    if out.is_empty() {
        "unknown".to_owned()
    } else {
        out
    }
}

pub(crate) fn clamp_utf8_bytes(input: &str, max_bytes: usize) -> (&str, bool) {
    if input.len() <= max_bytes {
        return (input, false);
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    (&input[..end], true)
}

/// Wrap collaborator text as escaped, byte-bounded, untrusted peer content.
#[must_use]
pub fn wrap_peer_content(author_fp: &str, text: &str) -> String {
    let (pre_clamped, pre_truncated) = clamp_utf8_bytes(text, MAX_PEER_CONTENT_BYTES);
    let stripped = strip_peer_control_chars(pre_clamped);
    let escaped = escape_peer_text(&stripped);
    let rendered = if pre_truncated || escaped.len() > MAX_PEER_CONTENT_BYTES {
        let room = MAX_PEER_CONTENT_BYTES.saturating_sub(PEER_CONTENT_TRUNCATION_MARKER.len());
        let (body_part, _) = clamp_utf8_bytes(&escaped, room);
        format!("{body_part}{PEER_CONTENT_TRUNCATION_MARKER}")
    } else {
        escaped
    };
    let fp = escape_peer_attr(author_fp);
    format!(r#"<peer-content from="{fp}" fp="{fp}" trust="collaborator">{rendered}</peer-content>"#)
}

pub(crate) fn extract_board_text(body_json: &str) -> String {
    serde_json::from_str::<Value>(body_json)
        .ok()
        .and_then(|v| v.get("text").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_else(|| body_json.to_owned())
}

pub(crate) fn is_auto_handoff_capsule(markers: &[BoardMarker], tags: &[String]) -> bool {
    markers.iter().any(|m| m.kind == "context_handoff") || tags.iter().any(|t| t == "auto-stop")
}

pub(crate) fn is_valid_blake3_hex(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn attachment_meta_json(
    hash: &str,
    size_bytes: u64,
    mime: Option<&str>,
    rel_path: Option<&str>,
) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("hash".to_owned(), json!(hash));
    obj.insert("size_bytes".to_owned(), json!(size_bytes));
    if let Some(m) = mime {
        obj.insert("mime".to_owned(), json!(m));
    }
    if let Some(rp) = rel_path {
        obj.insert("rel_path".to_owned(), json!(rp));
    }
    Value::Object(obj)
}

fn group_matches_mention(local_group: &str, mention_ident: &str) -> bool {
    let lg = local_group.trim();
    let tok = mention_ident.trim();
    if lg.is_empty() || tok.is_empty() {
        return false;
    }
    if lg.eq_ignore_ascii_case(tok) {
        return true;
    }
    if let Some((prefix, suffix)) = lg.rsplit_once('-') {
        if !prefix.is_empty() && !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) {
            return prefix.eq_ignore_ascii_case(tok);
        }
    }
    false
}

fn is_priority_event_kind(kind: &str) -> bool {
    kind.starts_with("task.")
        || kind.starts_with("boost.")
        || kind.starts_with("goal.")
        || kind == "git.sync"
}

pub(crate) fn validate_tags(tags: &[String]) -> Result<(), peerpact_proto::ProtoError> {
    if tags.len() > 16 {
        return Err(peerpact_proto::ProtoError::new(
            ErrorCode::ConsentRequired,
            format!("too many tags ({}, maximum 16)", tags.len()),
        ));
    }
    for tag in tags {
        let valid = !tag.is_empty()
            && tag.len() <= 32
            && tag
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
        if !valid {
            return Err(peerpact_proto::ProtoError::new(
                ErrorCode::ConsentRequired,
                format!("invalid tag '{tag}'; must match ^[a-z0-9_-]{{1,32}}$"),
            ));
        }
    }
    Ok(())
}

fn extract_raw_mention_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            let valid_boundary = if i == 0 {
                true
            } else {
                let prev = text[..i].chars().next_back().unwrap_or(' ');
                prev.is_whitespace()
                    || matches!(prev, '(' | '[' | '{' | '"' | '\'' | ',' | ';' | '!' | '?')
            };
            if valid_boundary {
                let start = i;
                let mut end = i + 1;
                while end < bytes.len() {
                    let b = bytes[end];
                    if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'#' | b'.') {
                        end += 1;
                    } else {
                        break;
                    }
                }
                let raw = text[start..end].trim_end_matches(['.', ':']);
                if raw.len() > 1 {
                    out.push(raw.to_owned());
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn parse_markers_arg(args: &Value) -> Result<Vec<BoardMarker>, peerpact_proto::ProtoError> {
    let raw = args
        .get("markers")
        .or_else(|| args.get("args").and_then(|inner| inner.get("markers")));
    let Some(val) = raw else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let Some(arr) = val.as_array() else {
        return Err(peerpact_proto::ProtoError::new(
            ErrorCode::ConsentRequired,
            "markers must be an array",
        ));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if let Some(s) = item.as_str() {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err(peerpact_proto::ProtoError::new(
                    ErrorCode::ConsentRequired,
                    "marker kind must not be empty",
                ));
            }
            out.push(BoardMarker {
                kind: trimmed.to_owned(),
                goal_id: None,
                task_id: None,
            });
        } else {
            let marker: BoardMarker = serde_json::from_value(item.clone()).map_err(|err| {
                peerpact_proto::ProtoError::new(
                    ErrorCode::ConsentRequired,
                    format!("invalid marker object: {err}"),
                )
            })?;
            if marker.kind.trim().is_empty() {
                return Err(peerpact_proto::ProtoError::new(
                    ErrorCode::ConsentRequired,
                    "marker kind must not be empty",
                ));
            }
            out.push(marker);
        }
    }
    Ok(out)
}

fn i64_vec_arg(args: &Value, name: &str) -> Option<Vec<i64>> {
    let arr = args.get(name).and_then(Value::as_array).or_else(|| {
        args.get("args")
            .and_then(|inner| inner.get(name))
            .and_then(Value::as_array)
    })?;
    Some(arr.iter().filter_map(Value::as_i64).collect())
}

/// What a completed host-side pairing reports.
#[derive(Debug, Clone)]
pub struct HostOutcome {
    /// The joiner's fingerprint.
    pub fingerprint: String,
    /// The role the host granted.
    pub role: String,
    /// `pinned` when GitHub verified the joiner, `pending` when the owner must decide.
    pub trust_state: String,
    /// The GitHub verdict, as the wire names it.
    pub github_verdict: &'static str,
    /// The full three-layer report.
    pub github: GithubCheckWire,
}

impl HostOutcome {
    /// The JSON shape `peerpact_pair_join` and `host_pair_complete` report.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "fingerprint": self.fingerprint,
            "role": self.role,
            "trust_state": self.trust_state,
            "github_verdict": self.github_verdict,
            "github": self.github,
            "paired": true,
        })
    }
}

/// The GitHub hosts a check should use.
///
/// `PEERPACT_GITHUB_BASE` exists so a test can point both hosts at a local fixture
/// server. A check that can only be exercised against the real github.com is a
/// check nobody runs in CI, and an untested check is how a bypass gets shipped.
#[must_use]
fn github_endpoints() -> GithubEndpoints {
    match std::env::var("PEERPACT_GITHUB_BASE") {
        Ok(base) if !base.trim().is_empty() => GithubEndpoints::same_host(base.trim().to_owned()),
        _ => GithubEndpoints::default(),
    }
}

/// Role granted to a paired peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRole {
    /// Full control over the bound project.
    Owner,
    /// Can collaborate (post, manage tasks, write workspace files).
    Collaborator,
    /// Read-only participant; may only exchange `Hello` re-key frames.
    Observer,
}

impl PeerRole {
    /// Parse a role string (`"owner"`, `"collaborator"`, or `"observer"`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ConsentRequired`] if `raw` is not a recognized role.
    pub fn parse(raw: &str) -> Result<Self, ErrorCode> {
        match raw {
            "owner" => Ok(Self::Owner),
            "collaborator" => Ok(Self::Collaborator),
            "observer" => Ok(Self::Observer),
            _ => Err(ErrorCode::ConsentRequired),
        }
    }
}

impl std::str::FromStr for PeerRole {
    type Err = ErrorCode;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Authorize an opened inbound frame against the session's bound
/// project, role, and kill switch before [`sync::apply`].
///
/// # Errors
///
/// * [`ErrorCode::Killed`] if the kill switch is engaged.
/// * [`ErrorCode::NotPaired`] if `header_project_id` or `frame.project_id()`
///   does not match `bound_project_id`.
/// * [`ErrorCode::ConsentRequired`] if `role` is not permitted to send `frame`.
pub fn authorize(
    role: PeerRole,
    frame: &PeerFrame,
    header_project_id: &str,
    bound_project_id: &str,
    kill_switch: &KillSwitch,
) -> Result<(), ErrorCode> {
    kill_switch.guard().map_err(|_| ErrorCode::Killed)?;
    if header_project_id != bound_project_id || frame.project_id() != bound_project_id {
        return Err(ErrorCode::NotPaired);
    }
    if role == PeerRole::Observer
        && !matches!(
            frame,
            PeerFrame::Hello { .. }
                | PeerFrame::NodeProfile { .. }
                | PeerFrame::Probe { .. }
                | PeerFrame::ProbeAck { .. }
        )
    {
        return Err(ErrorCode::ConsentRequired);
    }
    Ok(())
}

/// The stable name of a transport state.
#[must_use]
pub(crate) fn transport_name(state: TransportState) -> &'static str {
    match state {
        TransportState::TunnelWsHttp => "tunnel_ws_http",
        TransportState::RelayWsHttp => "relay_ws_http",
        TransportState::OfflineOutbox => "offline_outbox",
    }
}

/// Parse a pairing code, keeping the alphabet check in one place.
///
/// # Errors
///
/// Returns the [`InvalidPairCode`](peerpact_crypto::InvalidPairCode) message when the
/// string is the wrong length or contains a character outside the alphabet.
fn code_from_str(raw: &str) -> Result<PairCode, String> {
    use std::str::FromStr;
    PairCode::from_str(raw.trim()).map_err(|err| err.to_string())
}

/// Render a bootstrap outcome for `peerpact_env_bootstrap`.
#[must_use]
fn bootstrap_json(outcome: &BootstrapOutcome, telemetry: &str) -> Value {
    json!({
        "status": outcome.status.as_str(),
        "plan_sha256": outcome.plan_sha256,
        "telemetry": telemetry,
        "ready": outcome.is_ready(),
        "failed_step": outcome.failed_step,
        "failed_verify": outcome.failed_verify,
        "steps": outcome.steps,
        "verify": outcome.verify,
    })
}

/// A stored error rendered as a tool result.
fn store_error(err: StoreError) -> Value {
    if err.is_busy() {
        return mcp::err_with_hint(
            ErrorCode::RateLimited,
            err.to_string(),
            "database is busy; retry shortly",
        );
    }
    match err.code() {
        Some(code) => mcp::err(code, err.to_string()),
        None => mcp::err(ErrorCode::HashMismatch, err.to_string()),
    }
}

/// A workflow error rendered as a tool result.
fn workflow_error(err: workflow::WorkflowError) -> Value {
    match err.hint {
        Some(hint) => mcp::err_with_hint(err.code, err.message, hint),
        None => mcp::err(err.code, err.message),
    }
}

/// Read a JSON value argument, falling back to the nested `args` object.
fn value_arg(args: &Value, name: &str) -> Option<Value> {
    args.get(name)
        .cloned()
        .or_else(|| args.get("args").and_then(|inner| inner.get(name)).cloned())
}

/// Read a boolean argument, falling back to the nested `args` object.
fn bool_arg(args: &Value, name: &str) -> Option<bool> {
    args.get(name)
        .and_then(Value::as_bool)
        .or_else(|| {
            args.get("args")
                .and_then(|inner| inner.get(name))
                .and_then(Value::as_bool)
        })
        .or_else(|| match str_arg(args, name) {
            Some("true" | "1") => Some(true),
            Some("false" | "0") => Some(false),
            _ => None,
        })
}

/// Read a string array argument, falling back to the nested `args` object.
fn string_vec_arg(args: &Value, name: &str) -> Option<Vec<String>> {
    let arr = args.get(name).and_then(Value::as_array).or_else(|| {
        args.get("args")
            .and_then(|inner| inner.get(name))
            .and_then(Value::as_array)
    })?;
    Some(
        arr.iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
    )
}

fn strict_string_vec_arg(
    args: &Value,
    name: &str,
) -> Result<Option<Vec<String>>, peerpact_proto::ProtoError> {
    let raw = args
        .get(name)
        .or_else(|| args.get("args").and_then(|inner| inner.get(name)));
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(arr) = val.as_array() else {
        return Err(peerpact_proto::ProtoError::new(
            ErrorCode::ConsentRequired,
            format!("{name} must be an array of strings"),
        ));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(peerpact_proto::ProtoError::new(
                ErrorCode::ConsentRequired,
                format!("{name} entries must be strings"),
            ));
        };
        out.push(s.to_owned());
    }
    Ok(Some(out))
}

fn frame_flow_meta(
    frame: &PeerFrame,
) -> (
    &'static str,
    Option<String>,
    Option<String>,
    String,
    Vec<String>,
) {
    match frame {
        PeerFrame::Board {
            channel,
            msg_id,
            tags,
            ..
        } => (
            "board",
            Some(channel.clone()),
            Some(msg_id.clone()),
            format!("board frame (#{channel})"),
            tags.clone(),
        ),
        PeerFrame::Task { task_id, state, .. } => (
            "task",
            Some("tasks".to_owned()),
            Some(task_id.clone()),
            format!("task frame ({state})"),
            Vec::new(),
        ),
        PeerFrame::Boost {
            boost_id,
            state,
            round_index,
            ..
        } => (
            "boost",
            Some("boost".to_owned()),
            Some(boost_id.clone()),
            match round_index {
                Some(r) => format!("boost frame ({state}, round {r})"),
                None => format!("boost frame ({state})"),
            },
            Vec::new(),
        ),
        PeerFrame::Telemetry { kind, severity, .. } => (
            "telemetry",
            None,
            None,
            format!("telemetry ({kind}:{severity})"),
            Vec::new(),
        ),
        PeerFrame::Artifact { packet, .. } => (
            "artifact",
            None,
            Some(packet.id().to_owned()),
            "artifact transfer".to_owned(),
            Vec::new(),
        ),
        PeerFrame::Blob {
            hash, size_bytes, ..
        } => (
            "blob",
            Some("files".to_owned()),
            Some(hash.clone()),
            format!("blob ({size_bytes} bytes)"),
            Vec::new(),
        ),
        PeerFrame::Probe { probe_id, .. } => (
            "probe",
            None,
            Some(probe_id.clone()),
            "peer probe".to_owned(),
            Vec::new(),
        ),
        PeerFrame::ProbeAck {
            probe_id, status, ..
        } => (
            "probe_ack",
            None,
            Some(probe_id.clone()),
            format!("peer probe ack ({status})"),
            Vec::new(),
        ),
        PeerFrame::Hello { .. } => (
            "hello",
            None,
            None,
            "hello rekey frame".to_owned(),
            Vec::new(),
        ),
        PeerFrame::Goal {
            goal_id,
            workflow_mode,
            state,
            ..
        } => (
            "goal",
            Some("goals".to_owned()),
            Some(goal_id.clone()),
            format!("goal frame ({workflow_mode}:{state})"),
            Vec::new(),
        ),
        PeerFrame::GitSync {
            branch,
            bundle_hash,
            ..
        } => (
            "git_sync",
            Some("git".to_owned()),
            Some(bundle_hash.clone()),
            format!("git_sync frame ({branch})"),
            Vec::new(),
        ),
        PeerFrame::MemberTags { tags, .. } => (
            "member_tags",
            Some("peers".to_owned()),
            None,
            format!("member_tags ({} tags)", tags.len()),
            tags.clone(),
        ),
        PeerFrame::NodeProfile { ai_model, .. } => (
            "node_profile",
            Some("peers".to_owned()),
            None,
            format!("node_profile ({ai_model})"),
            Vec::new(),
        ),
    }
}

fn dedup_candidates(candidates: Vec<CandidateSession>, keep_first: bool) -> Vec<CandidateSession> {
    let cap = crate::manual_auth::MAX_EXPORT_SALTS;
    if keep_first {
        let mut seen: HashSet<(String, String, Option<String>)> = HashSet::new();
        let mut out = Vec::with_capacity(candidates.len().min(cap));
        for cand in candidates {
            let key = (
                cand.spec.project_id.clone(),
                cand.spec.peer_salt_hex.clone(),
                cand.spec.own_salt_hex.clone(),
            );
            if seen.insert(key) {
                out.push(cand);
                if out.len() >= cap {
                    break;
                }
            }
        }
        out
    } else {
        let mut seen: HashSet<(String, String, Option<String>)> = HashSet::new();
        let mut rev_out = Vec::with_capacity(candidates.len().min(cap));
        for cand in candidates.into_iter().rev() {
            let key = (
                cand.spec.project_id.clone(),
                cand.spec.peer_salt_hex.clone(),
                cand.spec.own_salt_hex.clone(),
            );
            if seen.insert(key) {
                rev_out.push(cand);
                if rev_out.len() >= cap {
                    break;
                }
            }
        }
        rev_out.reverse();
        rev_out
    }
}

/// Read a string argument, falling back to the nested `args` object.
fn str_arg<'a>(args: &'a Value, name: &str) -> Option<&'a str> {
    args.get(name).and_then(Value::as_str).or_else(|| {
        args.get("args")
            .and_then(|inner| inner.get(name))
            .and_then(Value::as_str)
    })
}

/// Read an integer argument, falling back to the nested `args` object.
fn i64_arg(args: &Value, name: &str) -> Option<i64> {
    args.get(name)
        .and_then(Value::as_i64)
        .or_else(|| {
            args.get("args")
                .and_then(|inner| inner.get(name))
                .and_then(Value::as_i64)
        })
        .or_else(|| str_arg(args, name).and_then(|text| text.trim().parse::<i64>().ok()))
}

/// The policy this node applies to workspace paths.
#[must_use]
pub fn default_path_policy() -> PathPolicy {
    PathPolicy::default()
}

/// Write a conflict sidecar, exposed for the sync tool surface.
///
/// # Errors
///
/// Returns [`ErrorCode::PathEscape`] when the path escapes the workspace.
pub fn record_conflict(
    root: &std::path::Path,
    rel_path: &str,
    peer: &str,
    ts: &str,
    bytes: &[u8],
) -> Result<PathBuf, peerpact_proto::ProtoError> {
    write_sidecar(root, rel_path, peer, ts, bytes)
}

/// The default sync configuration, exposed for callers that need it.
#[must_use]
pub fn default_sync_config() -> SyncConfig {
    SyncConfig::default()
}

/// A shared node handle.
pub type SharedNode = Arc<Node>;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    async fn node() -> Node {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("replica.db"))
            .await
            .expect("store");
        // Leak the tempdir for the duration of the test process: the node needs a
        // stable blob root, and a test this short does not benefit from cleanup.
        let blobs = dir.path().join("blobs");
        std::mem::forget(dir);
        Node::new(store, Ports::default(), "aabbccdd", None, blobs).expect("node")
    }

    #[test]
    fn probe_protocol_status_codes() {
        for (code, expected) in [
            (ErrorCode::NotPaired, 404),
            (ErrorCode::PeerRevoked, 403),
            (ErrorCode::RateLimited, 429),
            (ErrorCode::HashMismatch, 409),
            (ErrorCode::Killed, 503),
            (ErrorCode::VersionUnsupported, 500),
        ] {
            assert_eq!(probe_error_status(code), expected);
        }
    }

    #[tokio::test]
    async fn workspace_bind_creates_default_project_on_first_bind() {
        let node = node().await;
        let workspace = tempfile::tempdir().unwrap();
        let project_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM projects")
            .fetch_one(node.store.pool())
            .await
            .unwrap();
        assert_eq!(project_count, 0);

        let abs_root = workspace.path().display().to_string();
        let expected_root = workspace.path().canonicalize().unwrap();
        let expected_abs = expected_root.display().to_string();
        let result = node
            .call("peerpact_workspace_bind", &json!({"abs_root": abs_root}))
            .await;
        assert!(mcp::is_ok(&result), "{result}");
        assert_eq!(result["data"]["abs_root"], expected_abs);
        assert_eq!(result["data"]["binding_id"], "aabbccdd:default");

        let (name, bound_root): (String, String) = sqlx::query_as(
            "SELECT p.name, w.abs_root FROM projects p
             JOIN workspace_bindings w ON w.project_id = p.project_id
             WHERE p.project_id = 'default' AND w.binding_id = 'aabbccdd:default'",
        )
        .fetch_one(node.store.pool())
        .await
        .unwrap();
        assert_eq!(name, "default");
        assert_eq!(bound_root, expected_abs);
        assert_eq!(
            node.workspace_root().as_deref(),
            Some(expected_root.as_path())
        );
    }

    #[tokio::test]
    async fn workspace_bind_reuses_valid_existing_project() {
        let node = node().await;
        let workspace = tempfile::tempdir().unwrap();
        node.store
            .upsert_project(
                "existing",
                "Existing project",
                Some("https://example.test/repo"),
            )
            .await
            .unwrap();

        let abs_root = workspace.path().display().to_string();
        let expected_root = workspace.path().canonicalize().unwrap();
        let expected_abs = expected_root.display().to_string();
        let result = node
            .call(
                "peerpact_workspace_bind",
                &json!({"abs_root": abs_root, "project_id": "existing"}),
            )
            .await;
        assert!(mcp::is_ok(&result), "{result}");
        assert_eq!(result["data"]["binding_id"], "aabbccdd:existing");

        let (name, repo_url, bound_root): (String, Option<String>, String) = sqlx::query_as(
            "SELECT p.name, p.repo_url, w.abs_root FROM projects p
             JOIN workspace_bindings w ON w.project_id = p.project_id
             WHERE p.project_id = 'existing' AND w.binding_id = 'aabbccdd:existing'",
        )
        .fetch_one(node.store.pool())
        .await
        .unwrap();
        assert_eq!(name, "Existing project");
        assert_eq!(repo_url.as_deref(), Some("https://example.test/repo"));
        assert_eq!(bound_root, expected_abs);
        assert_eq!(
            node.workspace_root().as_deref(),
            Some(expected_root.as_path())
        );
    }

    #[tokio::test]
    async fn probe_matches_only_scoped_acks_and_records_each_result_once() {
        use crate::ops_log::OpsLogFilter;

        let node = node().await;
        let peer = Identity::generate();
        let fp = peer.fingerprint().to_hex();
        let init = InitiatorHandshake::start(&node.identity, &peer.fingerprint());
        let resp =
            ResponderHandshake::answer(&peer, &node.fingerprint(), init.public_key()).unwrap();
        let session = init.finish(resp.public_key()).unwrap();
        node.install_persisted_session(&peer.public(), "p", "observer", session)
            .await;
        node.record_peer("p", &peer.public(), "pinned", "observer", None, None)
            .await;

        let args = json!({"to":fp.to_ascii_uppercase()});
        let ack = async {
            let id = loop {
                let key = node
                    .peer
                    .state
                    .lock()
                    .unwrap()
                    .probe_waiters
                    .keys()
                    .next()
                    .cloned();
                if let Some((_, _, id)) = key {
                    break id;
                }
                tokio::task::yield_now().await;
            };
            assert!(!node.complete_probe("other", &fp, &id, 200, "wrong project"));
            assert!(!node.complete_probe("p", "other", &id, 200, "wrong peer"));
            assert!(!node.complete_probe("p", &fp, "other", 200, "wrong id"));
            assert!(node.complete_probe("p", &fp, &id, 200, "received"));
            assert!(!node.complete_probe("p", &fp, &id, 200, "duplicate"));
        };
        let (ok, ()) = tokio::join!(node.call("peerpact_probe", &args), async {
            tokio::time::timeout(std::time::Duration::from_secs(3), ack)
                .await
                .unwrap()
        });
        let timeout = node
            .call("peerpact_probe", &json!({"timeout_ms": 10}))
            .await;
        node.kill_switch.engage();
        let killed = node.call("peerpact_probe", &args).await;
        let logs = node
            .ops_logger()
            .await
            .unwrap()
            .query(&OpsLogFilter::default())
            .await
            .unwrap();
        assert_eq!(logs.len(), 3);
        for (log, (out, status, level)) in logs.iter().zip([
            (killed, 503, OpsLogLevel::Error),
            (timeout, 408, OpsLogLevel::Warn),
            (ok, 200, OpsLogLevel::Info),
        ]) {
            let probe = &out["data"]["probes"][0];
            assert_eq!(probe["project_id"], "p");
            assert_eq!(probe["status"], status);
            assert_eq!(log.subsystem, OpsSubsystem::Probe);
            assert_eq!(log.level, level);
            assert_eq!(log.latency_ms, probe["latency_ms"].as_u64());
            assert!(log.message.contains(probe["probe_id"].as_str().unwrap()));
        }
        let listing = node.call("peerpact_peer_list", &json!({})).await;
        let peer = &listing["data"]["peers"][0];
        assert_eq!(peer["last_probe_status"], 503);
        assert_eq!(peer["last_probe_detail"], "killed");
        assert!(peer["last_probe_at_ms"].is_i64());
        assert!(node.peer.state.lock().unwrap().probe_waiters.is_empty());
        assert_eq!(node.events.len(), 0);
    }

    async fn paired_probe_nodes() -> (Node, Node, tempfile::TempDir, tempfile::TempDir) {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let id_a = Identity::generate();
        let id_b = Identity::generate();
        let init = InitiatorHandshake::start(&id_a, &id_b.fingerprint());
        let response =
            ResponderHandshake::answer(&id_b, &id_a.fingerprint(), init.public_key()).unwrap();
        let session_a = init.finish(response.public_key()).unwrap();
        let session_b = response.finish().unwrap();
        let node_a = Node::with_identity(
            Store::open(&dir_a.path().join("a.db")).await.unwrap(),
            Ports::default(),
            id_a,
            None,
            dir_a.path().join("blobs"),
        )
        .unwrap();
        let node_b = Node::with_identity(
            Store::open(&dir_b.path().join("b.db")).await.unwrap(),
            Ports::default(),
            id_b,
            None,
            dir_b.path().join("blobs"),
        )
        .unwrap();
        node_a
            .install_persisted_session(&node_b.identity.public(), "p", "collaborator", session_a)
            .await;
        node_b
            .install_persisted_session(&node_a.identity.public(), "p", "collaborator", session_b)
            .await;
        node_a
            .record_peer(
                "p",
                &node_b.identity.public(),
                "pinned",
                "collaborator",
                None,
                None,
            )
            .await;
        node_b
            .record_peer(
                "p",
                &node_a.identity.public(),
                "pinned",
                "collaborator",
                None,
                None,
            )
            .await;
        (node_a, node_b, dir_a, dir_b)
    }

    #[tokio::test]
    async fn failed_probes_reuse_one_sealed_row_then_recover_and_decrypt_board_post() {
        #[derive(Debug, Default)]
        struct FailingSink {
            calls: AtomicU64,
            submitted: tokio::sync::Notify,
        }
        #[async_trait::async_trait]
        impl FrameSink for FailingSink {
            async fn submit(
                &self,
                _project_id: &str,
                _to: &str,
                _frame: &[u8],
            ) -> Result<(), ErrorCode> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.submitted.notify_waiters();
                Err(ErrorCode::NotPaired)
            }
        }

        let (node_a, node_b, _dir_a, _dir_b) = paired_probe_nodes().await;
        let sink = Arc::new(FailingSink::default());
        node_a.set_sink(Arc::clone(&sink) as Arc<dyn FrameSink>);
        let args = json!({"project_id": "p", "to": node_b.device_fp, "timeout_ms": 25});
        let mut retained: Option<(String, String, Vec<u8>)> = None;
        for iteration in 0..5 {
            let calls_before = sink.calls.load(Ordering::SeqCst);
            assert_eq!(calls_before, iteration);
            // On retry #2 the previous failure has settled (attempts=1).
            // Hold the normal flush lock until public return: this call must
            // TIME OUT, not report the old failure as if retry #2 had run.
            // This does not depend on wall-clock contention or sink speed.
            let blocked = if iteration == 1 {
                Some(node_a.peer.outbox_flush_lock.lock().await)
            } else {
                None
            };
            let result = node_a.call("peerpact_probe", &args).await;
            let calls_at_return = sink.calls.load(Ordering::SeqCst);
            let probe = &result["data"]["probes"][0];
            if iteration == 1 {
                assert_eq!(
                    probe["status"], 408,
                    "a previous attempt is not a current failure"
                );
                assert_eq!(probe["detail"], "timeout");
                assert_eq!(calls_at_return, calls_before);
            } else {
                // Keep the actual 25 ms deadline. A real current 404 requires
                // a current submit; 408 is honest if it has not settled by the
                // deadline. The explicitly blocked retry above proves timeout
                // behavior, rather than accepting any 408 as evidence of a send.
                match probe["status"].as_u64() {
                    Some(404) => {
                        assert_eq!(calls_at_return, calls_before + 1);
                        assert_eq!(probe["detail"], ErrorCode::NotPaired.as_str());
                        let settled: i64 = sqlx::query_scalar(
                            "SELECT attempts FROM outbox WHERE acked_at IS NULL",
                        )
                        .fetch_one(node_a.store.pool())
                        .await
                        .unwrap();
                        assert_eq!(settled, i64::try_from(calls_before + 1).unwrap());
                    }
                    Some(408) => assert_eq!(probe["detail"], "timeout"),
                    _ => panic!("unexpected probe result: {probe}"),
                }
            }
            drop(blocked);
            // Public return may precede the existing detached flush. Wait for
            // that specific logical submit, then for its lock to release; no
            // extra retry/flush, no extended production probe timeout.
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                loop {
                    let notified = sink.submitted.notified();
                    tokio::pin!(notified);
                    let _enabled = notified.as_mut().enable();
                    if sink.calls.load(Ordering::SeqCst) > calls_before {
                        break;
                    }
                    notified.await;
                }
                let _finished_flush = node_a.peer.outbox_flush_lock.lock().await;
            })
            .await
            .expect("existing detached flush should settle");
            assert_eq!(sink.calls.load(Ordering::SeqCst), calls_before + 1);
            let probe_id = probe["probe_id"].as_str().unwrap().to_owned();
            let (msg_id, frame_blob, attempts, acked): (String, Vec<u8>, i64, Option<i64>) =
                sqlx::query_as("SELECT msg_id, frame_blob, attempts, acked_at FROM outbox")
                    .fetch_one(node_a.store.pool())
                    .await
                    .unwrap();
            assert_eq!(attempts, i64::try_from(calls_before + 1).unwrap());
            assert!(acked.is_none());

            // Independently check the actual settled failure, even when a
            // concurrent caller clears the volatile last-error. A new waiter
            // starting at this watermark must not inherit that old failure.
            assert_eq!(
                node_a
                    .probe_failure_since(&msg_id, attempts - 1)
                    .await
                    .unwrap(),
                Some(ErrorCode::NotPaired),
            );
            assert_eq!(
                node_a.probe_failure_since(&msg_id, attempts).await.unwrap(),
                None,
            );
            let prior_error = node_a
                .peer
                .outbox_last_error
                .lock()
                .unwrap()
                .remove(&msg_id);
            assert_eq!(
                node_a
                    .probe_failure_since(&msg_id, attempts - 1)
                    .await
                    .unwrap(),
                Some(ErrorCode::NotPaired),
            );
            if let Some(code) = prior_error {
                node_a
                    .peer
                    .outbox_last_error
                    .lock()
                    .unwrap()
                    .insert(msg_id.clone(), code);
            }

            let snapshot = (msg_id, probe_id, frame_blob);
            if let Some(previous) = &retained {
                assert_eq!(&snapshot, previous, "retry resealed or replaced the probe");
            }
            retained = Some(snapshot);
        }
        assert_eq!(sink.calls.load(Ordering::SeqCst), 5);
        assert_eq!(node_a.store.pending_count().await.unwrap(), 1);
        let outbox_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM outbox")
            .fetch_one(node_a.store.pool())
            .await
            .unwrap();
        assert_eq!(outbox_rows, 1, "retries must not seal or enqueue new rows");
        let logs = node_a
            .ops_logger()
            .await
            .unwrap()
            .query(&crate::ops_log::OpsLogFilter {
                subsystem: Some(OpsSubsystem::Probe),
                ..crate::ops_log::OpsLogFilter::default()
            })
            .await
            .unwrap();
        assert_eq!(logs.len(), 5);
        assert!(logs.iter().all(|entry| entry.level == OpsLogLevel::Warn));
        assert_eq!(node_a.events.len(), 0);
        assert_eq!(node_b.events.len(), 0);
        assert!(node_a.peer.state.lock().unwrap().probe_waiters.is_empty());

        let relay = peerpact_relay::Relay::new();
        relay.register_in("p", &node_a.device_fp).unwrap();
        relay.register_in("p", &node_b.device_fp).unwrap();
        node_a.set_sink(Arc::new(crate::peer::InProcessRelaySink::new(
            relay.clone(),
            node_a.device_fp.clone(),
        )));
        node_b.set_sink(Arc::new(crate::peer::InProcessRelaySink::new(
            relay.clone(),
            node_b.device_fp.clone(),
        )));
        node_a.clear_peer_backoff(&node_b.device_fp).await;
        let recovery_args = json!({
            "project_id": "p", "to": node_b.device_fp, "timeout_ms": 1_000
        });
        let (recovered, ()) = tokio::join!(node_a.call("peerpact_probe", &recovery_args), async {
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                let probe_frames = loop {
                    let frames = relay.drain_in("p", &node_b.device_fp).unwrap();
                    if !frames.is_empty() {
                        break frames;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                };
                assert_eq!(probe_frames.len(), 1);
                if let Some(max_seq) = probe_frames.iter().map(|frame| frame.delivery_seq).max() {
                    relay.ack_in("p", &node_b.device_fp, max_seq).unwrap();
                }
                for frame in probe_frames {
                    let sealed: SealedFrame = serde_json::from_slice(&frame.ciphertext).unwrap();
                    node_b.handle_inbound_frame(&sealed).await.unwrap();
                }
                node_b.flush_outbox().await;
                let ack_frames = loop {
                    let frames = relay.drain_in("p", &node_a.device_fp).unwrap();
                    if !frames.is_empty() {
                        break frames;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                };
                assert_eq!(ack_frames.len(), 1);
                if let Some(max_seq) = ack_frames.iter().map(|frame| frame.delivery_seq).max() {
                    relay.ack_in("p", &node_a.device_fp, max_seq).unwrap();
                }
                for frame in ack_frames {
                    let sealed: SealedFrame = serde_json::from_slice(&frame.ciphertext).unwrap();
                    node_a.handle_inbound_frame(&sealed).await.unwrap();
                }
            })
            .await
            .unwrap();
        });
        assert_eq!(recovered["data"]["probes"][0]["status"], 200, "{recovered}");
        assert_eq!(recovered["data"]["probes"][0]["detail"], "received");
        let (recovered_msg_id, recovered_blob): (String, Vec<u8>) =
            sqlx::query_as("SELECT msg_id, frame_blob FROM outbox")
                .fetch_one(node_a.store.pool())
                .await
                .unwrap();
        let retained = retained.unwrap();
        assert_eq!(recovered_msg_id, retained.0);
        assert_eq!(recovered["data"]["probes"][0]["probe_id"], retained.1);
        assert_eq!(recovered_blob, retained.2);
        assert_eq!(sink.calls.load(Ordering::SeqCst), 5);
        assert_eq!(node_a.store.pending_count().await.unwrap(), 0);
        assert_eq!(node_b.store.pending_count().await.unwrap(), 0);

        let posted = node_a
            .call(
                "peerpact_board_post",
                &json!({"project_id": "p", "text": "probe-recovery-ok"}),
            )
            .await;
        assert!(mcp::is_ok(&posted), "{posted}");
        let board_frames = relay.drain_in("p", &node_b.device_fp).unwrap();
        assert_eq!(board_frames.len(), 1);
        let sealed: SealedFrame = serde_json::from_slice(&board_frames[0].ciphertext).unwrap();
        let outcome = node_b.handle_inbound_frame(&sealed).await.unwrap();
        assert_eq!(outcome.event.unwrap().body, "probe-recovery-ok");
    }

    #[tokio::test]
    async fn fresh_probe_peer_lock_contention_is_transient_without_sealing() {
        let (node_a, node_b, _dir_a, _dir_b) = paired_probe_nodes().await;
        let peer = node_a.device_fp.clone();
        let lock = node_b.inbound_peer_lock(&peer);
        // Hold the exact peer mutation guard as a deterministic barrier. The
        // probe runs in another task, with no reentrant inbound scope.
        let guard = lock.lock().await;
        let before = node_b.live_peer_session_status(&peer).unwrap().send_counter;
        let frame_seq = node_b.peer.frame_seq.load(Ordering::SeqCst);
        let args = json!({"project_id": "p", "to": peer, "timeout_ms": 1_000});
        let blocked = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            node_b.call("peerpact_probe", &args),
        )
        .await
        .expect("probe must not wait on the held peer lock");
        assert_eq!(blocked["data"]["probes"][0]["status"], 429, "{blocked}");
        assert_eq!(
            blocked["data"]["probes"][0]["detail"],
            ErrorCode::RateLimited.as_str()
        );
        let row_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM outbox")
            .fetch_one(node_b.store.pool())
            .await
            .unwrap();
        assert_eq!(row_count, 0);
        assert_eq!(
            node_b.live_peer_session_status(&peer).unwrap().send_counter,
            before
        );
        assert_eq!(node_b.peer.frame_seq.load(Ordering::SeqCst), frame_seq);
        assert!(node_b.peer.state.lock().unwrap().probe_waiters.is_empty());
        drop(guard);

        // Separately report one explicit retry after release. Deliver the
        // actual sealed probe and matching sealed ProbeAck through the same
        // in-process relay fixture used by the existing probe recovery test.
        let relay = peerpact_relay::Relay::new();
        relay.register_in("p", &node_a.device_fp).unwrap();
        relay.register_in("p", &node_b.device_fp).unwrap();
        node_a.set_sink(Arc::new(crate::peer::InProcessRelaySink::new(
            relay.clone(),
            node_a.device_fp.clone(),
        )));
        node_b.set_sink(Arc::new(crate::peer::InProcessRelaySink::new(
            relay.clone(),
            node_b.device_fp.clone(),
        )));
        let (recovered, ()) = tokio::join!(node_b.call("peerpact_probe", &args), async {
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                let frames = loop {
                    let frames = relay.drain_in("p", &node_a.device_fp).unwrap();
                    if !frames.is_empty() {
                        break frames;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                };
                assert_eq!(frames.len(), 1);
                let sealed: SealedFrame = serde_json::from_slice(&frames[0].ciphertext).unwrap();
                node_a.handle_inbound_frame(&sealed).await.unwrap();
                relay
                    .ack_in("p", &node_a.device_fp, frames[0].delivery_seq)
                    .unwrap();
                node_a.flush_outbox().await;
                let acks = loop {
                    let frames = relay.drain_in("p", &node_b.device_fp).unwrap();
                    if !frames.is_empty() {
                        break frames;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                };
                assert_eq!(acks.len(), 1);
                let sealed: SealedFrame = serde_json::from_slice(&acks[0].ciphertext).unwrap();
                node_b.handle_inbound_frame(&sealed).await.unwrap();
                relay
                    .ack_in("p", &node_b.device_fp, acks[0].delivery_seq)
                    .unwrap();
            })
            .await
            .unwrap();
        });
        assert_eq!(recovered["data"]["probes"][0]["status"], 200, "{recovered}");
        assert_eq!(recovered["data"]["probes"][0]["detail"], "received");
        // The matching semantic ACK may precede the detached sender flush
        // settling its outbox row. Observe completion, not an extra flush.
        let _finished = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            node_b.peer.outbox_flush_lock.lock(),
        )
        .await
        .expect("detached probe flush should settle");
        let (rows, acked): (i64, i64) =
            sqlx::query_as("SELECT COUNT(*), COUNT(acked_at) FROM outbox")
                .fetch_one(node_b.store.pool())
                .await
                .unwrap();
        assert_eq!((rows, acked), (1, 1));
        assert_eq!(node_b.store.pending_count().await.unwrap(), 0);
        assert_eq!(node_a.store.pending_count().await.unwrap(), 0);
        assert!(node_b.peer.state.lock().unwrap().probe_waiters.is_empty());
    }

    #[tokio::test]
    async fn concurrent_probes_share_one_row_and_one_ack() {
        let (node_a, node_b, _dir_a, _dir_b) = paired_probe_nodes().await;
        let node_a = Arc::new(node_a);
        let peer_fp = node_b.device_fp.clone();
        let args = json!({"project_id": "p", "to": peer_fp, "timeout_ms": 1000});
        let ack_node = Arc::clone(&node_a);
        let ack_fp = peer_fp.clone();
        let ack = tokio::spawn(async move {
            tokio::time::timeout(std::time::Duration::from_secs(3), async move {
                loop {
                    let probe_id = ack_node
                        .peer
                        .state
                        .lock()
                        .unwrap()
                        .probe_waiters
                        .iter()
                        .find(|(_, senders)| senders.len() == 2)
                        .map(|((_, _, probe_id), _)| probe_id.clone());
                    if let Some(probe_id) = probe_id {
                        assert!(ack_node.complete_probe("p", &ack_fp, &probe_id, 200, "shared"));
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        });
        let (first, second, ack_result) = tokio::join!(
            node_a.call("peerpact_probe", &args),
            node_a.call("peerpact_probe", &args),
            ack
        );
        ack_result.unwrap();
        assert_eq!(first["data"]["probes"][0]["status"], 200);
        assert_eq!(second["data"]["probes"][0]["status"], 200);
        assert_eq!(node_a.store.pending_count().await.unwrap(), 1);
        assert!(node_a.peer.state.lock().unwrap().probe_waiters.is_empty());
        assert_eq!(node_a.events.len(), 0);
    }

    #[tokio::test]
    async fn transient_post_open_rejection_restores_receive_state_for_retry() {
        let (node_a, mut node_b, _dir_a, _dir_b) = paired_probe_nodes().await;
        let board = |index: u64, text: String| PeerFrame::Board {
            project_id: "p".to_owned(),
            channel: "general".to_owned(),
            msg_id: format!("retry-{index}"),
            text,
            seq: Some(index as i64),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        };
        for index in 1..=30 {
            let sealed = node_a
                .seal_for(
                    "p",
                    &node_b.device_fp,
                    &board(index, format!("before-{index}")),
                )
                .unwrap()
                .unwrap();
            node_b.handle_inbound_frame(&sealed).await.unwrap();
        }
        let before = node_b
            .live_peer_session_status(&node_a.device_fp)
            .unwrap()
            .recv_counter;
        assert_eq!(node_b.events.len(), 30);
        node_b.rate_limiter.force_limited_for_test();
        let retry = node_a
            .seal_for(
                "p",
                &node_b.device_fp,
                &board(31, "transient-retry".to_owned()),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            node_b.handle_inbound_frame(&retry).await.unwrap_err(),
            ErrorCode::RateLimited
        );
        assert_eq!(
            node_b
                .live_peer_session_status(&node_a.device_fp)
                .unwrap()
                .recv_counter,
            before
        );
        assert_eq!(node_b.events.len(), 30);

        node_b.rate_limiter = RateLimiter::new();
        let recovered = node_b.handle_inbound_frame(&retry).await.unwrap();
        assert_eq!(recovered.event.unwrap().body, "transient-retry");
        assert_eq!(node_b.events.len(), 31);
        let next = node_a
            .seal_for("p", &node_b.device_fp, &board(32, "after-retry".to_owned()))
            .unwrap()
            .unwrap();
        let next_outcome = node_b.handle_inbound_frame(&next).await.unwrap();
        assert_eq!(next_outcome.event.unwrap().body, "after-retry");
        assert_eq!(node_b.events.len(), 32);
    }

    #[tokio::test]
    async fn transient_inbound_peer_lock_serializes_retries() {
        let (node_a, node_b, _dir_a, _dir_b) = paired_probe_nodes().await;
        let board = |index: u64, text: String| PeerFrame::Board {
            project_id: "p".to_owned(),
            channel: "general".to_owned(),
            msg_id: format!("concurrent-retry-{index}"),
            text,
            seq: Some(index as i64),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        };
        for index in 1..=30 {
            let sealed = node_a
                .seal_for(
                    "p",
                    &node_b.device_fp,
                    &board(index, format!("before-{index}")),
                )
                .unwrap()
                .unwrap();
            node_b.handle_inbound_frame(&sealed).await.unwrap();
        }
        node_b.rate_limiter.force_limited_for_test();
        let first = node_a
            .seal_for("p", &node_b.device_fp, &board(31, "first".to_owned()))
            .unwrap()
            .unwrap();
        let second = node_a
            .seal_for("p", &node_b.device_fp, &board(32, "second".to_owned()))
            .unwrap()
            .unwrap();
        let node_b = Arc::new(node_b);
        let (opened_tx, opened_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        *node_b.peer.test_inbound_after_open_barrier.lock().unwrap() = Some((opened_tx, resume_rx));
        let first_node = Arc::clone(&node_b);
        let first_retry = first.clone();
        let first_task =
            tokio::spawn(async move { first_node.handle_inbound_frame(&first_retry).await });
        opened_rx.await.unwrap();

        assert!(node_b
            .inbound_peer_lock(&node_a.device_fp)
            .try_lock()
            .is_err());
        resume_tx.send(()).unwrap();
        assert_eq!(
            first_task.await.unwrap().unwrap_err(),
            ErrorCode::RateLimited
        );

        node_b.rate_limiter.reset();
        let first_outcome = node_b.handle_inbound_frame(&first).await.unwrap();
        assert_eq!(first_outcome.event.unwrap().body, "first");
        let second_outcome = node_b.handle_inbound_frame(&second).await.unwrap();
        assert_eq!(second_outcome.event.unwrap().body, "second");
        assert_eq!(node_b.events.len(), 32);
    }

    #[tokio::test]
    async fn install_then_save_waits_for_inbound_mutation_lock() {
        let (node_a, node_b, _dir_a, _dir_b) = paired_probe_nodes().await;
        let node_b = Arc::new(node_b);
        let old_snap = node_b
            .peer
            .state
            .lock()
            .unwrap()
            .find_session(&node_a.device_fp)
            .unwrap()
            .session
            .as_ref()
            .unwrap()
            .snapshot();
        let replacement = Session::establish_salted_static(
            &node_b.identity,
            &node_a.public_identity(),
            &[99_u8; 32],
        )
        .unwrap();
        let replacement_snap = replacement.snapshot();
        let frame = PeerFrame::Board {
            project_id: "p".to_owned(),
            channel: "general".to_owned(),
            msg_id: "install-lock".to_owned(),
            text: "install-lock".to_owned(),
            seq: Some(1),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        };
        let sealed = node_a
            .seal_for("p", &node_b.device_fp, &frame)
            .unwrap()
            .unwrap();
        let (opened_tx, opened_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        *node_b.peer.test_inbound_after_open_barrier.lock().unwrap() = Some((opened_tx, resume_rx));
        let inbound_node = Arc::clone(&node_b);
        let inbound = tokio::spawn(async move { inbound_node.handle_inbound_frame(&sealed).await });
        opened_rx.await.unwrap();
        let install_node = Arc::clone(&node_b);
        let peer_fp = node_a.device_fp.clone();
        let peer_public = node_a.public_identity();
        let install = tokio::spawn(async move {
            install_node
                .install_persisted_session(&peer_public, "p", "collaborator", replacement)
                .await;
            install_node.save_peer_session(&peer_fp).await
        });
        tokio::task::yield_now().await;
        let current = node_b
            .peer
            .state
            .lock()
            .unwrap()
            .find_session(&node_a.device_fp)
            .unwrap()
            .session
            .as_ref()
            .unwrap()
            .snapshot();
        assert!(same_session_keys(&current, &old_snap));

        resume_tx.send(()).unwrap();
        inbound.await.unwrap().unwrap();
        install.await.unwrap().unwrap();
        let current = node_b
            .peer
            .state
            .lock()
            .unwrap()
            .find_session(&node_a.device_fp)
            .unwrap()
            .session
            .as_ref()
            .unwrap()
            .snapshot();
        assert!(same_session_keys(&current, &replacement_snap));
        let persisted = node_b
            .store
            .get_local(&format!("session.{}", node_a.device_fp))
            .await
            .unwrap()
            .unwrap();
        let persisted: serde_json::Value = serde_json::from_str(&persisted).unwrap();
        assert_eq!(
            persisted["snapshot"],
            serde_json::to_value(replacement_snap).unwrap()
        );
    }

    #[tokio::test]
    async fn outbound_broadcast_waits_for_inbound_lock_and_persists() {
        let (node_a, node_b, _dir_a, _dir_b) = paired_probe_nodes().await;
        let node_b = Arc::new(node_b);
        let inbound_frame = PeerFrame::Board {
            project_id: "p".to_owned(),
            channel: "general".to_owned(),
            msg_id: "pause-inbound-before-outbound".to_owned(),
            text: "pause-inbound-before-outbound".to_owned(),
            seq: Some(1),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        };
        let sealed = node_a
            .seal_for("p", &node_b.device_fp, &inbound_frame)
            .unwrap()
            .unwrap();
        let (opened_tx, opened_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        *node_b.peer.test_inbound_after_open_barrier.lock().unwrap() = Some((opened_tx, resume_rx));
        let inbound_node = Arc::clone(&node_b);
        let inbound = tokio::spawn(async move { inbound_node.handle_inbound_frame(&sealed).await });
        opened_rx.await.unwrap();

        let outbound_node = Arc::clone(&node_b);
        let outbound =
            tokio::spawn(async move { outbound_node.enqueue_frame("p", &inbound_frame).await });
        tokio::task::yield_now().await;
        assert!(!outbound.is_finished());
        assert_eq!(node_b.store.pending_count().await.unwrap(), 0);

        let peer_c = Identity::generate();
        let peer_c_public = peer_c.public();
        let peer_c_fp = peer_c.fingerprint().to_hex();
        let session_c =
            Session::establish_salted_static(&node_b.identity, &peer_c_public, &[55_u8; 32])
                .unwrap();
        node_b
            .install_persisted_session(&peer_c_public, "p", "collaborator", session_c)
            .await;
        let peer_c_lock = node_b.inbound_peer_lock(&peer_c_fp);
        let peer_c_guard = peer_c_lock.lock().await;

        resume_tx.send(()).unwrap();
        inbound.await.unwrap().unwrap();
        assert_eq!(outbound.await.unwrap().unwrap(), 1);
        assert_eq!(node_b.store.pending_count().await.unwrap(), 1);
        drop(peer_c_guard);
    }

    #[tokio::test]
    async fn cross_peer_outbound_is_transient_then_retries_after_lock_release() {
        let (node_a, node_b, _dir_a, _dir_b) = paired_probe_nodes().await;
        let peer_c = Identity::generate();
        let peer_c_public = peer_c.public();
        let peer_c_fp = peer_c.fingerprint().to_hex();
        let session_c =
            Session::establish_salted_static(&node_b.identity, &peer_c_public, &[56_u8; 32])
                .unwrap();
        node_b
            .install_persisted_session(&peer_c_public, "p", "collaborator", session_c)
            .await;
        let node_b = Arc::new(node_b);
        let frame = PeerFrame::Board {
            project_id: "p".to_owned(),
            channel: "general".to_owned(),
            msg_id: "cross-peer-lock".to_owned(),
            text: "cross-peer-lock".to_owned(),
            seq: Some(1),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        };
        let sealed = node_a
            .seal_for("p", &node_b.device_fp, &frame)
            .unwrap()
            .unwrap();
        let (opened_tx, opened_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        *node_b.peer.test_inbound_after_open_barrier.lock().unwrap() = Some((opened_tx, resume_rx));
        let inbound_node = Arc::clone(&node_b);
        let inbound = tokio::spawn(async move { inbound_node.handle_inbound_frame(&sealed).await });
        opened_rx.await.unwrap();

        let peer_c_lock = node_b.inbound_peer_lock(&peer_c_fp);
        let peer_c_guard = peer_c_lock.lock().await;
        let outbound_node = Arc::clone(&node_b);
        let outbound_fp = peer_c_fp.clone();
        let inbound_fp = node_a.device_fp.clone();
        let outbound_frame = frame.clone();
        let outbound = tokio::spawn(async move {
            HELD_INBOUND_PEER_LOCKS
                .scope(
                    std::cell::RefCell::new(HashSet::from([inbound_fp])),
                    outbound_node.enqueue_frame_to("p", &outbound_fp, &outbound_frame),
                )
                .await
        });
        tokio::task::yield_now().await;
        assert_eq!(outbound.await.unwrap().unwrap_err(), ErrorCode::RateLimited);
        assert_eq!(node_b.store.pending_count().await.unwrap(), 0);

        drop(peer_c_guard);
        resume_tx.send(()).unwrap();
        inbound.await.unwrap().unwrap();
        assert!(node_b
            .enqueue_frame_to("p", &peer_c_fp, &frame)
            .await
            .unwrap());
        assert_eq!(node_b.store.pending_count().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn bidirectional_cross_peer_broadcast_completes_without_deadlock() {
        let (node_a, node_b, _dir_a, _dir_b) = paired_probe_nodes().await;
        let fp_a = node_a.device_fp.clone();
        let peer_c = Identity::generate();
        let peer_c_public = peer_c.public();
        let fp_c = peer_c.fingerprint().to_hex();
        let session_c =
            Session::establish_salted_static(&node_b.identity, &peer_c_public, &[57_u8; 32])
                .unwrap();
        node_b
            .install_persisted_session(&peer_c_public, "p", "collaborator", session_c)
            .await;
        let node_b = Arc::new(node_b);
        let frame = PeerFrame::Board {
            project_id: "p".to_owned(),
            channel: "general".to_owned(),
            msg_id: "cross-peer-broadcast".to_owned(),
            text: "cross-peer-broadcast".to_owned(),
            seq: Some(1),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        };
        let lock_a = node_b.inbound_peer_lock(&fp_a);
        let lock_c = node_b.inbound_peer_lock(&fp_c);
        let start = Arc::new(tokio::sync::Barrier::new(2));

        let first_node = Arc::clone(&node_b);
        let first_lock = Arc::clone(&lock_a);
        let first_start = Arc::clone(&start);
        let first_fp = fp_a.clone();
        let first_frame = frame.clone();
        let first = tokio::spawn(async move {
            let _guard = first_lock.lock_owned().await;
            first_start.wait().await;
            HELD_INBOUND_PEER_LOCKS
                .scope(
                    std::cell::RefCell::new(HashSet::from([first_fp])),
                    first_node.enqueue_frame("p", &first_frame),
                )
                .await
        });
        let second_node = Arc::clone(&node_b);
        let second_lock = Arc::clone(&lock_c);
        let second_start = Arc::clone(&start);
        let second_fp = fp_c.clone();
        let second_frame = frame.clone();
        let second = tokio::spawn(async move {
            let _guard = second_lock.lock_owned().await;
            second_start.wait().await;
            HELD_INBOUND_PEER_LOCKS
                .scope(
                    std::cell::RefCell::new(HashSet::from([second_fp])),
                    second_node.enqueue_frame("p", &second_frame),
                )
                .await
        });
        let (first, second) = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            tokio::join!(first, second)
        })
        .await
        .expect("cross-peer broadcast must not deadlock");
        let first = first.unwrap();
        let second = second.unwrap();
        let results = [first, second];
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Ok(2)))
                .count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Err(ErrorCode::RateLimited)))
                .count(),
            1
        );
        assert_eq!(node_b.store.pending_count().await.unwrap(), 2);
    }

    #[tokio::test]
    async fn transient_candidate_promotion_defers_pending_and_outbox_side_effects() {
        let (node_a, node_b, _dir_a, _dir_b) = paired_probe_nodes().await;
        let salt = [23_u8; 32];
        let candidate_a =
            Session::establish_salted_static(&node_a.identity, &node_b.public_identity(), &salt)
                .unwrap();
        let candidate_b =
            Session::establish_salted_static(&node_b.identity, &node_a.public_identity(), &salt)
                .unwrap();
        let spec = PersistedCandidateSpec {
            project_id: "p".to_owned(),
            peer_salt_hex: hex::encode(salt),
            own_salt_hex: Some(hex::encode([24_u8; 32])),
            role: "collaborator".to_owned(),
            unconfirm_prior_own_salt: None,
            retain_primary_on_promote: true,
            send_counter: 0,
        };
        node_b
            .set_peer_candidates(
                &node_a.device_fp,
                vec![CandidateSession {
                    session: candidate_b,
                    spec,
                }],
            )
            .await;
        let before_epoch = node_b
            .peer
            .state
            .lock()
            .unwrap()
            .find_session(&node_a.device_fp)
            .unwrap()
            .session_epoch;
        node_b.peer.state.lock().unwrap().pending_hello.insert(
            (node_a.device_fp.to_ascii_lowercase(), "nonce".to_owned()),
            PendingHelloEntry {
                handshake: InitiatorHandshake::start(&node_b.identity, &node_a.fingerprint()),
                session_epoch: before_epoch,
                msg_id: "stale-hello".to_owned(),
                waiter_id: 0,
                probe_key: None,
                cached_probe_bytes: None,
            },
        );
        node_b
            .store
            .enqueue_to("stale-hello", "p", Some(&node_a.device_fp), b"{}")
            .await
            .unwrap();
        let frame = PeerFrame::Board {
            project_id: "p".to_owned(),
            channel: "general".to_owned(),
            msg_id: "candidate-transient".to_owned(),
            text: "candidate-retry".to_owned(),
            seq: Some(1),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        };
        let mut candidate_a = candidate_a;
        let sealed = seal_frame(
            &mut candidate_a,
            &node_a.identity,
            &node_b.fingerprint(),
            "p",
            1,
            peerpact_store::now_ms(),
            &frame,
        )
        .unwrap();
        for _ in 0..30 {
            node_b
                .rate_limiter
                .admit(&node_a.device_fp, "p", peerpact_store::now_ms())
                .unwrap();
        }
        assert_eq!(
            node_b.handle_inbound_frame(&sealed).await.unwrap_err(),
            ErrorCode::RateLimited
        );
        let (epoch, candidate_count, pending_count) = {
            let state = node_b.peer.state.lock().unwrap();
            let session = state.find_session(&node_a.device_fp).unwrap();
            (
                session.session_epoch,
                session.candidate_sessions.len(),
                state.pending_hello.len(),
            )
        };
        assert_eq!(epoch, before_epoch);
        assert_eq!(candidate_count, 1);
        assert_eq!(pending_count, 1);
        assert_eq!(node_b.store.pending_count().await.unwrap(), 1);
        assert_eq!(node_b.events.len(), 0);

        node_b.rate_limiter.reset();
        let recovered = node_b.handle_inbound_frame(&sealed).await.unwrap();
        assert_eq!(recovered.event.unwrap().body, "candidate-retry");
        assert!(node_b.peer.state.lock().unwrap().pending_hello.is_empty());
        assert_eq!(node_b.store.pending_count().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn late_probe_ack_is_replayed_to_a_reused_waiter() {
        let (node_a, node_b, _dir_a, _dir_b) = paired_probe_nodes().await;
        let args = json!({"project_id": "p", "to": node_b.device_fp, "timeout_ms": 10});
        let first = node_a.call("peerpact_probe", &args).await;
        assert_eq!(first["data"]["probes"][0]["status"], 408);
        let probe_id = node_a
            .peer
            .outbox_meta
            .lock()
            .unwrap()
            .values()
            .find(|meta| meta.kind == "probe")
            .and_then(|meta| meta.ref_id.clone())
            .unwrap();
        assert!(!node_a.complete_probe("p", &node_b.device_fp, &probe_id, 200, "late"));

        let second = node_a.call("peerpact_probe", &args).await;
        assert_eq!(second["data"]["probes"][0]["status"], 200);
        assert_eq!(second["data"]["probes"][0]["detail"], "late");
        assert_eq!(node_a.store.pending_count().await.unwrap(), 1);
        assert!(node_a.peer.state.lock().unwrap().probe_waiters.is_empty());
        assert_eq!(node_a.events.len(), 0);
    }

    #[tokio::test]
    async fn concurrent_failing_probes_observe_the_same_delivery_failure() {
        #[derive(Debug, Default)]
        struct FailingSink {
            calls: AtomicU64,
        }
        #[async_trait::async_trait]
        impl FrameSink for FailingSink {
            async fn submit(
                &self,
                _project_id: &str,
                _to: &str,
                _frame: &[u8],
            ) -> Result<(), ErrorCode> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Err(ErrorCode::NotPaired)
            }
        }

        let (node_a, node_b, _dir_a, _dir_b) = paired_probe_nodes().await;
        let sink = Arc::new(FailingSink::default());
        node_a.set_sink(Arc::clone(&sink) as Arc<dyn FrameSink>);
        let node_a = Arc::new(node_a);
        let args = json!({"project_id": "p", "to": node_b.device_fp, "timeout_ms": 1000});
        let (first, second) = tokio::join!(
            node_a.call("peerpact_probe", &args),
            node_a.call("peerpact_probe", &args)
        );
        let rows = sqlx::query_as::<_, (String, i64, Option<i64>)>(
            "SELECT msg_id, attempts, acked_at FROM outbox",
        )
        .fetch_all(node_a.store.pool())
        .await
        .unwrap();
        let errors = node_a.peer.outbox_last_error.lock().unwrap().clone();
        assert_eq!(
            first["data"]["probes"][0]["status"],
            404,
            "first={first} second={second} rows={rows:?} errors={errors:?} calls={}",
            sink.calls.load(Ordering::SeqCst)
        );
        assert_eq!(
            second["data"]["probes"][0]["status"],
            404,
            "first={first} second={second} rows={rows:?} errors={errors:?} calls={}",
            sink.calls.load(Ordering::SeqCst)
        );
        assert_eq!(node_a.store.pending_count().await.unwrap(), 1);
        assert!(node_a.peer.state.lock().unwrap().probe_waiters.is_empty());
        assert_eq!(node_a.events.len(), 0);
    }

    #[tokio::test]
    async fn mixed_delivery_and_failed_probe_uses_durable_attempt_history() {
        #[derive(Debug, Default)]
        struct MixedSink {
            calls: AtomicU64,
        }
        #[async_trait::async_trait]
        impl FrameSink for MixedSink {
            async fn submit(
                &self,
                _project_id: &str,
                _to: &str,
                _frame: &[u8],
            ) -> Result<(), ErrorCode> {
                if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    Ok(())
                } else {
                    Err(ErrorCode::NotPaired)
                }
            }
        }

        let (node_a, node_b, _dir_a, _dir_b) = paired_probe_nodes().await;
        node_a
            .store
            .enqueue_to("prior-row", "p", Some(&node_b.device_fp), b"{}")
            .await
            .unwrap();
        let sink = Arc::new(MixedSink::default());
        node_a.set_sink(Arc::clone(&sink) as Arc<dyn FrameSink>);
        let node_a = Arc::new(node_a);
        let args = json!({"project_id": "p", "to": node_b.device_fp, "timeout_ms": 1000});
        let (first, second) = tokio::join!(
            node_a.call("peerpact_probe", &args),
            node_a.call("peerpact_probe", &args)
        );
        let rows = sqlx::query_as::<_, (String, i64, Option<i64>)>(
            "SELECT msg_id, attempts, acked_at FROM outbox",
        )
        .fetch_all(node_a.store.pool())
        .await
        .unwrap();
        let errors = node_a.peer.outbox_last_error.lock().unwrap().clone();
        assert_eq!(
            first["data"]["probes"][0]["status"],
            404,
            "first={first} second={second} rows={rows:?} errors={errors:?} calls={}",
            sink.calls.load(Ordering::SeqCst)
        );
        assert_eq!(
            second["data"]["probes"][0]["status"],
            404,
            "first={first} second={second} rows={rows:?} errors={errors:?} calls={}",
            sink.calls.load(Ordering::SeqCst)
        );
        assert_eq!(node_a.store.pending_count().await.unwrap(), 1);
        assert!(node_a.peer.state.lock().unwrap().probe_waiters.is_empty());
    }

    #[tokio::test]
    async fn unknown_tool_is_a_version_error() {
        let node = node().await;
        let result = node.call("peerpact_nope", &json!({})).await;
        assert_eq!(
            mcp::error_code(&result),
            Some(ErrorCode::VersionUnsupported)
        );
    }

    #[tokio::test]
    async fn missing_required_argument_is_refused() {
        let node = node().await;
        let result = node.call("peerpact_board_post", &json!({})).await;
        assert!(!mcp::is_ok(&result));
    }

    #[tokio::test]
    async fn kill_switch_blocks_a_post() {
        let node = node().await;
        node.kill_switch.engage();
        let result = node
            .call(
                "peerpact_board_post",
                &json!({"text": "hello", "project_id": "p1"}),
            )
            .await;
        assert_eq!(mcp::error_code(&result), Some(ErrorCode::Killed));
    }

    #[tokio::test]
    async fn kill_switch_honors_nested_engage_boolean() {
        let node = node().await;
        let released = node
            .call("peerpact_kill_switch", &json!({"args": {"engage": false}}))
            .await;
        assert_eq!(released["data"]["killed"], false, "{released}");
        let engaged = node
            .call("peerpact_kill_switch", &json!({"args": {"engage": true}}))
            .await;
        assert_eq!(engaged["data"]["killed"], true, "{engaged}");
    }

    #[tokio::test]
    async fn probe_timeout_is_bounded_before_dispatch() {
        let node = node().await;
        for timeout in [json!(0), json!(60_001), json!(-1), json!("5000")] {
            let result = node
                .call("peerpact_probe", &json!({"timeout_ms": timeout}))
                .await;
            assert_eq!(result["data"]["probes"][0]["status"], 400, "{result}");
        }
        for timeout in [1, 60_000] {
            let result = node
                .call("peerpact_probe", &json!({"timeout_ms": timeout}))
                .await;
            assert!(mcp::is_ok(&result), "{result}");
            assert!(result["data"]["probes"].as_array().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn malformed_git_paths_never_widen_commit_scope() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let node = Node::new(
            Store::open(&dir.path().join("replica.db")).await.unwrap(),
            Ports::default(),
            "aabbccdd",
            Some(workspace),
            dir.path().join("blobs"),
        )
        .unwrap();
        for paths in [json!("file.txt"), json!(["file.txt", 7]), json!({})] {
            let result = node
                .call(
                    "peerpact_git_commit",
                    &json!({"message": "must not run", "paths": paths}),
                )
                .await;
            assert_eq!(
                mcp::error_code(&result),
                Some(ErrorCode::ConsentRequired),
                "{result}"
            );
            assert!(result["error"]["message"]
                .as_str()
                .unwrap()
                .contains("paths"));
        }
    }

    #[tokio::test]
    async fn git_workspace_lock_is_shared_by_canonical_root() {
        let dir = tempfile::tempdir().unwrap();
        let first = node().await;
        let canonical = dir.path().canonicalize().unwrap();
        let lock_a = first.git_workspace_lock(dir.path());
        let lock_b = first.git_workspace_lock(&canonical);
        assert!(Arc::ptr_eq(&lock_a, &lock_b));
        let _guard = Arc::clone(&lock_a).lock_owned().await;
        assert!(lock_b.try_lock().is_err());
    }

    #[tokio::test]
    async fn harness_git_permissions_default_allow_and_enforce_leases() {
        let node = node().await;
        node.enforce_git_mutation_permissions(Some("p"), &[])
            .await
            .unwrap();
        node.store
            .set_local(
                "harness.permissions.p",
                &json!({"mode": "read_only", "hooks_enabled": true}).to_string(),
            )
            .await
            .unwrap();
        let denied = node
            .enforce_git_mutation_permissions(Some("p"), &[])
            .await
            .unwrap_err();
        assert_eq!(denied.code, ErrorCode::ConsentRequired);
        assert!(denied.detail.contains("harness_read_only"));

        node.store
            .set_local(
                "harness.permissions.p",
                &json!({"mode": "strict_lease", "hooks_enabled": true}).to_string(),
            )
            .await
            .unwrap();
        let missing = node
            .enforce_git_mutation_permissions(Some("p"), &[])
            .await
            .unwrap_err();
        assert!(missing.detail.contains("strict_lease_required"));
        node.store
            .lease_acquire("p", "owned.txt", &node.device_fp, 60)
            .await
            .unwrap();
        node.enforce_git_mutation_permissions(Some("p"), &[])
            .await
            .unwrap();
        node.enforce_git_mutation_permissions(Some("p"), &["owned.txt".to_owned()])
            .await
            .unwrap();
        node.store
            .lease_acquire("p", "other.txt", "other-holder", 60)
            .await
            .unwrap();
        let conflict = node
            .enforce_git_mutation_permissions(Some("p"), &["other.txt".to_owned()])
            .await
            .unwrap_err();
        assert_eq!(conflict.code, ErrorCode::LeaseHeld);
        // Explicit project binding is now required before Git mutation policy
        // checks. Exercise both the scope gate and the original strict lease gate.
        let unbound = node
            .call(
                "peerpact_git_sync",
                &json!({
                    "project_id": "p", "mode": "apply", "apply_patch": true,
                    "bundle_hash": "00"
                }),
            )
            .await;
        assert_eq!(mcp::error_code(&unbound), Some(ErrorCode::ConsentRequired));
        assert!(unbound["error"]["message"]
            .as_str()
            .unwrap()
            .contains("no local workspace binding"));
        let workspace = tempfile::tempdir().unwrap();
        assert!(std::process::Command::new("git")
            .arg("init")
            .current_dir(workspace.path())
            .output()
            .unwrap()
            .status
            .success());
        let bound = node
            .call(
                "peerpact_workspace_bind",
                &json!({
                    "project_id": "p", "abs_root": workspace.path()
                }),
            )
            .await;
        assert!(mcp::is_ok(&bound), "{bound}");
        let apply = node
            .call(
                "peerpact_git_sync",
                &json!({
                    "project_id": "p", "mode": "apply", "apply_patch": true,
                    "bundle_hash": "00"
                }),
            )
            .await;
        assert_eq!(mcp::error_code(&apply), Some(ErrorCode::ConsentRequired));
        assert!(apply["error"]["message"]
            .as_str()
            .unwrap()
            .contains("affected patch paths"));
    }

    #[tokio::test]
    async fn auto_mesh_settings_and_probe_fields_fail_safe() {
        let node = node().await;
        assert!(node.auto_mesh_enabled("p").await);
        node.store.set_local("mesh.auto_mesh", "off").await.unwrap();
        assert!(!node.auto_mesh_enabled("p").await);
        node.store
            .set_local("mesh.auto_mesh.p", "on")
            .await
            .unwrap();
        assert!(node.auto_mesh_enabled("p").await);
        let voucher = crate::mesh::MeshPeerVoucher::create_signed(
            &Identity::generate(),
            crate::mesh::MeshVoucherClaims {
                display_name: "peer".to_owned(),
                role_callsign: None,
                project_id: "p".to_owned(),
                workspace_hint: "workspace".to_owned(),
                endpoint: None,
                relay_url: None,
                proto_caps: vec!["v0.2".to_owned()],
            },
            peerpact_store::now_ms(),
        )
        .unwrap();
        let profile = PeerFrame::NodeProfile {
            project_id: "p".to_owned(),
            fingerprint: node.device_fp.clone(),
            ai_model: "model".to_owned(),
            ai_provider: None,
            adapter: None,
            updated_at_ms: 1,
            proto_caps: vec!["v0.2".to_owned()],
            role_callsign: None,
            mesh_vouchers: vec![voucher],
            session_capsule: None,
        };
        node.store
            .set_local("mesh.auto_mesh.p", "off")
            .await
            .unwrap();
        let gated = node.gate_outbound_mesh_gossip("p", &profile).await;
        assert!(matches!(
            gated.as_ref(),
            PeerFrame::NodeProfile { mesh_vouchers, .. } if mesh_vouchers.is_empty()
        ));
        assert_eq!(sanitize_probe_log_field("a\nb\r\0c", 4), "a b");
        assert_eq!(
            node.data_dir(),
            node.blobs.root().parent().unwrap().to_path_buf()
        );
    }

    #[tokio::test]
    async fn update_activity_refresh_does_not_hide_store_errors() {
        let node = node().await;
        node.store.pool().close().await;
        assert!(node.refresh_update_coordinator_activity().await.is_err());
    }

    #[tokio::test]
    async fn workload_admission_blocks_update_idle_transition() {
        let node = node().await;
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join("current.bin");
        let staged = dir.path().join("staged.bin");
        std::fs::write(&current, b"current").unwrap();
        std::fs::write(&staged, b"staged").unwrap();
        node.version_coordinator()
            .stage_update("1.0.0", Some(current), staged);
        let guard = node.try_begin_workload().unwrap();
        assert!(matches!(
            node.version_coordinator().apply_staged_update(None),
            Ok(crate::version_check::ApplyStagedOutcome::QueuedUntilIdle(_))
        ));
        drop(guard);
        assert!(node.version_coordinator().is_idle());
    }

    #[tokio::test]
    async fn probe_history_is_project_scoped_with_default_fallback() {
        let node = node().await;
        let peer = Identity::generate();
        let fp = peer.fingerprint().to_hex();
        for project in ["p-one", "p-two", "p-three"] {
            node.record_peer(project, &peer.public(), "pinned", "observer", None, None)
                .await;
        }
        let first = node
            .probe_one("p-one", &fp, "unknown", std::time::Duration::from_millis(1))
            .await;
        assert_eq!(first["status"], 404);
        assert!(node
            .store
            .get_local(&format!("probe.last.p-one.{fp}"))
            .await
            .unwrap()
            .is_some());
        assert!(node
            .store
            .get_local(&format!("probe.last.{fp}"))
            .await
            .unwrap()
            .is_none());
        node.store
            .set_local(
                &format!("probe.last.p-two.{fp}"),
                &json!({"status": 200, "at_ms": 2, "detail": "two", "latency_ms": 2}).to_string(),
            )
            .await
            .unwrap();
        node.store
            .set_local(
                &format!("probe.last.default.{fp}"),
                &json!({"status": 202, "at_ms": 3, "detail": "fallback", "latency_ms": 3})
                    .to_string(),
            )
            .await
            .unwrap();
        for (project, status, detail) in [
            ("p-one", 404, "not_paired"),
            ("p-two", 200, "two"),
            ("p-three", 202, "fallback"),
        ] {
            let listing = node
                .call("peerpact_peer_list", &json!({"project_id": project}))
                .await;
            assert_eq!(listing["data"]["peers"][0]["last_probe_status"], status);
            assert_eq!(listing["data"]["peers"][0]["last_probe_detail"], detail);
        }
    }

    #[tokio::test]
    async fn board_attachment_bytes_hex_secret_is_denied_before_blob_write() {
        let node = node().await;
        let secret = ["ghp_", "1234567890abcdef1234"].concat();
        let result = node
            .call(
                "peerpact_board_post",
                &json!({
                    "project_id": "p1",
                    "text": "attachment",
                    "attachments": [{"bytes_hex": hex::encode(secret.as_bytes())}],
                }),
            )
            .await;
        assert_eq!(mcp::error_code(&result), Some(ErrorCode::ConsentRequired));
        let blob_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM artifact_blobs")
            .fetch_one(node.store.pool())
            .await
            .unwrap();
        assert_eq!(blob_rows, 0, "denied attachment must not be recorded");
    }

    #[tokio::test]
    async fn board_attachment_hash_secret_is_denied_before_message_write() {
        let node = node().await;
        let secret = ["ghp_", "1234567890abcdef1234"].concat();
        let hash = node.blobs.put(secret.as_bytes()).unwrap();
        let result = node
            .call(
                "peerpact_board_post",
                &json!({
                    "project_id": "p1",
                    "text": "attachment",
                    "attachments": [{"hash": hash}],
                }),
            )
            .await;
        assert_eq!(mcp::error_code(&result), Some(ErrorCode::ConsentRequired));
        let message_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages")
            .fetch_one(node.store.pool())
            .await
            .unwrap();
        assert_eq!(
            message_rows, 0,
            "denied attachment must not publish a message"
        );
    }

    #[tokio::test]
    async fn board_attachment_auto_redact_checks_source_hash_then_rehashes() {
        for encoding in ["content_utf8", "bytes_hex", "hash"] {
            let node = node().await;
            let secret = ["ghp_", "1234567890abcdef1234"].concat();
            let source_hash = node.blobs.put(secret.as_bytes()).unwrap();
            let mut attachment = json!({"hash": source_hash});
            if encoding == "content_utf8" {
                attachment["content_utf8"] = json!(secret);
            } else if encoding == "bytes_hex" {
                attachment["bytes_hex"] = json!(hex::encode(secret.as_bytes()));
            }
            let result = node
                .call(
                    "peerpact_board_post",
                    &json!({
                        "project_id": "p1",
                        "text": "attachment",
                        "auto_redact": true,
                        "attachments": [attachment],
                    }),
                )
                .await;
            assert!(mcp::is_ok(&result), "{encoding}: {result}");
            assert_eq!(result["data"]["redacted"], true, "{encoding}");
            let stored_hash = result["data"]["attachments"][0]["hash"].as_str().unwrap();
            assert_ne!(stored_hash, source_hash, "{encoding}");
            let stored = node.blobs.get(stored_hash).unwrap();
            assert!(
                !String::from_utf8_lossy(&stored).contains(&secret),
                "{encoding}"
            );
        }
    }

    #[tokio::test]
    async fn board_attachment_oversized_hex_is_refused_before_decoding() {
        let node = node().await;
        let result = node
            .call(
                "peerpact_board_post",
                &json!({
                    "text": "attachment",
                    "attachments": [{"bytes_hex": "z".repeat((INLINE_BLOB_LIMIT + 1) * 2)}],
                }),
            )
            .await;
        assert_eq!(
            mcp::error_code(&result),
            Some(ErrorCode::VersionUnsupported)
        );
    }

    #[tokio::test]
    async fn board_attachment_raw_utf8_budget_precedes_redaction() {
        let node = node().await;
        let secret = ["ghp_", "1234567890abcdef1234", " "].concat();
        let result = node
            .call(
                "peerpact_board_post",
                &json!({
                    "text": "attachment",
                    "auto_redact": true,
                    "attachments": [{"content_utf8": secret.repeat(INLINE_BLOB_LIMIT / secret.len() + 1)}],
                }),
            )
            .await;
        assert_eq!(
            mcp::error_code(&result),
            Some(ErrorCode::VersionUnsupported)
        );
    }

    #[tokio::test]
    async fn board_capsule_contains_one_hop_limit() {
        let node = node().await;
        let posted = node
            .call(
                "peerpact_board_post",
                &json!({
                    "project_id": "p1",
                    "text": "handoff",
                    "markers": [{"kind": "context_handoff"}],
                }),
            )
            .await;
        assert!(mcp::is_ok(&posted), "{posted}");
        let messages = node
            .store
            .messages_since("p1", "p1:general", 0, 10)
            .await
            .unwrap();
        let body: Value = serde_json::from_str(&messages[0].body_json).unwrap();
        assert_eq!(body["max_hops"], 1);
    }

    #[tokio::test]
    async fn a_post_gets_the_next_sequence_number() {
        let node = node().await;
        let first = node
            .call(
                "peerpact_board_post",
                &json!({"text": "one", "project_id": "p1"}),
            )
            .await;
        let second = node
            .call(
                "peerpact_board_post",
                &json!({"text": "two", "project_id": "p1"}),
            )
            .await;
        assert!(mcp::is_ok(&first));
        assert_eq!(first["data"]["seq"], 1);
        assert_eq!(second["data"]["seq"], 2);
    }

    #[tokio::test]
    async fn status_reports_the_kill_switch() {
        let node = node().await;
        node.kill_switch.engage();
        let result = node.call("peerpact_status", &json!({})).await;
        assert_eq!(result["data"]["killed"], true);
    }

    #[tokio::test]
    async fn invalid_role_is_refused() {
        let node = node().await;
        let result = node
            .call(
                "peerpact_pair_approve",
                &json!({"fingerprint": "aabbccdd", "role": "admin"}),
            )
            .await;
        assert_eq!(mcp::error_code(&result), Some(ErrorCode::PathConflict));
    }

    #[tokio::test]
    async fn boost_rounds_are_capped_at_request_time() {
        let node = node().await;
        let result = node
            .call(
                "peerpact_boost_request",
                &json!({"question": "why", "max_rounds": 9}),
            )
            .await;
        assert_eq!(
            mcp::error_code(&result),
            Some(ErrorCode::VersionUnsupported)
        );
    }

    #[tokio::test]
    async fn telemetry_rejects_an_unknown_kind() {
        let node = node().await;
        let result = node
            .call("peerpact_telemetry_report", &json!({"kind": "panic"}))
            .await;
        assert_eq!(
            mcp::error_code(&result),
            Some(ErrorCode::VersionUnsupported)
        );
    }

    #[tokio::test]
    async fn session_snapshot_and_endpoint_persist_across_restart() {
        use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};
        use peerpact_relay::Relay;

        let relay = Relay::new();
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let id_a = Identity::generate();
        let id_b = Identity::generate();
        let pub_a = id_a.public();
        let pub_b = id_b.public();
        let fp_a = id_a.fingerprint();
        let fp_b = id_b.fingerprint();
        let id_a_reopen =
            Identity::from_secret_bytes(&id_a.signing_secret_bytes(), &id_a.static_secret_bytes())
                .unwrap();
        let db_a = dir_a.path().join("a.db");
        let db_b = dir_b.path().join("b.db");

        let init = InitiatorHandshake::start(&id_a, &fp_b);
        let resp = ResponderHandshake::answer(&id_b, &fp_a, init.public_key()).unwrap();
        let sess_a = init.finish(resp.public_key()).unwrap();
        let sess_b = resp.finish().unwrap();

        relay.register_in("p1", &fp_a.to_hex()).unwrap();
        relay.register_in("p1", &fp_b.to_hex()).unwrap();

        {
            let store_a = Store::open(&db_a).await.unwrap();
            let node_a = Node::with_identity(
                store_a,
                Ports::default(),
                id_a,
                None,
                dir_a.path().join("blobs"),
            )
            .unwrap();
            node_a.set_sink(Arc::new(crate::peer::InProcessRelaySink::new(
                relay.clone(),
                node_a.device_fp.clone(),
            )));
            node_a
                .install_persisted_session(&pub_b, "p1", "collaborator", sess_a)
                .await;
            node_a
                .save_peer_endpoint(&fp_b.to_hex(), "127.0.0.1:9999")
                .await
                .unwrap();

            node_a
                .send_frame(
                    "p1",
                    &PeerFrame::Board {
                        project_id: "p1".into(),
                        channel: "general".into(),
                        msg_id: "m0".into(),
                        text: "msg0".into(),
                        seq: Some(1),
                        mentions: Vec::new(),
                        tags: Vec::new(),
                        markers: Vec::new(),
                        ref_seq: None,
                        ref_msg_id: None,
                        thread_id: None,
                        wake_target: None,
                        attachments: Vec::new(),
                    },
                )
                .await
                .unwrap();
        }

        let store_b = Store::open(&db_b).await.unwrap();
        let node_b = Node::with_identity(
            store_b,
            Ports::default(),
            id_b,
            None,
            dir_b.path().join("blobs"),
        )
        .unwrap();
        node_b
            .install_persisted_session(&pub_a, "p1", "collaborator", sess_b)
            .await;

        for f in relay.drain_in("p1", &fp_b.to_hex()).unwrap() {
            let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
            node_b.handle_inbound_frame(&sealed).await.unwrap();
        }

        // Re-open node_a and verify endpoint + restored session counter work without nonce reuse.
        let store_a2 = Store::open(&db_a).await.unwrap();
        let node_a2 = Node::with_identity(
            store_a2,
            Ports::default(),
            id_a_reopen,
            None,
            dir_a.path().join("blobs"),
        )
        .unwrap();
        assert_eq!(node_a2.restore_persisted_sessions().await.unwrap(), 1);
        assert_eq!(
            node_a2
                .load_peer_endpoint(&fp_b.to_hex())
                .await
                .unwrap()
                .as_deref(),
            Some("127.0.0.1:9999")
        );
        assert_eq!(node_a2.list_peer_endpoints().await.unwrap().len(), 1);

        let relay2 = Relay::new();
        relay2.register_in("p1", &fp_b.to_hex()).unwrap();
        node_a2.set_sink(Arc::new(crate::peer::InProcessRelaySink::new(
            relay2.clone(),
            node_a2.device_fp.clone(),
        )));
        node_a2
            .send_frame(
                "p1",
                &PeerFrame::Board {
                    project_id: "p1".into(),
                    channel: "general".into(),
                    msg_id: "m1".into(),
                    text: "msg1-after-restart".into(),
                    seq: Some(2),
                    mentions: Vec::new(),
                    tags: Vec::new(),
                    markers: Vec::new(),
                    ref_seq: None,
                    ref_msg_id: None,
                    thread_id: None,
                    wake_target: None,
                    attachments: Vec::new(),
                },
            )
            .await
            .unwrap();

        let frames2 = relay2.drain_in("p1", &fp_b.to_hex()).unwrap();
        assert_eq!(frames2.len(), 1);
        let sealed2: SealedFrame = serde_json::from_slice(&frames2[0].ciphertext).unwrap();
        assert_eq!(sealed2.counter, 1);
        let outcome2 = node_b.handle_inbound_frame(&sealed2).await.unwrap();
        assert_eq!(outcome2.event.unwrap().body, "msg1-after-restart");
    }

    #[tokio::test]
    async fn sync_now_exchanges_changed_blobs_with_paired_peer() {
        use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};
        use peerpact_relay::Relay;

        let relay = Relay::new();
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let ws_a = dir_a.path().join("ws");
        let ws_b = dir_b.path().join("ws");
        std::fs::create_dir_all(&ws_a).unwrap();
        std::fs::create_dir_all(&ws_b).unwrap();
        std::fs::write(ws_a.join("hello.txt"), b"sync-body-v1").unwrap();

        let store_a = Store::open(&dir_a.path().join("a.db")).await.unwrap();
        let store_b = Store::open(&dir_b.path().join("b.db")).await.unwrap();
        let id_a = Identity::generate();
        let id_b = Identity::generate();
        let pub_a = id_a.public();
        let pub_b = id_b.public();
        let fp_a = id_a.fingerprint();
        let fp_b = id_b.fingerprint();

        let init = InitiatorHandshake::start(&id_a, &fp_b);
        let resp = ResponderHandshake::answer(&id_b, &fp_a, init.public_key()).unwrap();
        let sess_a = init.finish(resp.public_key()).unwrap();
        let sess_b = resp.finish().unwrap();

        let node_a = Node::with_identity(
            store_a,
            Ports::default(),
            id_a,
            Some(ws_a.clone()),
            dir_a.path().join("blobs"),
        )
        .unwrap();
        let node_b = Node::with_identity(
            store_b,
            Ports::default(),
            id_b,
            Some(ws_b.clone()),
            dir_b.path().join("blobs"),
        )
        .unwrap();
        relay.register_in("p1", &node_a.device_fp).unwrap();
        relay.register_in("p1", &node_b.device_fp).unwrap();
        node_a.set_sink(Arc::new(crate::peer::InProcessRelaySink::new(
            relay.clone(),
            node_a.device_fp.clone(),
        )));

        node_a
            .install_persisted_session(&pub_b, "p1", "collaborator", sess_a)
            .await;
        node_b
            .install_persisted_session(&pub_a, "p1", "collaborator", sess_b)
            .await;

        let res1 = node_a.call("peerpact_sync_now", &json!({})).await;
        assert!(mcp::is_ok(&res1), "{res1}");
        assert_eq!(res1["data"]["changed_files"], 1);
        assert_eq!(res1["data"]["frames_queued"], 1);

        // Second sync with no changes queues zero frames.
        let res2 = node_a.call("peerpact_sync_now", &json!({})).await;
        assert!(mcp::is_ok(&res2));
        assert_eq!(res2["data"]["changed_files"], 0);
        assert_eq!(res2["data"]["frames_queued"], 0);

        let frames = relay.drain_in("p1", &node_b.device_fp).unwrap();
        assert_eq!(frames.len(), 1);
        let sealed: SealedFrame = serde_json::from_slice(&frames[0].ciphertext).unwrap();
        node_b.handle_inbound_frame(&sealed).await.unwrap();
        assert_eq!(
            std::fs::read(ws_b.join("hello.txt")).unwrap(),
            b"sync-body-v1"
        );
    }

    #[tokio::test]
    async fn authorize_and_inbound_frame_enforce_kill_project_role_and_rate_limit() {
        use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};

        assert_eq!(PeerRole::parse("owner"), Ok(PeerRole::Owner));
        assert_eq!(PeerRole::parse("collaborator"), Ok(PeerRole::Collaborator));
        assert_eq!(PeerRole::parse("observer"), Ok(PeerRole::Observer));
        assert_eq!(PeerRole::parse("admin"), Err(ErrorCode::ConsentRequired));

        let ks = KillSwitch::new();
        let board = PeerFrame::Board {
            project_id: "p1".into(),
            channel: "general".into(),
            msg_id: "m1".into(),
            text: "hi".into(),
            seq: Some(1),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        };
        let hello = PeerFrame::Hello {
            project_id: "p1".into(),
            ephemeral_key: "11".repeat(32),
            signature: "aa".repeat(64),
        };
        assert_eq!(
            authorize(PeerRole::Observer, &hello, "p1", "p1", &ks),
            Ok(())
        );
        assert_eq!(
            authorize(PeerRole::Observer, &board, "p1", "p1", &ks),
            Err(ErrorCode::ConsentRequired)
        );
        assert_eq!(
            authorize(PeerRole::Collaborator, &board, "p2", "p1", &ks),
            Err(ErrorCode::NotPaired)
        );
        ks.engage();
        assert_eq!(
            authorize(PeerRole::Owner, &board, "p1", "p1", &ks),
            Err(ErrorCode::Killed)
        );

        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let store_a = Store::open(&dir_a.path().join("a.db")).await.unwrap();
        let store_b = Store::open(&dir_b.path().join("b.db")).await.unwrap();
        let id_a = Identity::generate();
        let id_b = Identity::generate();
        let pub_a = id_a.public();
        let pub_b = id_b.public();
        let fp_a = id_a.fingerprint();
        let fp_b = id_b.fingerprint();

        let init = InitiatorHandshake::start(&id_a, &fp_b);
        let resp = ResponderHandshake::answer(&id_b, &fp_a, init.public_key()).unwrap();
        let mut sess_a = init.finish(resp.public_key()).unwrap();
        let sess_b = resp.finish().unwrap();

        let node_b = Node::with_identity(
            store_b,
            Ports::default(),
            id_b,
            None,
            dir_b.path().join("blobs"),
        )
        .unwrap();
        let _keep_store_a = store_a;
        node_b
            .install_persisted_session(&pub_a, "p1", "observer", sess_b)
            .await;

        // 1. Kill switch rejects before decrypt/audit (without advancing receiver counter).
        let snap_before_kill = sess_a.snapshot();
        node_b.kill_switch.engage();
        let sealed_obs = seal_frame(&mut sess_a, &id_a, &fp_b, "p1", 1, 1000, &board).unwrap();
        assert_eq!(
            node_b.handle_inbound_frame(&sealed_obs).await.unwrap_err(),
            ErrorCode::Killed
        );
        assert!(node_b.store.audit_tail(10).await.unwrap().is_empty());

        // 2. Observer cannot post Board; audit records Denied.
        let mut sess_a = Session::from_snapshot(&snap_before_kill);
        node_b.kill_switch.release();
        let sealed_obs2 = seal_frame(&mut sess_a, &id_a, &fp_b, "p1", 1, 1001, &board).unwrap();
        assert_eq!(
            node_b.handle_inbound_frame(&sealed_obs2).await.unwrap_err(),
            ErrorCode::ConsentRequired
        );
        let audits = node_b.store.audit_tail(10).await.unwrap();
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].result, AuditResult::Denied.as_str());

        // 3. Collaborator mismatched project is rejected; 31st post is RateLimited.
        {
            let mut state = node_b.peer.state.lock().unwrap();
            state
                .sessions
                .get_mut(&pub_a.fingerprint.to_hex())
                .unwrap()
                .role = "collaborator".into();
        }
        let wrong_proj = PeerFrame::Board {
            project_id: "p-other".into(),
            channel: "general".into(),
            msg_id: "m-bad".into(),
            text: "bad".into(),
            seq: Some(1),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        };
        let sealed_bad_proj =
            seal_frame(&mut sess_a, &id_a, &fp_b, "p1", 2, 1002, &wrong_proj).unwrap();
        assert_eq!(
            node_b
                .handle_inbound_frame(&sealed_bad_proj)
                .await
                .unwrap_err(),
            ErrorCode::NotPaired
        );

        for i in 0..MSG_PER_MIN_PER_PEER {
            let msg = PeerFrame::Board {
                project_id: "p1".into(),
                channel: "general".into(),
                msg_id: format!("m-{i}"),
                text: "ok".into(),
                seq: Some(i64::from(i) + 1),
                mentions: Vec::new(),
                tags: Vec::new(),
                markers: Vec::new(),
                ref_seq: None,
                ref_msg_id: None,
                thread_id: None,
                wake_target: None,
                attachments: Vec::new(),
            };
            let s = seal_frame(
                &mut sess_a,
                &id_a,
                &fp_b,
                "p1",
                u64::from(i) + 3,
                1003 + i64::from(i),
                &msg,
            )
            .unwrap();
            node_b.handle_inbound_frame(&s).await.unwrap();
        }
        let msg_31 = PeerFrame::Board {
            project_id: "p1".into(),
            channel: "general".into(),
            msg_id: "m-31".into(),
            text: "too-many".into(),
            seq: Some(31),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        };
        let s31 = seal_frame(&mut sess_a, &id_a, &fp_b, "p1", 33, 2000, &msg_31).unwrap();
        assert_eq!(
            node_b.handle_inbound_frame(&s31).await.unwrap_err(),
            ErrorCode::RateLimited
        );
        let _ = pub_b;
    }

    #[tokio::test]
    async fn task_worker_transitions_require_the_existing_assignee() {
        for (tool, source, project_id) in [
            ("peerpact_task_accept", "proposed", None),
            ("peerpact_task_update", "accepted", Some("p1")),
            ("peerpact_task_submit", "active", None),
        ] {
            let node = node().await;
            let proposed = node
                .call(
                    "peerpact_task_propose",
                    &json!({"project_id": "p1", "title": "assigned work", "assigned_to": "other-fp"}),
                )
                .await;
            assert!(mcp::is_ok(&proposed), "{proposed}");
            let task_id = proposed["data"]["task_id"].as_str().unwrap();
            sqlx::query("UPDATE tasks SET state = ? WHERE task_id = ?")
                .bind(source)
                .bind(task_id)
                .execute(node.store.pool())
                .await
                .unwrap();
            let result = node
                .call(
                    tool,
                    &json!({"task_id": task_id, "project_id": project_id, "evidence": {"command": "cargo test --workspace", "output": "test result: ok. 1 passed; 0 failed"}}),
                )
                .await;
            assert_eq!(
                mcp::error_code(&result),
                Some(ErrorCode::ConsentRequired),
                "{tool}: {result}"
            );
            let row: (String, Option<String>) =
                sqlx::query_as("SELECT state, assignee_fp FROM tasks WHERE task_id = ?")
                    .bind(task_id)
                    .fetch_one(node.store.pool())
                    .await
                    .unwrap();
            assert_eq!(row, (source.to_owned(), Some("other-fp".to_owned())));
        }
    }

    #[tokio::test]
    async fn task_accept_allows_unassigned_and_self_assigned_work() {
        for assigned_to in [None, Some("aabbccdd")] {
            let node = node().await;
            let proposed = node
                .call(
                    "peerpact_task_propose",
                    &json!({"project_id": "p1", "title": "claimable work", "assigned_to": assigned_to}),
                )
                .await;
            assert!(mcp::is_ok(&proposed), "{proposed}");
            let task_id = proposed["data"]["task_id"].as_str().unwrap();
            let result = node
                .call("peerpact_task_accept", &json!({"task_id": task_id}))
                .await;
            assert!(mcp::is_ok(&result), "{result}");
        }
    }

    #[tokio::test]
    async fn task_decline_requires_assignee_or_original_author() {
        let node = node().await;
        let proposed = node
            .call(
                "peerpact_task_propose",
                &json!({"project_id": "p1", "title": "assigned work", "assigned_to": "other-fp"}),
            )
            .await;
        assert!(mcp::is_ok(&proposed), "{proposed}");
        let task_id = proposed["data"]["task_id"].as_str().unwrap();
        sqlx::query("UPDATE tasks SET author_fp = 'author-fp' WHERE task_id = ?")
            .bind(task_id)
            .execute(node.store.pool())
            .await
            .unwrap();
        let args = json!({"task_id": task_id, "reason": "cannot take this work"});
        let denied = node.call("peerpact_task_decline", &args).await;
        assert_eq!(mcp::error_code(&denied), Some(ErrorCode::ConsentRequired));
        sqlx::query("UPDATE tasks SET author_fp = ? WHERE task_id = ?")
            .bind(&node.device_fp)
            .bind(task_id)
            .execute(node.store.pool())
            .await
            .unwrap();
        let allowed = node.call("peerpact_task_decline", &args).await;
        assert!(mcp::is_ok(&allowed), "{allowed}");
    }

    #[tokio::test]
    async fn task_propose_and_verify_enforce_transitions_and_distinct_verifier() {
        let node = node().await;

        let bad_propose = node
            .call(
                "peerpact_task_propose",
                &json!({
                    "project_id": "p1",
                    "title": "bad",
                    "assigned_to": "peer-x",
                    "verifier_fp": "peer-x"
                }),
            )
            .await;
        assert_eq!(
            mcp::error_code(&bad_propose),
            Some(ErrorCode::ConsentRequired)
        );

        let proposed = node
            .call(
                "peerpact_task_propose",
                &json!({"project_id": "p1", "title": "work", "assigned_to": "peer-b"}),
            )
            .await;
        assert!(mcp::is_ok(&proposed));
        let task_id = proposed["data"]["task_id"].as_str().unwrap().to_owned();
        let verifier: Option<String> =
            sqlx::query_scalar("SELECT verifier_fp FROM tasks WHERE task_id = ?")
                .bind(&task_id)
                .fetch_one(node.store.pool())
                .await
                .unwrap();
        assert_eq!(verifier.as_deref(), Some(node.device_fp.as_str()));

        // Direct proposed -> verified is rejected.
        let skip = node
            .call("peerpact_task_verify", &json!({"task_id": task_id}))
            .await;
        assert_eq!(mcp::error_code(&skip), Some(ErrorCode::VersionUnsupported));

        // Self-accept + submit + self-verify is rejected.
        let p2 = node
            .call(
                "peerpact_task_propose",
                &json!({"project_id": "p1", "title": "self-work"}),
            )
            .await;
        assert!(mcp::is_ok(&p2), "{p2}");
        let t2 = p2["data"]["task_id"].as_str().unwrap().to_owned();
        assert!(mcp::is_ok(
            &node
                .call("peerpact_task_accept", &json!({"task_id": t2}))
                .await
        ));
        assert!(mcp::is_ok(
            &node
                .call(
                    "peerpact_task_submit",
                    &json!({"task_id": t2, "evidence": {"command": "cargo test --workspace", "output": "test result: ok. 1 passed; 0 failed"}})
                )
                .await
        ));
        let self_verify = node
            .call("peerpact_task_verify", &json!({"task_id": t2}))
            .await;
        assert_eq!(
            mcp::error_code(&self_verify),
            Some(ErrorCode::ConsentRequired)
        );
    }

    #[tokio::test]
    async fn rapid_task_propose_and_boost_request_generate_distinct_ids() {
        let node = node().await;
        let mut task_ids = HashSet::new();
        for i in 0..10 {
            let proposed = node
                .call(
                    "peerpact_task_propose",
                    &json!({"project_id": "p1", "title": format!("rapid task {i}")}),
                )
                .await;
            assert!(mcp::is_ok(&proposed), "{proposed}");
            let task_id = proposed["data"]["task_id"].as_str().unwrap().to_owned();
            assert!(
                task_ids.insert(task_id),
                "duplicate task ID at iteration {i}"
            );
        }
        assert_eq!(task_ids.len(), 10);

        let mut boost_ids = HashSet::new();
        for i in 0..10 {
            let requested = node
                .call(
                    "peerpact_boost_request",
                    &json!({"project_id": "p1", "question": format!("rapid question {i}")}),
                )
                .await;
            assert!(mcp::is_ok(&requested), "{requested}");
            let boost_id = requested["data"]["boost_id"].as_str().unwrap().to_owned();
            assert!(
                boost_ids.insert(boost_id),
                "duplicate boost ID at iteration {i}"
            );
        }
        assert_eq!(boost_ids.len(), 10);
    }

    #[tokio::test]
    async fn file_fetch_enforces_relative_policy_without_false_positive_on_target_root() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("target").join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let store = Store::open(&dir.path().join("replica.db")).await.unwrap();
        let node = Node::new(
            store,
            Ports::default(),
            "aabbccdd",
            Some(ws.clone()),
            dir.path().join("blobs"),
        )
        .unwrap();
        let hash = node.blobs.put(b"hello-ok").unwrap();

        let ok_res = node
            .call(
                "peerpact_file_fetch",
                &json!({"hash": hash, "rel_path": "src/main.rs"}),
            )
            .await;
        assert!(mcp::is_ok(&ok_res), "{ok_res}");
        assert_eq!(std::fs::read(ws.join("src/main.rs")).unwrap(), b"hello-ok");

        for blocked in [
            ".git/config",
            ".git./config",
            ".peerpact./identity.key",
            ".env",
        ] {
            let res = node
                .call(
                    "peerpact_file_fetch",
                    &json!({"hash": hash, "rel_path": blocked}),
                )
                .await;
            assert_eq!(
                mcp::error_code(&res),
                Some(ErrorCode::ConsentRequired),
                "expected ConsentRequired for {blocked}, got {res}"
            );
        }
    }

    #[tokio::test]
    async fn status_and_diagnostics_surface_dropped_events_and_store_busy_maps_to_rate_limited() {
        let node = node().await;
        for i in 0..(crate::events::EVENT_QUEUE_CAPACITY + 3) {
            node.events.push(Event {
                seq: i64::try_from(i + 1).unwrap(),
                project_id: "p1".into(),
                channel_id: "p1:general".into(),
                kind: "board.post".into(),
                author_fp: "peer-a".into(),
                author_name: "peer-a".into(),
                body: "x".into(),
                received_at: 1000,
                mentions: Vec::new(),
                tags: Vec::new(),
                ref_seq: None,
                thread_id: None,
                channel_subscribed: None,
            });
        }
        let st = node.call("peerpact_status", &json!({})).await;
        assert_eq!(st["data"]["dropped_events"], 3);
        let diag = node.call("peerpact_diagnostics", &json!({})).await;
        assert_eq!(diag["data"]["dropped_events"], 3);

        let busy_val = store_error(StoreError::Busy("database is locked".into()));
        assert_eq!(mcp::error_code(&busy_val), Some(ErrorCode::RateLimited));
        assert_eq!(busy_val["error"]["hint"], "database is busy; retry shortly");
    }

    #[tokio::test]
    async fn file_send_and_sync_now_reject_oversized_blobs_above_64kib() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let store = Store::open(&dir.path().join("replica.db")).await.unwrap();
        let node = Node::new(
            store,
            Ports::default(),
            "aabbccdd",
            Some(ws.clone()),
            dir.path().join("blobs"),
        )
        .unwrap();

        std::fs::write(ws.join("exact.bin"), vec![0x41u8; INLINE_BLOB_LIMIT]).unwrap();
        std::fs::write(ws.join("big.bin"), vec![0x42u8; INLINE_BLOB_LIMIT + 1]).unwrap();

        // Exact 64 KiB succeeds via file_send
        let ok_send = node
            .call("peerpact_file_send", &json!({"rel_path": "exact.bin"}))
            .await;
        assert!(mcp::is_ok(&ok_send), "{ok_send}");

        // 65_537 bytes fails with VersionUnsupported in file_send
        let bad_send = node
            .call("peerpact_file_send", &json!({"rel_path": "big.bin"}))
            .await;
        assert_eq!(
            mcp::error_code(&bad_send),
            Some(ErrorCode::VersionUnsupported)
        );
        assert!(bad_send["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("64 KiB"));

        // sync_now fails with VersionUnsupported and leaves sync.manifest.default untouched
        let bad_sync = node.call("peerpact_sync_now", &json!({})).await;
        assert_eq!(
            mcp::error_code(&bad_sync),
            Some(ErrorCode::VersionUnsupported)
        );
        assert!(node
            .store
            .get_local("sync.manifest.default")
            .await
            .unwrap()
            .is_none());

        // Removing big.bin lets sync_now succeed for exact.bin
        std::fs::remove_file(ws.join("big.bin")).unwrap();
        let ok_sync = node.call("peerpact_sync_now", &json!({})).await;
        assert!(mcp::is_ok(&ok_sync), "{ok_sync}");
        assert!(node
            .store
            .get_local("sync.manifest.default")
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn flush_outbox_caps_failing_peer_at_1hz_without_stalling_healthy_peer() {
        #[derive(Debug)]
        struct SelectiveSink {
            fail_peer: String,
            hits: Mutex<HashMap<String, usize>>,
        }
        #[async_trait::async_trait]
        impl FrameSink for SelectiveSink {
            async fn submit(
                &self,
                _project_id: &str,
                to: &str,
                _frame: &[u8],
            ) -> Result<(), ErrorCode> {
                if let Ok(mut guard) = self.hits.lock() {
                    *guard.entry(to.to_owned()).or_insert(0) += 1;
                }
                if to == self.fail_peer {
                    Err(ErrorCode::NotPaired)
                } else {
                    Ok(())
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("replica.db")).await.unwrap();
        let node = Node::new(
            store,
            Ports::default(),
            "aabbccdd",
            None,
            dir.path().join("blobs"),
        )
        .unwrap();

        let sink = Arc::new(SelectiveSink {
            fail_peer: "peer-a".to_owned(),
            hits: Mutex::new(HashMap::new()),
        });
        node.set_sink(Arc::clone(&sink) as Arc<dyn FrameSink>);

        node.store
            .enqueue_to("m-a1", "p1", Some("peer-a"), b"{}")
            .await
            .unwrap();
        node.store
            .enqueue_to("m-a2", "p1", Some("peer-a"), b"{}")
            .await
            .unwrap();
        node.store
            .enqueue_to("m-b1", "p1", Some("peer-b"), b"{}")
            .await
            .unwrap();

        // First flush: peer-a hits once and fails (skipping m-a2), peer-b delivers m-b1.
        assert_eq!(node.flush_outbox().await, 1);
        assert_eq!(sink.hits.lock().unwrap().get("peer-a").copied(), Some(1));
        assert_eq!(sink.hits.lock().unwrap().get("peer-b").copied(), Some(1));

        // Enqueue another frame for peer-b and flush within <200ms: peer-a must still be 1 hit, peer-b delivers immediately.
        node.store
            .enqueue_to("m-b2", "p1", Some("peer-b"), b"{}")
            .await
            .unwrap();
        assert_eq!(node.flush_outbox().await, 1);
        assert_eq!(sink.hits.lock().unwrap().get("peer-a").copied(), Some(1));
        assert_eq!(sink.hits.lock().unwrap().get("peer-b").copied(), Some(2));

        // Installing a new healthy sink clears cooldown & backoff immediately.
        let healthy = Arc::new(SelectiveSink {
            fail_peer: "none".to_owned(),
            hits: Mutex::new(HashMap::new()),
        });
        node.set_sink(Arc::clone(&healthy) as Arc<dyn FrameSink>);
        assert_eq!(node.flush_outbox().await, 2);
        assert_eq!(healthy.hits.lock().unwrap().get("peer-a").copied(), Some(2));
    }

    #[tokio::test]
    async fn pairing_state_persists_across_reopen_and_record_peer_preserves_display_name() {
        let dir_host = tempfile::tempdir().unwrap();
        let db_host = dir_host.path().join("host.db");
        let id_host = Identity::generate();
        let id_host_reopen = Identity::from_secret_bytes(
            &id_host.signing_secret_bytes(),
            &id_host.static_secret_bytes(),
        )
        .unwrap();

        let code = {
            let store = Store::open(&db_host).await.unwrap();
            let host = Node::with_identity(
                store,
                Ports::default(),
                id_host,
                None,
                dir_host.path().join("blobs"),
            )
            .unwrap();
            let created = host
                .call(
                    "peerpact_pair_create",
                    &json!({"project_id": "proj-persisted", "role": "collaborator"}),
                )
                .await;
            assert!(mcp::is_ok(&created), "{created}");
            created["data"]["code"].as_str().unwrap().to_owned()
        };

        // Reopen host in a new Node instance and complete pairing using persisted session.
        let store2 = Store::open(&db_host).await.unwrap();
        let host2 = Node::with_identity(
            store2,
            Ports::default(),
            id_host_reopen,
            None,
            dir_host.path().join("blobs"),
        )
        .unwrap();
        host2.restore_persisted_pairing_state().await.unwrap();

        let dir_joiner = tempfile::tempdir().unwrap();
        let store_j = Store::open(&dir_joiner.path().join("joiner.db"))
            .await
            .unwrap();
        let joiner = Node::new(
            store_j,
            Ports::default(),
            "",
            None,
            dir_joiner.path().join("blobs"),
        )
        .unwrap();
        joiner
            .store
            .set_local("alias", "Joiner-Alice")
            .await
            .unwrap();

        let j1 = joiner
            .call(
                "peerpact_pair_join",
                &json!({"code": code, "project_id": "proj-persisted"}),
            )
            .await;
        assert!(mcp::is_ok(&j1), "{j1}");
        let req: PairingRequest = serde_json::from_value(j1["data"]["request"].clone()).unwrap();
        assert_eq!(req.display_name.as_deref(), Some("Joiner-Alice"));

        let resp = host2.host_pair_answer(&req).await.unwrap();
        let resp_json = serde_json::to_string(&resp).unwrap();
        let j2 = joiner
            .call(
                "peerpact_pair_join",
                &json!({"code": code, "project_id": "proj-persisted", "response": resp_json}),
            )
            .await;
        assert!(mcp::is_ok(&j2), "{j2}");
        let proof: PairingProof = serde_json::from_value(j2["data"]["proof"].clone()).unwrap();
        let outcome = host2.host_pair_complete(&proof).await.unwrap();
        assert_eq!(outcome.role, "collaborator");

        // record_peer persisted Joiner-Alice, and a subsequent update without display_name must not clobber it back to hex.
        host2
            .record_peer(
                "proj-persisted",
                &joiner.public_identity(),
                "pinned",
                "collaborator",
                None,
                None,
            )
            .await;
        let stored_name: String = sqlx::query_scalar(
            "SELECT display_name FROM peers WHERE project_id = 'proj-persisted' AND fingerprint = ?",
        )
        .bind(&joiner.device_fp)
        .fetch_one(host2.store.pool())
        .await
        .unwrap();
        assert_eq!(stored_name, "Joiner-Alice");
    }

    #[tokio::test]
    async fn telemetry_report_queues_outbound_telemetry_frame_for_paired_peers() {
        use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};
        use peerpact_relay::Relay;

        let relay = Relay::new();
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let store_a = Store::open(&dir_a.path().join("a.db")).await.unwrap();
        let store_b = Store::open(&dir_b.path().join("b.db")).await.unwrap();
        let id_a = Identity::generate();
        let id_b = Identity::generate();
        let pub_a = id_a.public();
        let pub_b = id_b.public();
        let fp_a = id_a.fingerprint();
        let fp_b = id_b.fingerprint();

        let init = InitiatorHandshake::start(&id_a, &fp_b);
        let resp = ResponderHandshake::answer(&id_b, &fp_a, init.public_key()).unwrap();
        let sess_a = init.finish(resp.public_key()).unwrap();
        let sess_b = resp.finish().unwrap();

        let node_a = Node::with_identity(
            store_a,
            Ports::default(),
            id_a,
            None,
            dir_a.path().join("blobs"),
        )
        .unwrap();
        let node_b = Node::with_identity(
            store_b,
            Ports::default(),
            id_b,
            None,
            dir_b.path().join("blobs"),
        )
        .unwrap();

        node_a
            .install_persisted_session(&pub_b, "p-tel", "collaborator", sess_a)
            .await;
        node_b
            .install_persisted_session(&pub_a, "p-tel", "collaborator", sess_b)
            .await;

        // Without sink, frame queues into outbox and returns sent=1.
        let offline_res = node_b
            .call(
                "peerpact_telemetry_report",
                &json!({
                    "project_id": "p-tel",
                    "kind": "quota_exhausted",
                    "severity": "warn",
                    "detail": {"reason": "rate_limit"}
                }),
            )
            .await;
        assert!(mcp::is_ok(&offline_res), "{offline_res}");
        assert_eq!(offline_res["data"]["queued"], true);
        assert_eq!(offline_res["data"]["sent"], 1);
        assert_eq!(node_b.store.pending_count().await.unwrap(), 1);

        // Installing relay sink delivers the queued PeerFrame::Telemetry to node_a.
        relay.register_in("p-tel", &node_a.device_fp).unwrap();
        node_b.set_sink(Arc::new(crate::peer::InProcessRelaySink::new(
            relay.clone(),
            node_b.device_fp.clone(),
        )));
        assert_eq!(node_b.flush_outbox().await, 1);

        let frames = relay.drain_in("p-tel", &node_a.device_fp).unwrap();
        assert_eq!(frames.len(), 1);
        let sealed: SealedFrame = serde_json::from_slice(&frames[0].ciphertext).unwrap();
        let outcome = node_a.handle_inbound_frame(&sealed).await.unwrap();
        assert_eq!(outcome.written, 1);
    }

    #[tokio::test]
    async fn channel_subscription_state_uses_v2_disambiguation() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("node.db")).await.unwrap();
        let node = Node::new(
            store,
            Ports::default(),
            "aabbccdd",
            None,
            dir.path().join("blobs"),
        )
        .unwrap();

        assert!(mcp::is_ok(
            &node
                .call(
                    "peerpact_channel_join",
                    &json!({"project_id": "acme", "channel": "v2.ops", "action": "subscribe"}),
                )
                .await
        ));
        assert!(mcp::is_ok(
            &node
                .call(
                    "peerpact_channel_join",
                    &json!({"project_id": "acme.v2", "channel": "ops", "action": "subscribe"}),
                )
                .await
        ));
        assert!(mcp::is_ok(
            &node
                .call(
                    "peerpact_channel_join",
                    &json!({"project_id": "acme", "channel": "v2.ops", "action": "unsubscribe"}),
                )
                .await
        ));

        assert_eq!(
            node.channel_subscription_state("acme", "v2.ops")
                .await
                .as_deref(),
            Some("unsubscribed")
        );
        assert_eq!(
            node.channel_subscription_state("acme.v2", "ops")
                .await
                .as_deref(),
            Some("subscribed")
        );
    }

    #[tokio::test]
    async fn single_sided_channel_join_does_not_leak_state_or_mute_colliding_project() {
        // Ordering A: colliding project creates channel via board_post BEFORE single-sided channel_join.
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("node.db")).await.unwrap();
        let node = Node::new(
            store,
            Ports::default(),
            "aabbccdd",
            None,
            dir.path().join("blobs"),
        )
        .unwrap();

        assert!(mcp::is_ok(
            &node
                .call(
                    "peerpact_board_post",
                    &json!({"project_id": "acme.v2", "channel": "ops", "text": "seed ops"}),
                )
                .await
        ));
        assert!(mcp::is_ok(
            &node
                .call(
                    "peerpact_channel_join",
                    &json!({"project_id": "acme", "channel": "v2.ops", "action": "subscribe"}),
                )
                .await
        ));
        assert_eq!(
            node.channel_subscription_state("acme.v2", "ops").await,
            None,
            "single-sided channel_join on acme:v2.ops must not leak subscribed to acme.v2:ops"
        );

        let applied_sub = sync::apply(
            &node,
            "11223344",
            &PeerFrame::Board {
                project_id: "acme.v2".to_owned(),
                channel: "ops".to_owned(),
                msg_id: "m-ops-sub".to_owned(),
                text: "ping @#ops".to_owned(),
                seq: Some(1),
                mentions: vec![],
                tags: vec![],
                markers: vec![],
                ref_seq: None,
                ref_msg_id: None,
                thread_id: None,
                wake_target: None,
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
        assert_eq!(applied_sub.event.unwrap().channel_subscribed, None);
        let inbox_mentions = node
            .call(
                "peerpact_inbox",
                &json!({"project_id": "acme.v2", "mentions_only": true}),
            )
            .await;
        assert_eq!(inbox_mentions["data"]["count"], 0);

        // Now acme mutes v2.ops: acme.v2:ops must NOT be muted.
        assert!(mcp::is_ok(
            &node
                .call(
                    "peerpact_channel_join",
                    &json!({"project_id": "acme", "channel": "v2.ops", "action": "mute"}),
                )
                .await
        ));
        assert_eq!(
            node.channel_subscription_state("acme.v2", "ops").await,
            None
        );
        sync::apply(
            &node,
            "11223344",
            &PeerFrame::Board {
                project_id: "acme.v2".to_owned(),
                channel: "ops".to_owned(),
                msg_id: "m-ops-unmuted".to_owned(),
                text: "still visible @all".to_owned(),
                seq: Some(2),
                mentions: vec![],
                tags: vec![],
                markers: vec![],
                ref_seq: None,
                ref_msg_id: None,
                thread_id: None,
                wake_target: None,
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
        let inbox_all = node
            .call("peerpact_inbox", &json!({"project_id": "acme.v2"}))
            .await;
        assert_eq!(inbox_all["data"]["count"], 2);

        // Ordering B: acme joins/mutes v2.ops BEFORE acme.v2 exists at all.
        let dir_b = tempfile::tempdir().unwrap();
        let store_b = Store::open(&dir_b.path().join("node_b.db")).await.unwrap();
        let node_b = Node::new(
            store_b,
            Ports::default(),
            "bbccddee",
            None,
            dir_b.path().join("blobs"),
        )
        .unwrap();
        assert!(mcp::is_ok(
            &node_b
                .call(
                    "peerpact_channel_join",
                    &json!({"project_id": "acme", "channel": "v2.ops", "action": "mute"}),
                )
                .await
        ));
        assert!(mcp::is_ok(
            &node_b
                .call(
                    "peerpact_board_post",
                    &json!({"project_id": "acme.v2", "channel": "ops", "text": "hello"}),
                )
                .await
        ));
        assert_eq!(
            node_b.channel_subscription_state("acme.v2", "ops").await,
            None
        );
        sync::apply(
            &node_b,
            "11223344",
            &PeerFrame::Board {
                project_id: "acme.v2".to_owned(),
                channel: "ops".to_owned(),
                msg_id: "m-b-unmuted".to_owned(),
                text: "not muted".to_owned(),
                seq: Some(1),
                mentions: vec![],
                tags: vec![],
                markers: vec![],
                ref_seq: None,
                ref_msg_id: None,
                thread_id: None,
                wake_target: None,
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
        let inbox_b = node_b
            .call("peerpact_inbox", &json!({"project_id": "acme.v2"}))
            .await;
        assert_eq!(inbox_b["data"]["count"], 1);
    }

    #[tokio::test]
    async fn channel_join_does_not_clobber_preexisting_legacy_colliding_row() {
        for seed_channel in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(&dir.path().join("node.db")).await.unwrap();
            let node = Node::new(
                store,
                Ports::default(),
                "aabbccdd",
                None,
                dir.path().join("blobs"),
            )
            .unwrap();

            node.store
                .upsert_project("acme.v2", "acme.v2", None)
                .await
                .unwrap();
            if seed_channel {
                node.store
                    .ensure_channel("acme.v2:ops", "acme.v2", "ops")
                    .await
                    .unwrap();
            }
            node.store
                .set_local("channel_sub.acme.v2.ops", "subscribed")
                .await
                .unwrap();

            assert!(mcp::is_ok(
                &node
                    .call(
                        "peerpact_channel_join",
                        &json!({"project_id": "acme", "channel": "v2.ops", "action": "subscribe"}),
                    )
                    .await
            ));
            assert!(mcp::is_ok(
                &node
                    .call(
                        "peerpact_channel_join",
                        &json!({"project_id": "acme", "channel": "v2.ops", "action": "unsubscribe"}),
                    )
                    .await
            ));

            assert_eq!(
                node.channel_subscription_state("acme.v2", "ops")
                    .await
                    .as_deref(),
                Some("subscribed"),
                "seed_channel={seed_channel}: pre-existing legacy owner must stay subscribed"
            );
            assert_eq!(
                node.channel_subscription_state("acme", "v2.ops")
                    .await
                    .as_deref(),
                Some("unsubscribed")
            );
            assert_eq!(
                node.store
                    .get_local("channel_sub.acme.v2.ops")
                    .await
                    .unwrap()
                    .as_deref(),
                Some("subscribed")
            );
        }
    }

    #[tokio::test]
    async fn legacy_only_channel_sub_does_not_leak_across_dotted_projects() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("node.db")).await.unwrap();
        let node = Node::new(
            store,
            Ports::default(),
            "aabbccdd",
            None,
            dir.path().join("blobs"),
        )
        .unwrap();

        node.store
            .upsert_project("acme.v2", "acme.v2", None)
            .await
            .unwrap();
        node.store
            .set_local("channel_sub.acme.v2.ops", "muted")
            .await
            .unwrap();

        assert_eq!(
            node.channel_subscription_state("acme", "v2.ops").await,
            None
        );
        assert_eq!(
            node.channel_subscription_state("acme.v2", "ops")
                .await
                .as_deref(),
            Some("muted")
        );
    }

    #[tokio::test]
    async fn channel_join_colliding_dotted_project_does_not_leak_legacy_subscription_state() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("node.db")).await.unwrap();
        let node = Node::new(
            store,
            Ports::default(),
            "aabbccdd",
            None,
            dir.path().join("blobs"),
        )
        .unwrap();

        assert!(mcp::is_ok(
            &node
                .call(
                    "peerpact_channel_join",
                    &json!({"project_id": "acme", "channel": "v2.ops", "action": "subscribe"}),
                )
                .await
        ));
        assert!(mcp::is_ok(
            &node
                .call(
                    "peerpact_channel_join",
                    &json!({"project_id": "acme", "channel": "v2.ops", "action": "mute"}),
                )
                .await
        ));
        assert!(mcp::is_ok(
            &node
                .call(
                    "peerpact_board_post",
                    &json!({"project_id": "acme.v2", "channel": "ops", "text": "hello"}),
                )
                .await
        ));
        assert_eq!(
            node.channel_subscription_state("acme.v2", "ops").await,
            None
        );
        assert_eq!(
            node.channel_subscription_state("acme", "v2.ops")
                .await
                .as_deref(),
            Some("muted")
        );

        // Re-joining ("acme", "v2.ops") purges stale colliding legacy channel_sub.acme.v2.ops.
        assert!(mcp::is_ok(
            &node
                .call(
                    "peerpact_channel_join",
                    &json!({"project_id": "acme", "channel": "v2.ops", "action": "subscribe"}),
                )
                .await
        ));
        assert_eq!(
            node.store
                .get_local("channel_sub.acme.v2.ops")
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            node.channel_subscription_state("acme.v2", "ops").await,
            None
        );
        assert_eq!(
            node.channel_subscription_state("acme", "v2.ops")
                .await
                .as_deref(),
            Some("subscribed")
        );

        // ensure_project_and_channel also resolves legacy owner using known_projects when
        // projects has "acme.v2" before a channels row for "acme.v2:ops" exists.
        let dir2 = tempfile::tempdir().unwrap();
        let store2 = Store::open(&dir2.path().join("node2.db")).await.unwrap();
        let node2 = Node::new(
            store2,
            Ports::default(),
            "bbccddee",
            None,
            dir2.path().join("blobs"),
        )
        .unwrap();
        node2
            .store
            .upsert_project("acme.v2", "acme.v2", None)
            .await
            .unwrap();
        node2
            .store
            .set_local("channel_sub.acme.v2.ops", "subscribed")
            .await
            .unwrap();
        node2
            .ensure_project_and_channel("acme", "v2.ops")
            .await
            .unwrap();
        assert_eq!(
            node2.channel_subscription_state("acme", "v2.ops").await,
            None
        );
        assert_eq!(
            node2
                .channel_subscription_state("acme.v2", "ops")
                .await
                .as_deref(),
            Some("subscribed")
        );

        // Scenario Y: projects has "acme.v2", channels already has ("acme", "v2.ops"), and
        // legacy channel_sub.acme.v2.ops = "muted" exists; "acme.v2" later calls
        // ensure_project_and_channel("acme.v2", "ops") and must NOT lose its legacy subscription.
        let dir3 = tempfile::tempdir().unwrap();
        let store3 = Store::open(&dir3.path().join("node3.db")).await.unwrap();
        let node3 = Node::new(
            store3,
            Ports::default(),
            "ccddeeff",
            None,
            dir3.path().join("blobs"),
        )
        .unwrap();
        node3
            .store
            .upsert_project("acme.v2", "acme.v2", None)
            .await
            .unwrap();
        node3
            .store
            .upsert_project("acme", "acme", None)
            .await
            .unwrap();
        node3
            .store
            .ensure_channel("acme:v2.ops", "acme", "v2.ops")
            .await
            .unwrap();
        node3
            .store
            .set_local("channel_sub.acme.v2.ops", "muted")
            .await
            .unwrap();
        assert_eq!(
            node3.channel_subscription_state("acme", "v2.ops").await,
            None
        );
        node3
            .ensure_project_and_channel("acme.v2", "ops")
            .await
            .unwrap();
        assert_eq!(
            node3.channel_subscription_state("acme", "v2.ops").await,
            None
        );
        assert_eq!(
            node3
                .channel_subscription_state("acme.v2", "ops")
                .await
                .as_deref(),
            Some("muted")
        );
    }

    #[tokio::test]
    async fn unconfirmed_speculative_candidate_exhaustion_rolls_back_without_committing_salt_metadata(
    ) {
        #[derive(Debug)]
        struct RejectAllHashMismatchSink;
        #[async_trait::async_trait]
        impl FrameSink for RejectAllHashMismatchSink {
            async fn submit(
                &self,
                _project_id: &str,
                _to: &str,
                _frame: &[u8],
            ) -> Result<(), ErrorCode> {
                Err(ErrorCode::HashMismatch)
            }
        }

        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let id_a = Identity::generate();
        let id_a_clone =
            Identity::from_secret_bytes(&id_a.signing_secret_bytes(), &id_a.static_secret_bytes())
                .unwrap();
        let id_b = Identity::generate();
        let id_b_clone =
            Identity::from_secret_bytes(&id_b.signing_secret_bytes(), &id_b.static_secret_bytes())
                .unwrap();
        let node_a = Arc::new(
            Node::with_identity(
                Store::open(&dir_a.path().join("a.db")).await.unwrap(),
                Ports::default(),
                id_a,
                None,
                dir_a.path().join("blobs"),
            )
            .unwrap(),
        );
        let node_b = Arc::new(
            Node::with_identity(
                Store::open(&dir_b.path().join("b.db")).await.unwrap(),
                Ports::default(),
                id_b,
                None,
                dir_b.path().join("blobs"),
            )
            .unwrap(),
        );

        let proj = "p-rollback";
        let ca1 = manual_auth::export_peer_auth(
            &node_a,
            &id_a_clone,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let _ca2 = manual_auth::export_peer_auth(
            &node_a,
            &id_a_clone,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let cb1 = manual_auth::export_peer_auth(
            &node_b,
            &id_b_clone,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        manual_auth::import_peer_auth(
            &node_b,
            &id_b_clone,
            AuthImportOptions {
                content: Some(ca1.content),
                role: Some("collaborator".to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        manual_auth::import_peer_auth(
            &node_a,
            &id_a_clone,
            AuthImportOptions {
                content: Some(cb1.content),
                role: Some("collaborator".to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let before_eff = node_a
            .store
            .get_local(&format!("auth_effective_salt.{proj}.{}", node_b.device_fp))
            .await
            .unwrap();
        let before_own = node_a
            .store
            .get_local(&format!("auth_peer_own_salt.{proj}.{}", node_b.device_fp))
            .await
            .unwrap();
        let before_salts = node_a
            .store
            .get_local(&format!("auth_export_salts.{proj}"))
            .await
            .unwrap();
        let before_snap = node_a
            .peer
            .state
            .lock()
            .unwrap()
            .find_session(&node_b.device_fp)
            .unwrap()
            .session
            .as_ref()
            .unwrap()
            .snapshot();

        node_a.set_sink(Arc::new(RejectAllHashMismatchSink));
        node_a
            .initiate_hello_rekey(proj, &node_b.device_fp)
            .await
            .unwrap();

        // Both ca1 and ca2 failed with HashMismatch -> rolled back cleanly to S(ca1, cb1),
        // without committing ca2 metadata.
        assert_eq!(
            node_a
                .store
                .get_local(&format!("auth_effective_salt.{proj}.{}", node_b.device_fp))
                .await
                .unwrap(),
            before_eff
        );
        assert_eq!(
            node_a
                .store
                .get_local(&format!("auth_peer_own_salt.{proj}.{}", node_b.device_fp))
                .await
                .unwrap(),
            before_own
        );
        assert_eq!(
            node_a
                .store
                .get_local(&format!("auth_export_salts.{proj}"))
                .await
                .unwrap(),
            before_salts
        );
        {
            let st = node_a.peer.state.lock().unwrap();
            let s = st.find_session(&node_b.device_fp).unwrap();
            assert!(s.unconfirmed_candidate_spec.is_none());
            assert!(s.probe_rollback.is_none());
            assert!(s.candidate_sessions.is_empty());
            let snap = s.session.as_ref().unwrap().snapshot();
            assert_eq!(
                snap.initiator_to_responder,
                before_snap.initiator_to_responder
            );
            assert_eq!(
                snap.responder_to_initiator,
                before_snap.responder_to_initiator
            );
            assert!(snap.send_counter > 0);
        }

        // Now deliver via InProcessRelaySink to B (which holds S(ca1, cb1)): must succeed!
        let relay = peerpact_relay::Relay::new();
        relay.register_in(proj, &node_a.device_fp).unwrap();
        relay.register_in(proj, &node_b.device_fp).unwrap();
        node_a.set_sink(Arc::new(crate::peer::InProcessRelaySink::new(
            relay.clone(),
            node_a.device_fp.clone(),
        )));
        node_b.set_sink(Arc::new(crate::peer::InProcessRelaySink::new(
            relay.clone(),
            node_b.device_fp.clone(),
        )));
        node_a.clear_peer_backoff(&node_b.device_fp).await;
        node_a.flush_outbox().await;
        let b_in = relay.drain_in(proj, &node_b.device_fp).unwrap();
        if let Some(max_seq) = b_in.iter().map(|f| f.delivery_seq).max() {
            relay.ack_in(proj, &node_b.device_fp, max_seq).unwrap();
        }
        for f in b_in {
            let s: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
            node_b.handle_inbound_frame(&s).await.unwrap();
        }
        node_b.flush_outbox().await;
        let a_in = relay.drain_in(proj, &node_a.device_fp).unwrap();
        if let Some(max_seq) = a_in.iter().map(|f| f.delivery_seq).max() {
            relay.ack_in(proj, &node_a.device_fp, max_seq).unwrap();
        }
        for f in a_in {
            let s: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
            node_a.handle_inbound_frame(&s).await.unwrap();
        }
        assert_eq!(node_a.store.pending_count().await.unwrap(), 0);
        assert!(mcp::is_ok(
            &node_a
                .call(
                    "peerpact_board_post",
                    &json!({"project_id": proj, "text": "post-rollback-ok"}),
                )
                .await
        ));
        let post = relay.drain_in(proj, &node_b.device_fp).unwrap();
        if let Some(max_seq) = post.iter().map(|f| f.delivery_seq).max() {
            relay.ack_in(proj, &node_b.device_fp, max_seq).unwrap();
        }
        let s: SealedFrame = serde_json::from_slice(&post[0].ciphertext).unwrap();
        let out = node_b.handle_inbound_frame(&s).await.unwrap();
        assert_eq!(out.event.unwrap().body, "post-rollback-ok");
    }

    #[tokio::test]
    async fn stale_outbox_failure_does_not_clobber_post_epoch_recovery_state() {
        let dir = tempfile::tempdir().unwrap();
        let id_a = Identity::generate();
        let id_b = Identity::generate();
        let init = InitiatorHandshake::start(&id_a, &id_b.fingerprint());
        let resp =
            ResponderHandshake::answer(&id_b, &id_a.fingerprint(), init.public_key()).unwrap();
        let sess_a = init.finish(resp.public_key()).unwrap();
        let node = Node::with_identity(
            Store::open(&dir.path().join("a.db")).await.unwrap(),
            Ports::default(),
            id_a,
            None,
            dir.path().join("blobs"),
        )
        .unwrap();
        let pub_b = id_b.public();
        let fp_b = pub_b.fingerprint.to_hex();
        node.install_persisted_session(&pub_b, "p1", "collaborator", sess_a)
            .await;
        let epoch_0 = node.peer_session_epoch(&fp_b);
        node.store
            .enqueue_to("m-stale", "p1", Some(&fp_b), b"{}")
            .await
            .unwrap();

        // Advance epoch and clear backoff (simulating inbound recovery racing with an in-flight failure).
        let fresh_snap = node
            .peer
            .state
            .lock()
            .unwrap()
            .find_session(&fp_b)
            .unwrap()
            .session
            .as_ref()
            .unwrap()
            .snapshot();
        node.rotate_session_with_fallback(
            &pub_b,
            "p1",
            "collaborator",
            Session::from_snapshot(&fresh_snap),
            peerpact_store::now_ms(),
        )
        .await
        .unwrap();
        node.clear_peer_backoff(&fp_b).await;

        // Stale failure carrying epoch_0 MUST be ignored completely.
        node.record_outbox_failure_for_row(
            "p1",
            &fp_b,
            &fp_b.to_ascii_lowercase(),
            "m-stale",
            ErrorCode::NotPaired,
            Some(epoch_0),
        )
        .await;
        assert!(!node.is_peer_delivery_offline(&fp_b));
        assert!(node.peer.outbox_retry_until_ms.lock().unwrap().is_empty());
        assert!(node.peer.outbox_last_error.lock().unwrap().is_empty());
        let attempts: i64 =
            sqlx::query_scalar("SELECT attempts FROM outbox WHERE msg_id = 'm-stale'")
                .fetch_one(node.store.pool())
                .await
                .unwrap();
        assert_eq!(attempts, 0);
    }

    #[tokio::test]
    async fn promote_phase2_zero_rows_leaves_in_memory_session_intact() {
        let dir = tempfile::tempdir().unwrap();
        let id_a = Identity::generate();
        let id_a_clone =
            Identity::from_secret_bytes(&id_a.signing_secret_bytes(), &id_a.static_secret_bytes())
                .unwrap();
        let id_b = Identity::generate();
        let node_a = Node::with_identity(
            Store::open(&dir.path().join("a.db")).await.unwrap(),
            Ports::default(),
            id_a,
            None,
            dir.path().join("blobs"),
        )
        .unwrap();
        let pub_b = id_b.public();
        let fp_b = pub_b.fingerprint.to_hex();
        let s1 = Session::establish_salted_static(&id_a_clone, &pub_b, &[1u8; 16]).unwrap();
        let s2 = Session::establish_salted_static(&id_a_clone, &pub_b, &[2u8; 16]).unwrap();
        node_a
            .install_persisted_session(&pub_b, "p-z", "collaborator", s1)
            .await;
        node_a
            .set_peer_candidates(
                &fp_b,
                vec![CandidateSession {
                    session: s2,
                    spec: PersistedCandidateSpec {
                        project_id: "p-z".to_owned(),
                        peer_salt_hex: hex::encode([3u8; 16]),
                        own_salt_hex: Some(hex::encode([2u8; 16])),
                        role: "collaborator".to_owned(),
                        unconfirm_prior_own_salt: None,
                        retain_primary_on_promote: false,
                        send_counter: 0,
                    },
                }],
            )
            .await;
        let epoch_before = node_a.peer_session_epoch(&fp_b);
        let outcome = node_a
            .promote_next_candidate_for_hello("p-z", &fp_b, "already-acked-msg-id", epoch_before)
            .await
            .unwrap();
        assert_eq!(outcome, CandidatePromoteOutcome::AlreadyResolved);
        assert_eq!(node_a.peer_session_epoch(&fp_b), epoch_before);
        let st = node_a.peer.state.lock().unwrap();
        let s = st.find_session(&fp_b).unwrap();
        assert_eq!(s.candidate_sessions.len(), 1);
        assert!(s.unconfirmed_candidate_spec.is_none());
    }

    #[tokio::test]
    async fn promote_non_hello_epoch_shift_between_phase2_and_phase3_keeps_and_restores_row() {
        let dir = tempfile::tempdir().unwrap();
        let id_a = Identity::generate();
        let id_a_clone =
            Identity::from_secret_bytes(&id_a.signing_secret_bytes(), &id_a.static_secret_bytes())
                .unwrap();
        let id_b = Identity::generate();
        let node_a = Arc::new(
            Node::with_identity(
                Store::open(&dir.path().join("a.db")).await.unwrap(),
                Ports::default(),
                id_a,
                None,
                dir.path().join("blobs"),
            )
            .unwrap(),
        );
        let pub_b = id_b.public();
        let fp_b = pub_b.fingerprint.to_hex();
        let s1 = Session::establish_salted_static(&id_a_clone, &pub_b, &[1u8; 16]).unwrap();
        let s2 = Session::establish_salted_static(&id_a_clone, &pub_b, &[2u8; 16]).unwrap();
        node_a
            .install_persisted_session(&pub_b, "p-race", "collaborator", s1)
            .await;
        // Queue a non-Hello row sealed under the primary session s1 (no sink: stays pending).
        assert!(mcp::is_ok(
            &node_a
                .call(
                    "peerpact_board_post",
                    &json!({"project_id": "p-race", "text": "survives-epoch-shift"}),
                )
                .await
        ));
        let (msg_id, original_blob): (String, Vec<u8>) =
            sqlx::query_as("SELECT msg_id, frame_blob FROM outbox WHERE acked_at IS NULL LIMIT 1")
                .fetch_one(node_a.store.pool())
                .await
                .unwrap();
        node_a
            .set_peer_candidates(
                &fp_b,
                vec![CandidateSession {
                    session: s2,
                    spec: PersistedCandidateSpec {
                        project_id: "p-race".to_owned(),
                        peer_salt_hex: hex::encode([3u8; 16]),
                        own_salt_hex: Some(hex::encode([2u8; 16])),
                        role: "collaborator".to_owned(),
                        unconfirm_prior_own_salt: None,
                        retain_primary_on_promote: false,
                        send_counter: 0,
                    },
                }],
            )
            .await;
        let epoch_before = node_a.peer_session_epoch(&fp_b);

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (proceed_tx, proceed_rx) = tokio::sync::oneshot::channel::<()>();
        *node_a.peer.test_promote_phase2_barrier.lock().unwrap() = Some((entered_tx, proceed_rx));

        let promoter = {
            let node = Arc::clone(&node_a);
            let fp = fp_b.clone();
            let mid = msg_id.clone();
            tokio::spawn(async move {
                node.promote_next_candidate_for_hello("p-race", &fp, &mid, epoch_before)
                    .await
            })
        };
        // Phase 2 has now rewritten the row under the uncommitted candidate key.
        entered_rx.await.unwrap();
        let speculative_blob: Vec<u8> =
            sqlx::query_scalar("SELECT frame_blob FROM outbox WHERE msg_id = ?")
                .bind(&msg_id)
                .fetch_one(node_a.store.pool())
                .await
                .unwrap();
        assert_ne!(
            speculative_blob, original_blob,
            "phase 2 must have written the speculative ciphertext"
        );
        // A concurrent inbound frame shifts the session epoch (as handle_inbound_frame does).
        {
            let mut st = node_a.peer.state.lock().unwrap();
            let s = st.find_session_mut(&fp_b).unwrap();
            s.session_epoch = s.session_epoch.saturating_add(1);
            s.candidate_sessions.clear();
        }
        proceed_tx.send(()).unwrap();
        let outcome = promoter.await.unwrap().unwrap();
        assert_eq!(outcome, CandidatePromoteOutcome::AlreadyResolved);

        // The unacked user frame is neither deleted nor left under the uncommitted key.
        assert_eq!(node_a.store.pending_count().await.unwrap(), 1);
        let restored: Vec<u8> = sqlx::query_scalar(
            "SELECT frame_blob FROM outbox WHERE msg_id = ? AND acked_at IS NULL",
        )
        .bind(&msg_id)
        .fetch_one(node_a.store.pool())
        .await
        .unwrap();
        assert_eq!(restored, original_blob);
        // The key that sealed the row is retained for re-sealing under the new session.
        let st = node_a.peer.state.lock().unwrap();
        let s = st.find_session(&fp_b).unwrap();
        assert!(!s.pending_outbox_reseal_snapshots.is_empty());
    }

    #[tokio::test]
    async fn spake2_re_pair_reseals_pre_existing_offline_outbox_rows() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let id_a = Identity::generate();
        let id_b = Identity::generate();
        let pub_a = id_a.public();
        let pub_b = id_b.public();

        let i_old = InitiatorHandshake::start(&id_a, &pub_b.fingerprint);
        let r_old =
            ResponderHandshake::answer(&id_b, &pub_a.fingerprint, i_old.public_key()).unwrap();
        let s_old_a = i_old.finish(r_old.public_key()).unwrap();
        let s_old_b = r_old.finish().unwrap();

        let i_new = InitiatorHandshake::start(&id_a, &pub_b.fingerprint);
        let r_new =
            ResponderHandshake::answer(&id_b, &pub_a.fingerprint, i_new.public_key()).unwrap();
        let s_new_a = i_new.finish(r_new.public_key()).unwrap();
        let s_new_b = r_new.finish().unwrap();

        let node_a = Node::with_identity(
            Store::open(&dir_a.path().join("a.db")).await.unwrap(),
            Ports::default(),
            id_a,
            None,
            dir_a.path().join("blobs"),
        )
        .unwrap();
        let node_b = Node::with_identity(
            Store::open(&dir_b.path().join("b.db")).await.unwrap(),
            Ports::default(),
            id_b,
            None,
            dir_b.path().join("blobs"),
        )
        .unwrap();

        node_a
            .install_persisted_session(&pub_b, "p-spake", "collaborator", s_old_a)
            .await;
        node_b
            .install_persisted_session(&pub_a, "p-spake", "collaborator", s_old_b)
            .await;

        // Queue m_offline under S_old while offline.
        assert!(mcp::is_ok(
            &node_a
                .call(
                    "peerpact_board_post",
                    &json!({"project_id": "p-spake", "text": "offline-spake2"}),
                )
                .await
        ));
        assert_eq!(node_a.store.pending_count().await.unwrap(), 1);

        // Simulate SPAKE2 re-pair replacing session on both nodes.
        node_a
            .install_persisted_session(&pub_b, "p-spake", "collaborator", s_new_a)
            .await;
        node_b
            .install_persisted_session(&pub_a, "p-spake", "collaborator", s_new_b)
            .await;

        let relay = peerpact_relay::Relay::new();
        relay.register_in("p-spake", &node_b.device_fp).unwrap();
        node_a.set_sink(Arc::new(crate::peer::InProcessRelaySink::new(
            relay.clone(),
            node_a.device_fp.clone(),
        )));

        node_a.flush_outbox().await;
        assert_eq!(node_a.store.pending_count().await.unwrap(), 0);
        let frames = relay.drain_in("p-spake", &node_b.device_fp).unwrap();
        assert_eq!(frames.len(), 1);
        let sealed: SealedFrame = serde_json::from_slice(&frames[0].ciphertext).unwrap();
        let out = node_b.handle_inbound_frame(&sealed).await.unwrap();
        assert_eq!(out.event.unwrap().body, "offline-spake2");
    }

    #[tokio::test]
    async fn non_hello_candidate_fallback_accept_pair_false_converges_and_rolls_back() {
        #[derive(Debug)]
        struct DirectVerifySink {
            target: Arc<Node>,
        }
        #[async_trait::async_trait]
        impl FrameSink for DirectVerifySink {
            async fn submit(
                &self,
                _project_id: &str,
                _to: &str,
                frame: &[u8],
            ) -> Result<(), ErrorCode> {
                let sealed: SealedFrame =
                    serde_json::from_slice(frame).map_err(|_| ErrorCode::HashMismatch)?;
                self.target.handle_inbound_frame(&sealed).await.map(|_| ())
            }
        }

        // Subtest A: accept_pair: false, A has ca1 + ca2, B only has ca2 -> non-Hello board_post promotes ca2 and confirms!
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let id_a = Identity::generate();
        let id_a_clone =
            Identity::from_secret_bytes(&id_a.signing_secret_bytes(), &id_a.static_secret_bytes())
                .unwrap();
        let id_b = Identity::generate();
        let id_b_clone =
            Identity::from_secret_bytes(&id_b.signing_secret_bytes(), &id_b.static_secret_bytes())
                .unwrap();
        let node_a = Arc::new(
            Node::with_identity(
                Store::open(&dir_a.path().join("a.db")).await.unwrap(),
                Ports::default(),
                id_a,
                None,
                dir_a.path().join("blobs"),
            )
            .unwrap(),
        );
        let node_b = Arc::new(
            Node::with_identity(
                Store::open(&dir_b.path().join("b.db")).await.unwrap(),
                Ports::default(),
                id_b,
                None,
                dir_b.path().join("blobs"),
            )
            .unwrap(),
        );
        let proj = "p-nonhello";
        let _ca1 = manual_auth::export_peer_auth(
            &node_a,
            &id_a_clone,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let ca2 = manual_auth::export_peer_auth(
            &node_a,
            &id_a_clone,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let cb1 = manual_auth::export_peer_auth(
            &node_b,
            &id_b_clone,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        manual_auth::import_peer_auth(
            &node_b,
            &id_b_clone,
            AuthImportOptions {
                content: Some(ca2.content),
                role: Some("collaborator".to_owned()),
                accept_pair: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        manual_auth::import_peer_auth(
            &node_a,
            &id_a_clone,
            AuthImportOptions {
                content: Some(cb1.content),
                role: Some("collaborator".to_owned()),
                accept_pair: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        node_a.set_sink(Arc::new(DirectVerifySink {
            target: Arc::clone(&node_b),
        }));
        assert!(mcp::is_ok(
            &node_a
                .call(
                    "peerpact_board_post",
                    &json!({"project_id": proj, "text": "non-hello-cand-ok"}),
                )
                .await
        ));
        assert_eq!(node_a.store.pending_count().await.unwrap(), 0);
        assert!(node_b
            .events
            .pending(0)
            .iter()
            .any(|e| e.body == "non-hello-cand-ok"));
        assert_eq!(
            node_a
                .store
                .get_local(&format!("auth_peer_own_salt.{proj}.{}", node_b.device_fp))
                .await
                .unwrap()
                .as_deref(),
            Some(ca2.card.auth_epoch_salt.as_str())
        );

        assert!(mcp::is_ok(
            &node_a
                .call(
                    "peerpact_board_post",
                    &json!({"project_id": proj, "text": "non-hello-cand-2"}),
                )
                .await
        ));
        assert_eq!(node_a.store.pending_count().await.unwrap(), 0);
        assert!(node_b
            .events
            .pending(0)
            .iter()
            .any(|e| e.body == "non-hello-cand-2"));

        // Subtest B: when all candidates fail HashMismatch on non-Hello post, A rolls back to primary without committing ca2.
        #[derive(Debug)]
        struct AlwaysMismatchSink;
        #[async_trait::async_trait]
        impl FrameSink for AlwaysMismatchSink {
            async fn submit(
                &self,
                _project_id: &str,
                _to: &str,
                _frame: &[u8],
            ) -> Result<(), ErrorCode> {
                Err(ErrorCode::HashMismatch)
            }
        }
        let dir_c = tempfile::tempdir().unwrap();
        let dir_d = tempfile::tempdir().unwrap();
        let id_c = Identity::generate();
        let id_c_clone =
            Identity::from_secret_bytes(&id_c.signing_secret_bytes(), &id_c.static_secret_bytes())
                .unwrap();
        let id_d = Identity::generate();
        let id_d_clone =
            Identity::from_secret_bytes(&id_d.signing_secret_bytes(), &id_d.static_secret_bytes())
                .unwrap();
        let node_c = Node::with_identity(
            Store::open(&dir_c.path().join("c.db")).await.unwrap(),
            Ports::default(),
            id_c,
            None,
            dir_c.path().join("blobs"),
        )
        .unwrap();
        let node_d = Node::with_identity(
            Store::open(&dir_d.path().join("d.db")).await.unwrap(),
            Ports::default(),
            id_d,
            None,
            dir_d.path().join("blobs"),
        )
        .unwrap();
        let proj_rb = "p-nh-rb";
        let cc1 = manual_auth::export_peer_auth(
            &node_c,
            &id_c_clone,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj_rb.to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let _cc2 = manual_auth::export_peer_auth(
            &node_c,
            &id_c_clone,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj_rb.to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let cd1 = manual_auth::export_peer_auth(
            &node_d,
            &id_d_clone,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj_rb.to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        manual_auth::import_peer_auth(
            &node_c,
            &id_c_clone,
            AuthImportOptions {
                content: Some(cd1.content),
                role: Some("collaborator".to_owned()),
                accept_pair: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        node_c.set_sink(Arc::new(AlwaysMismatchSink));
        assert!(mcp::is_ok(
            &node_c
                .call(
                    "peerpact_board_post",
                    &json!({"project_id": proj_rb, "text": "nh-rb"}),
                )
                .await
        ));
        assert_eq!(
            node_c
                .store
                .get_local(&format!(
                    "auth_peer_own_salt.{proj_rb}.{}",
                    node_d.device_fp
                ))
                .await
                .unwrap()
                .as_deref(),
            Some(cc1.card.auth_epoch_salt.as_str())
        );
        let st_c = node_c.peer.state.lock().unwrap();
        let sess_c = st_c.find_session(&node_d.device_fp).unwrap();
        assert!(sess_c.unconfirmed_candidate_spec.is_none());
        assert!(sess_c.probe_rollback.is_none());
    }

    #[tokio::test]
    async fn flush_outbox_once_fair_window_across_peers() {
        struct FairSink {
            hits: Mutex<HashMap<String, usize>>,
        }
        impl std::fmt::Debug for FairSink {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("FairSink").finish_non_exhaustive()
            }
        }
        #[async_trait::async_trait]
        impl FrameSink for FairSink {
            async fn submit(
                &self,
                _project_id: &str,
                to: &str,
                _frame: &[u8],
            ) -> Result<(), ErrorCode> {
                if let Ok(mut guard) = self.hits.lock() {
                    *guard.entry(to.to_owned()).or_insert(0) += 1;
                }
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("replica.db")).await.unwrap();
        let node = Node::new(
            store,
            Ports::default(),
            "aabbccdd",
            None,
            dir.path().join("blobs"),
        )
        .unwrap();

        let sink = Arc::new(FairSink {
            hits: Mutex::new(HashMap::new()),
        });
        node.set_sink(Arc::clone(&sink) as Arc<dyn FrameSink>);

        // 550 stale rows for a dead peer + 5 rows for a live peer.
        // Old global `ORDER BY rowid ASC LIMIT 512`: all 512 slots go to the dead peer
        // (lower rowids) and the live peer is starved forever. Per-peer fair window:
        // each peer gets <= 64 rows, so the live peer's rows are always included.
        for i in 0..550u32 {
            node.store
                .enqueue_to(&format!("dead-{i}"), "p1", Some("dead-peer"), b"{}")
                .await
                .unwrap();
        }
        for i in 0..5u32 {
            node.store
                .enqueue_to(&format!("live-{i}"), "p1", Some("live-peer"), b"{}")
                .await
                .unwrap();
        }

        let _report = node.flush_outbox_once().await;
        let hits = sink.hits.lock().unwrap().clone();

        // Live peer must not be starved by the dead peer's head-of-line blocking.
        assert!(
            hits.get("live-peer").copied().unwrap_or(0) > 0,
            "live peer starved by dead peer head-of-line blocking: {hits:?}"
        );
        // Per-peer cap: dead peer delivers at most 64 rows in one pass.
        assert!(
            hits.get("dead-peer").copied().unwrap_or(0) <= 64,
            "dead peer exceeded per-peer fair window: {hits:?}"
        );
    }

    #[tokio::test]
    async fn update_peer_route_absent_null_value_distinct() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("replica.db")).await.unwrap();
        let node = Node::new(
            store,
            Ports::default(),
            "aabbccdd",
            None,
            dir.path().join("blobs"),
        )
        .unwrap();
        node.store.upsert_project("p", "p", None).await.unwrap();
        // Establish an installed session for peer 11223344.
        let peer_fp = "11223344";
        node.store
            .set_local(&format!("peer_relay.{peer_fp}"), "http://old.example")
            .await
            .unwrap();
        node.register_peer_relay(peer_fp, "http://old.example");

        // Malformed fp rejected.
        let res = node.update_peer_route("not-hex", None, None).await;
        assert_eq!(res.unwrap_err(), ErrorCode::NotPaired);

        // Valid fp but not paired -> PeerRevoked.
        let res = node.update_peer_route(peer_fp, None, None).await;
        assert_eq!(res.unwrap_err(), ErrorCode::PeerRevoked);
    }

    #[tokio::test]
    async fn board_delivery_evidence_distinguishes_relay_acceptance_from_recipient_persistence() {
        let (sender, receiver, _dir, _dir2) = paired_probe_nodes().await;
        let relay = peerpact_relay::Relay::new();
        relay.register_in("p", &sender.device_fp).unwrap();
        relay.register_in("p", &receiver.device_fp).unwrap();
        sender.set_sink(Arc::new(crate::peer::InProcessRelaySink::new(
            relay.clone(),
            sender.device_fp.clone(),
        )));
        let result = sender
            .call(
                "peerpact_board_post",
                &json!({
                    "project_id": "p", "channel": "general", "text": "delivery-marker",
                }),
            )
            .await;
        assert!(mcp::is_ok(&result));
        let data = &result["data"];
        assert_eq!(data["local_persisted"], true);
        assert_eq!(data["remote_delivery_verified"], false);
        let msg_id = data["msg_id"].as_str().unwrap();
        let recent = data["recent_delivery_evidence"].as_array().unwrap();
        assert!(recent
            .iter()
            .any(|ev| ev["ref_id"] == msg_id && ev["delivery_evidence"] == "relay_accepted"));
        assert!(!recent
            .iter()
            .any(|ev| ev["delivery_evidence"] == "recipient_persisted_local"));
        assert!(!serde_json::to_string(recent)
            .unwrap()
            .contains("delivery-marker"));
        let pending = relay.drain_in("p", &receiver.device_fp).unwrap();
        let board: Vec<_> = pending
            .into_iter()
            .filter_map(|frame| {
                let sealed: SealedFrame = serde_json::from_slice(&frame.ciphertext).ok()?;
                (sealed.header.kind == peerpact_proto::FrameKind::Board).then_some(sealed)
            })
            .collect();
        assert_eq!(board.len(), 1);
        let before: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE msg_id = ? AND project_id = ?")
                .bind(msg_id)
                .bind("p")
                .fetch_one(receiver.store.pool())
                .await
                .unwrap();
        assert_eq!(before, 0);
        let outcome = receiver.handle_inbound_frame(&board[0]).await.unwrap();
        assert_eq!(outcome.written, 1);
        let after: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE msg_id = ? AND project_id = ?")
                .bind(msg_id)
                .bind("p")
                .fetch_one(receiver.store.pool())
                .await
                .unwrap();
        assert_eq!(after, 1);
        assert!(receiver
            .recent_flow_events(Some("p"))
            .iter()
            .any(|event| event.ref_id.as_deref() == Some(msg_id)
                && event.delivery_evidence == Some(DeliveryEvidence::RecipientPersistedLocal)));
        assert!(!sender.recent_flow_events(Some("p")).iter().any(
            |event| event.delivery_evidence == Some(DeliveryEvidence::RecipientPersistedLocal)
        ));
        // Fresh sealed transport attempt carrying the same Board message id
        // is a duplicate/no-op, not a second persistence observation.
        let duplicate = PeerFrame::Board {
            project_id: "p".to_owned(),
            channel: "general".to_owned(),
            msg_id: msg_id.to_owned(),
            text: "delivery-marker".to_owned(),
            seq: Some(1),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        };
        let sealed = sender
            .seal_for("p", &receiver.device_fp, &duplicate)
            .unwrap()
            .unwrap();
        let outcome = receiver.handle_inbound_frame(&sealed).await.unwrap();
        assert_eq!(outcome.written, 0);
        assert_eq!(
            receiver
                .recent_flow_events(Some("p"))
                .iter()
                .rev()
                .find(|event| event.ref_id.as_deref() == Some(msg_id))
                .unwrap()
                .delivery_evidence,
            Some(DeliveryEvidence::RecipientAcceptedNoWrite)
        );
    }

    #[tokio::test]
    async fn connection_report_scoped_to_project() {
        let (node, other, _dir, _dir2) = paired_probe_nodes().await;
        node.store
            .enqueue_to("pending", "p", Some(&other.device_fp), b"frame")
            .await
            .unwrap();
        let all = node.connection_report(None).await;
        assert_eq!(all["outbox_pending"], 1);
        assert_eq!(all["peers_online"], 1);
        let own = node.connection_report(Some("p")).await;
        assert_eq!(own["outbox_pending"], 1);
        assert_eq!(own["peers_online"], 1);
        let list = node.peer_list(&json!({"project_id":"default"})).await;
        assert_eq!(list["data"]["peers_online"], 0);
        let report = node.connection_report(Some("default")).await;
        assert_eq!(report["outbox_pending"], 0);
        assert_eq!(report["project_id"], "default");
        assert!(report["transport_state"].is_string());
        assert_eq!(report["peers_online"], 0);
        assert!(report["peers"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn announce_tunnel_url_returns_zero_when_empty() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("replica.db")).await.unwrap();
        let node = Node::new(
            store,
            Ports::default(),
            "aabbccdd",
            None,
            dir.path().join("blobs"),
        )
        .unwrap();
        assert_eq!(node.announce_tunnel_url("").await, 0);
    }

    #[tokio::test]
    async fn unregister_peer_relay_clears_cache() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("replica.db")).await.unwrap();
        let node = Node::new(
            store,
            Ports::default(),
            "aabbccdd",
            None,
            dir.path().join("blobs"),
        )
        .unwrap();
        let peer_fp = "11223344";
        node.store
            .set_local(&format!("peer_relay.{peer_fp}"), "http://relay.example")
            .await
            .unwrap();
        node.register_peer_relay(peer_fp, "http://relay.example");
        assert!(node.peer_relay_url_cached(peer_fp).is_some());
        node.unregister_peer_relay(peer_fp);
        assert!(node.peer_relay_url_cached(peer_fp).is_none());
    }

    #[tokio::test]
    async fn update_peer_route_validates_atomically_clears_direct_and_allows_local_manual_relay() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("replica.db")).await.unwrap();
        let id_local = Identity::generate();
        let id_peer = Identity::generate();
        let peer_pub = id_peer.public();
        let peer_fp = id_peer.fingerprint().to_hex();
        let init = InitiatorHandshake::start(&id_local, &id_peer.fingerprint());
        let resp = ResponderHandshake::answer(&id_peer, &id_local.fingerprint(), init.public_key())
            .unwrap();
        let sess_local = init.finish(resp.public_key()).unwrap();
        let node = Node::with_identity(
            store,
            Ports::default(),
            id_local,
            None,
            dir.path().join("blobs"),
        )
        .unwrap();
        node.install_persisted_session(&peer_pub, "proj-a", "collaborator", sess_local)
            .await;

        // Manual route allows local http(s) relay and valid direct host:port.
        let ok = node
            .update_peer_route(
                &peer_fp,
                Some(Some("127.0.0.1:9999")),
                Some(Some("http://127.0.0.1:8789")),
            )
            .await
            .unwrap();
        assert_eq!(ok["updated"], true);
        assert_eq!(ok["endpoint_configured"], true);
        assert_eq!(ok["relay_configured"], true);
        assert!(node.direct_sink().has_endpoint(&peer_fp));
        assert_eq!(
            node.peer_relay_url_cached(&peer_fp).as_deref(),
            Some("http://127.0.0.1:8789")
        );

        // Atomic validation: invalid relay_url must NOT overwrite existing endpoint.
        let err = node
            .update_peer_route(
                &peer_fp,
                Some(Some("127.0.0.1:9998")),
                Some(Some("ftp://bad.example")),
            )
            .await
            .unwrap_err();
        assert_eq!(err, ErrorCode::ConsentRequired);
        assert_eq!(
            node.store
                .get_local(&format!("peer_endpoint.{peer_fp}"))
                .await
                .unwrap()
                .as_deref(),
            Some("127.0.0.1:9999")
        );

        // Clearing direct endpoint removes BOTH SQLite row and DirectTcpSink entry.
        let cleared = node
            .update_peer_route(&peer_fp, Some(None), None)
            .await
            .unwrap();
        assert_eq!(cleared["endpoint_configured"], false);
        assert_eq!(cleared["relay_configured"], true);
        assert!(!node.direct_sink().has_endpoint(&peer_fp));
        assert!(node
            .store
            .get_local(&format!("peer_endpoint.{peer_fp}"))
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn reconnect_peer_enforces_project_pinning_and_timeout_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("replica.db")).await.unwrap();
        let id_local = Identity::generate();
        let id_peer = Identity::generate();
        let peer_pub = id_peer.public();
        let peer_fp = id_peer.fingerprint().to_hex();
        let init = InitiatorHandshake::start(&id_local, &id_peer.fingerprint());
        let resp = ResponderHandshake::answer(&id_peer, &id_local.fingerprint(), init.public_key())
            .unwrap();
        let sess_local = init.finish(resp.public_key()).unwrap();
        let node = Node::with_identity(
            store,
            Ports::default(),
            id_local,
            None,
            dir.path().join("blobs"),
        )
        .unwrap();
        node.install_persisted_session(&peer_pub, "proj-a", "collaborator", sess_local)
            .await;

        assert_eq!(
            node.reconnect_peer(&peer_fp, None, 0).await.unwrap_err(),
            ErrorCode::ConsentRequired
        );
        assert_eq!(
            node.reconnect_peer(&peer_fp, None, 60_001)
                .await
                .unwrap_err(),
            ErrorCode::ConsentRequired
        );
        // Arbitrary unpinned project is rejected.
        assert_eq!(
            node.reconnect_peer(&peer_fp, Some("other-proj"), 50)
                .await
                .unwrap_err(),
            ErrorCode::NotPaired
        );
        // Absent project_id resolves to the peer's established session project.
        let res = node.reconnect_peer(&peer_fp, None, 50).await.unwrap();
        assert_eq!(res["project_id"], "proj-a");
        assert_eq!(res["probe"]["project_id"], "proj-a");
    }

    #[tokio::test]
    async fn announce_tunnel_url_signs_relay_url_voucher_per_project() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("replica.db")).await.unwrap();
        let id_local = Identity::generate();
        let id_peer = Identity::generate();
        let peer_pub = id_peer.public();
        let local_pub = id_local.public();
        let init = InitiatorHandshake::start(&id_local, &id_peer.fingerprint());
        let resp = ResponderHandshake::answer(&id_peer, &id_local.fingerprint(), init.public_key())
            .unwrap();
        let sess_local = init.finish(resp.public_key()).unwrap();
        let mut sess_peer = resp.finish().unwrap();
        let node = Node::with_identity(
            store,
            Ports::default(),
            id_local,
            None,
            dir.path().join("blobs"),
        )
        .unwrap();
        node.install_persisted_session(&peer_pub, "proj-a", "collaborator", sess_local)
            .await;

        // Private / non-HTTPS URLs are never announced.
        assert_eq!(node.announce_tunnel_url("http://127.0.0.1:8789").await, 0);
        assert_eq!(node.announce_tunnel_url("https://192.168.1.5").await, 0);

        // Public HTTPS URL queues a signed self-voucher carrying relay_url (not endpoint).
        let queued = node
            .announce_tunnel_url("https://amber-tiger-42.trycloudflare.com")
            .await;
        assert_eq!(queued, 1);

        let frame_blob: Vec<u8> = sqlx::query_scalar(
            "SELECT frame_blob FROM outbox WHERE project_id = 'proj-a' ORDER BY rowid DESC LIMIT 1",
        )
        .fetch_one(node.store.pool())
        .await
        .unwrap();
        let sealed: SealedFrame = serde_json::from_slice(&frame_blob).unwrap();
        let opened = open_frame(
            &mut sess_peer,
            SessionState::Established,
            &local_pub,
            &id_peer.fingerprint(),
            &sealed,
        )
        .unwrap();
        let PeerFrame::NodeProfile {
            project_id,
            mesh_vouchers,
            ..
        } = opened.body
        else {
            panic!("expected PeerFrame::NodeProfile");
        };
        assert_eq!(project_id, "proj-a");
        assert_eq!(mesh_vouchers.len(), 1);
        let voucher = &mesh_vouchers[0];
        assert!(voucher.verify(peerpact_store::now_ms()).is_ok());
        assert_eq!(voucher.claims.project_id, "proj-a");
        assert_eq!(voucher.claims.endpoint, None);
        assert_eq!(
            voucher.claims.relay_url.as_deref(),
            Some("https://amber-tiger-42.trycloudflare.com")
        );
    }

    #[tokio::test]
    async fn explicit_policy_fences_transport_and_route_display() {
        use crate::project_transport_policy::{DeploymentMode, ProjectTransportPolicy};

        let server = ProjectTransportPolicy::new(
            "proj-srv",
            1,
            DeploymentMode::ServerOnly {
                server_base: "http://127.0.0.1:48900".into(),
            },
        )
        .unwrap();
        assert_eq!(
            Node::fence_display_path(
                &server,
                "proj-srv",
                "direct_tcp",
                Some("http://127.0.0.1:48900"),
                true
            ),
            ("relay_ws_http", "shared_relay")
        );
        assert_eq!(
            Node::fence_display_path(
                &server,
                "proj-srv",
                "direct_tcp",
                Some("http://127.0.0.1:48901"),
                true
            ),
            ("offline_outbox", "offline_outbox")
        );
        assert_eq!(
            Node::fence_display_path(
                &server,
                "proj-srv",
                "direct_tcp",
                Some("http://127.0.0.1:48900"),
                false
            ),
            ("offline_outbox", "offline_outbox")
        );

        let p2p = ProjectTransportPolicy::new("proj-p2p", 1, DeploymentMode::P2pOnly).unwrap();
        assert_eq!(
            Node::fence_display_path(
                &p2p,
                "proj-p2p",
                "relay_ws_http",
                Some("http://127.0.0.1:48900"),
                true
            ),
            ("offline_outbox", "offline_outbox")
        );
        assert_eq!(
            Node::fence_display_path(&p2p, "proj-p2p", "direct_tcp", None, false),
            ("direct_tcp", "direct_tcp")
        );

        let hybrid = ProjectTransportPolicy::new(
            "proj-hyb",
            1,
            DeploymentMode::Hybrid {
                server_base: "http://127.0.0.1:48900".into(),
            },
        )
        .unwrap();
        assert_eq!(
            Node::fence_display_path(
                &hybrid,
                "proj-hyb",
                "relay_ws_http",
                Some("http://127.0.0.1:48901"),
                true
            ),
            ("offline_outbox", "offline_outbox")
        );
        assert_eq!(
            Node::fence_display_path(
                &hybrid,
                "proj-hyb",
                "relay_ws_http",
                Some("http://127.0.0.1:48900"),
                true
            ),
            ("relay_ws_http", "shared_relay")
        );

        // Verify load_runtime fails closed for policy display when stored record is corrupt.
        let store = Store::open_in_memory().await.unwrap();
        store
            .upsert_project("proj-bad", "proj-bad", None)
            .await
            .unwrap();
        store
            .set_local(
                &format!("project.transport-policy.v1.{}", hex::encode("proj-bad")),
                "{corrupt",
            )
            .await
            .unwrap();
        let node = Node::with_identity(
            store,
            Ports::default(),
            Identity::generate(),
            None,
            tempfile::tempdir().unwrap().path().join("blobs"),
        )
        .unwrap();
        assert_eq!(
            node.policy_fenced_transport_and_route("proj-bad", "deadbeef")
                .await,
            ("offline_outbox", "offline_outbox")
        );
    }

    #[tokio::test]
    async fn deck_graph_and_report_surface_policy_and_backoff_outage() {
        use crate::project_transport_policy::{replace_after_local_confirmation, DeploymentMode};
        let (node, other, _dir, _dir2) = paired_probe_nodes().await;
        replace_after_local_confirmation(
            &node.store,
            "p",
            None,
            DeploymentMode::ServerOnly {
                server_base: "http://127.0.0.1:49920".into(),
            },
        )
        .await
        .unwrap();
        node.set_transport_state(TransportState::from_kind(TransportKind::RelayWsHttp));
        node.record_relay_telemetry("p", "shared_relay", None, "backoff", 0, 0, 2);

        let report = node.connection_report(Some("p")).await;
        assert_eq!(report["transport_state"], "offline_outbox");
        assert_eq!(report["transport_policy"]["mode"], "server_only");
        assert_eq!(report["transport_policy"]["revision"], 1);
        assert_eq!(
            report["transport_policy"]["approved_relays"],
            serde_json::json!(["http://127.0.0.1:49920"])
        );
        assert_eq!(report["peers"][0]["route"], "offline_outbox");
        assert_eq!(report["peers"][0]["transport_path"], "offline_outbox");
        assert_eq!(report["peers"][0]["transport_mode"], "server_only");
        assert_eq!(report["peers"][0]["policy_revision"], 1);

        let deck = crate::graph::load_deck_and_graph(&node, Some("p"), None, 50).await;
        assert_eq!(deck.transport_state, "offline_outbox");
        assert_eq!(deck.transport_policy["mode"], "server_only");
        assert_eq!(deck.transport_policy["revision"], 1);
        assert_eq!(deck.peers[0]["transport_path"], "offline_outbox");
        assert_eq!(deck.peers[0]["transport_mode"], "server_only");
        let transport_edge = deck
            .graph
            .edges
            .iter()
            .find(|e| e.kind == "transport" && e.to == other.device_fp)
            .expect("transport edge");
        assert_eq!(transport_edge.label, "offline_outbox");
        assert_eq!(
            transport_edge.transport_path.as_deref(),
            Some("offline_outbox")
        );

        // When relay telemetry recovers to `wss`, node-level transport_state returns to
        // `relay_ws_http`; peer-level route/path stay `offline_outbox` (never `direct_tcp`)
        // here because `paired_probe_nodes()` does not set `PEERPACT_RELAY_URL`/
        // `PEERPACT_RELAY_TOKEN` matching `server_base` (`explicit_policy_fences_transport_and_route_display`
        // covers the approved URL+token -> `("relay_ws_http", "shared_relay")` case).
        node.record_relay_telemetry("p", "shared_relay", None, "wss", 1, 0, 2);
        let live_report = node.connection_report(Some("p")).await;
        assert_eq!(live_report["transport_state"], "relay_ws_http");
        assert_eq!(live_report["peers"][0]["transport_path"], "offline_outbox");
        assert_eq!(live_report["peers"][0]["route"], "offline_outbox");
        let live_deck = crate::graph::load_deck_and_graph(&node, Some("p"), None, 50).await;
        assert_eq!(live_deck.transport_state, "relay_ws_http");
        assert_eq!(live_deck.peers[0]["transport_path"], "offline_outbox");
        let live_edge = live_deck
            .graph
            .edges
            .iter()
            .find(|e| e.kind == "transport" && e.to == other.device_fp)
            .expect("live transport edge");
        assert_eq!(live_edge.label, "offline_outbox");
        assert_eq!(live_edge.transport_path.as_deref(), Some("offline_outbox"));

        // Legacy (`Ok(None)`) relay backoff downgrades both transport_path and route together.
        let legacy_store = Store::open_in_memory().await.unwrap();
        let legacy_node = Node::with_identity(
            legacy_store,
            Ports::default(),
            Identity::generate(),
            None,
            tempfile::tempdir().unwrap().path().join("blobs"),
        )
        .unwrap();
        legacy_node.set_transport_state(TransportState::from_kind(TransportKind::RelayWsHttp));
        legacy_node.record_relay_telemetry("legacy", "shared_relay", None, "backoff", 0, 0, 1);
        assert_eq!(
            legacy_node
                .policy_fenced_transport_and_route("legacy", "deadbeef")
                .await,
            ("offline_outbox", "offline_outbox")
        );
    }

    fn receipt_test_board(project_id: &str, msg_id: &str, text: &str, seq: i64) -> PeerFrame {
        PeerFrame::Board {
            project_id: project_id.to_owned(),
            channel: "general".to_owned(),
            msg_id: msg_id.to_owned(),
            text: text.to_owned(),
            seq: Some(seq),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            attachments: Vec::new(),
            wake_target: None,
        }
    }

    // The project-scoped durable roster is authoritative; these fixtures
    // deliberately leave the cached transport session role stale.
    async fn set_receipt_fixture_role(node: &Node, peer: &str, role: &str) {
        let changed =
            sqlx::query("UPDATE peers SET role = ? WHERE project_id = 'p' AND fingerprint = ?")
                .bind(role)
                .bind(peer)
                .execute(node.store.pool())
                .await
                .unwrap();
        assert_eq!(changed.rows_affected(), 1);
    }

    #[tokio::test]
    async fn inbound_receipt_warm_and_cold_restart_retransmit_ack_once() {
        let (node_a, node_b, _dir_a, dir_b) = paired_probe_nodes().await;
        let sealed = node_a
            .seal_for(
                "p",
                &node_b.device_fp,
                &receipt_test_board("p", "m-warm", "hello once", 1),
            )
            .unwrap()
            .unwrap();
        let first = node_b.handle_inbound_frame(&sealed).await.unwrap();
        assert_eq!(first.written, 1);
        assert!(first.event.is_some());
        let counter_after_commit = node_b
            .live_peer_session_status(&node_a.device_fp)
            .unwrap()
            .recv_counter;
        assert_eq!(counter_after_commit, sealed.counter + 1);

        // Warm lost-ACK retransmission: zero writes, zero extra events, counter unchanged.
        let retry = node_b.handle_inbound_frame(&sealed).await.unwrap();
        assert_eq!(retry.written, 0);
        assert!(retry.event.is_none());
        assert_eq!(
            node_b
                .live_peer_session_status(&node_a.device_fp)
                .unwrap()
                .recv_counter,
            counter_after_commit
        );
        let msg_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM messages WHERE project_id = 'p' AND msg_id = 'm-warm'",
        )
        .fetch_one(node_b.store.pool())
        .await
        .unwrap();
        assert_eq!(msg_count, 1);
        assert_eq!(node_b.events.len(), 1);

        // Next fresh frame still opens cleanly.
        let next = node_a
            .seal_for(
                "p",
                &node_b.device_fp,
                &receipt_test_board("p", "m-next", "hello next", 2),
            )
            .unwrap()
            .unwrap();
        let next_out = node_b.handle_inbound_frame(&next).await.unwrap();
        assert_eq!(next_out.written, 1);
        assert!(next_out.event.is_some());
        assert_eq!(node_b.events.len(), 2);

        // Cold restart: reopen Node B from SQLite replica; retransmit ACKs with 0 events.
        let id_b_sign = node_b.signing_secret_bytes();
        let id_b_static = node_b.identity.static_secret_bytes();
        drop(node_b);
        let reopened_id = Identity::from_secret_bytes(&id_b_sign, &id_b_static).unwrap();
        let reopened_store = Store::open(&dir_b.path().join("b.db")).await.unwrap();
        let reopened = Node::with_identity(
            reopened_store,
            Ports::default(),
            reopened_id,
            None,
            dir_b.path().join("blobs"),
        )
        .unwrap();
        reopened.restore_persisted_sessions().await.unwrap();

        let cold_retry = reopened.handle_inbound_frame(&sealed).await.unwrap();
        assert_eq!(cold_retry.written, 0);
        assert!(cold_retry.event.is_none());
        let cold_msg_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM messages WHERE project_id = 'p' AND msg_id = 'm-warm'",
        )
        .fetch_one(reopened.store.pool())
        .await
        .unwrap();
        assert_eq!(cold_msg_count, 1);
        assert_eq!(reopened.events.len(), 0);
    }

    #[tokio::test]
    async fn inbound_receipt_rejects_uncommitted_tampered_revoked_downgraded_repinned_rotated_and_deleted(
    ) {
        let (node_a, node_b, _dir_a, _dir_b) = paired_probe_nodes().await;
        let sealed = node_a
            .seal_for(
                "p",
                &node_b.device_fp,
                &receipt_test_board("p", "m-adv", "committed", 1),
            )
            .unwrap()
            .unwrap();
        let uncommitted = node_a
            .seal_for(
                "p",
                &node_b.device_fp,
                &receipt_test_board("p", "m-never", "never", 2),
            )
            .unwrap()
            .unwrap();

        // Commit frame 0 only, then advance recv_counter past frame 1 without committing it.
        assert_eq!(
            node_b.handle_inbound_frame(&sealed).await.unwrap().written,
            1
        );
        let mut fake_advanced = node_b
            .peer
            .state
            .lock()
            .unwrap()
            .find_session(&node_a.device_fp)
            .unwrap()
            .session
            .as_ref()
            .unwrap()
            .snapshot();
        fake_advanced.recv_counter = 2;
        {
            let mut st = node_b.peer.state.lock().unwrap();
            st.find_session_mut_untracked(&node_a.device_fp)
                .unwrap()
                .session = Some(Session::from_snapshot(&fake_advanced));
        }
        assert_eq!(
            node_b.handle_inbound_frame(&uncommitted).await.unwrap_err(),
            ErrorCode::HashMismatch
        );

        // 1-bit tamper on ciphertext, signature, sent_at_ms, seq, or project_id -> HashMismatch.
        let mut tampered_ct = sealed.clone();
        tampered_ct.ciphertext[0] ^= 0x01;
        assert_eq!(
            node_b.handle_inbound_frame(&tampered_ct).await.unwrap_err(),
            ErrorCode::HashMismatch
        );
        let mut tampered_sig = sealed.clone();
        let ch = if tampered_sig.signature.starts_with('0') {
            "1"
        } else {
            "0"
        };
        tampered_sig.signature.replace_range(0..1, ch);
        assert_eq!(
            node_b
                .handle_inbound_frame(&tampered_sig)
                .await
                .unwrap_err(),
            ErrorCode::HashMismatch
        );
        let mut tampered_ts = sealed.clone();
        tampered_ts.header.sent_at_ms += 1;
        assert_eq!(
            node_b.handle_inbound_frame(&tampered_ts).await.unwrap_err(),
            ErrorCode::HashMismatch
        );
        let mut tampered_seq = sealed.clone();
        tampered_seq.header.seq += 1;
        assert_eq!(
            node_b
                .handle_inbound_frame(&tampered_seq)
                .await
                .unwrap_err(),
            ErrorCode::HashMismatch
        );
        let mut tampered_proj = sealed.clone();
        tampered_proj.header.project_id = "other".to_owned();
        assert_eq!(
            node_b
                .handle_inbound_frame(&tampered_proj)
                .await
                .unwrap_err(),
            ErrorCode::HashMismatch
        );

        // Downgraded to observer -> ConsentRequired (never ACK Board/Task/Boost/Chunk/Telemetry).
        set_receipt_fixture_role(&node_b, &node_a.device_fp, "observer").await;
        assert_eq!(
            node_b.handle_inbound_frame(&sealed).await.unwrap_err(),
            ErrorCode::ConsentRequired
        );
        set_receipt_fixture_role(&node_b, &node_a.device_fp, "collaborator").await;

        // Changed Ed25519 pin -> HashMismatch.
        let orig_signing_key = {
            let mut st = node_b.peer.state.lock().unwrap();
            let s = st.find_session_mut_untracked(&node_a.device_fp).unwrap();
            let orig = s.identity.signing_key.clone();
            s.identity.signing_key = "ff".repeat(32);
            orig
        };
        assert_eq!(
            node_b.handle_inbound_frame(&sealed).await.unwrap_err(),
            ErrorCode::HashMismatch
        );
        {
            let mut st = node_b.peer.state.lock().unwrap();
            st.find_session_mut_untracked(&node_a.device_fp)
                .unwrap()
                .identity
                .signing_key = orig_signing_key;
        }

        // Rotated session key -> HashMismatch.
        let saved_orig_sess = node_b
            .peer
            .state
            .lock()
            .unwrap()
            .find_session(&node_a.device_fp)
            .unwrap()
            .session
            .as_ref()
            .unwrap()
            .snapshot();
        let init2 = InitiatorHandshake::start(&node_a.identity, &node_b.identity.fingerprint());
        let resp2 = ResponderHandshake::answer(
            &node_b.identity,
            &node_a.identity.fingerprint(),
            init2.public_key(),
        )
        .unwrap();
        let mut rotated_snap = resp2.finish().unwrap().snapshot();
        rotated_snap.recv_counter = 2;
        {
            let mut st = node_b.peer.state.lock().unwrap();
            st.find_session_mut_untracked(&node_a.device_fp)
                .unwrap()
                .session = Some(Session::from_snapshot(&rotated_snap));
        }
        assert_eq!(
            node_b.handle_inbound_frame(&sealed).await.unwrap_err(),
            ErrorCode::HashMismatch
        );
        {
            let mut st = node_b.peer.state.lock().unwrap();
            st.find_session_mut_untracked(&node_a.device_fp)
                .unwrap()
                .session = Some(Session::from_snapshot(&saved_orig_sess));
        }

        // Deleted Board row from SQLite -> HashMismatch.
        sqlx::query("DELETE FROM messages WHERE project_id = 'p' AND msg_id = 'm-adv'")
            .execute(node_b.store.pool())
            .await
            .unwrap();
        assert_eq!(
            node_b.handle_inbound_frame(&sealed).await.unwrap_err(),
            ErrorCode::HashMismatch
        );

        // Revoked peer after commit -> PeerRevoked.
        {
            let mut st = node_b.peer.state.lock().unwrap();
            let s = st.find_session_mut_untracked(&node_a.device_fp).unwrap();
            s.state = SessionState::Revoked;
            s.session = None;
        }
        assert_eq!(
            node_b.handle_inbound_frame(&sealed).await.unwrap_err(),
            ErrorCode::PeerRevoked
        );
    }

    #[tokio::test]
    async fn inbound_receipt_excludes_denied_frames_and_hello_and_respects_rate_limit_and_task_proof(
    ) {
        let (node_a, node_b, _dir_a, dir_b) = paired_probe_nodes().await;

        // 1. Hello is never recorded or short-circuited by receipt store.
        let hello = PeerFrame::Hello {
            project_id: "p".to_owned(),
            ephemeral_key: "11".repeat(32),
            signature: "22".repeat(64),
        };
        let sealed_hello = node_a
            .seal_for("p", &node_b.device_fp, &hello)
            .unwrap()
            .unwrap();
        let _hello_res = node_b.handle_inbound_frame(&sealed_hello).await;
        assert!(
            crate::inbound_receipt::load_committed_receipts(&node_b.store, &node_a.device_fp)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            node_b
                .handle_inbound_frame(&sealed_hello)
                .await
                .unwrap_err(),
            ErrorCode::HashMismatch
        );

        // 2. Denied frames (observer, wrong project, killed, rate-limited) are never recorded.
        let denied_obs = node_a
            .seal_for(
                "p",
                &node_b.device_fp,
                &receipt_test_board("p", "m-obs", "no", 1),
            )
            .unwrap()
            .unwrap();
        set_receipt_fixture_role(&node_b, &node_a.device_fp, "observer").await;
        assert_eq!(
            node_b.handle_inbound_frame(&denied_obs).await.unwrap_err(),
            ErrorCode::ConsentRequired
        );
        set_receipt_fixture_role(&node_b, &node_a.device_fp, "collaborator").await;
        assert_eq!(
            node_b.handle_inbound_frame(&denied_obs).await.unwrap_err(),
            ErrorCode::HashMismatch
        );

        let wrong_proj = node_a
            .seal_for(
                "p",
                &node_b.device_fp,
                &receipt_test_board("wrong-p", "m-wp", "no", 2),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            node_b.handle_inbound_frame(&wrong_proj).await.unwrap_err(),
            ErrorCode::NotPaired
        );
        assert_eq!(
            node_b.handle_inbound_frame(&wrong_proj).await.unwrap_err(),
            ErrorCode::HashMismatch
        );

        let node_a_snap_before_denied = node_a
            .peer
            .state
            .lock()
            .unwrap()
            .find_session(&node_b.device_fp)
            .unwrap()
            .session
            .as_ref()
            .unwrap()
            .snapshot();
        let killed_frame = node_a
            .seal_for(
                "p",
                &node_b.device_fp,
                &receipt_test_board("p", "m-kill", "no", 3),
            )
            .unwrap()
            .unwrap();
        node_b.kill_switch.engage();
        assert_eq!(
            node_b
                .handle_inbound_frame(&killed_frame)
                .await
                .unwrap_err(),
            ErrorCode::Killed
        );
        node_b.kill_switch.release();

        node_b.rate_limiter.force_limited_for_test();
        assert_eq!(
            node_b
                .handle_inbound_frame(&killed_frame)
                .await
                .unwrap_err(),
            ErrorCode::RateLimited
        );
        node_b.rate_limiter.reset();
        assert!(
            crate::inbound_receipt::load_committed_receipts(&node_b.store, &node_a.device_fp)
                .await
                .unwrap()
                .is_empty()
        );
        // Restore sender counter because killed/rate-limited frames did not advance node_b.
        {
            let mut st = node_a.peer.state.lock().unwrap();
            st.find_session_mut_untracked(&node_b.device_fp)
                .unwrap()
                .session = Some(Session::from_snapshot(&node_a_snap_before_denied));
        }

        // 3. Task commit + durable proof + deletion fails closed.
        let task = PeerFrame::Task {
            project_id: "p".to_owned(),
            task_id: "t-receipt-1".to_owned(),
            title: "verify receipt".to_owned(),
            state: "proposed".to_owned(),
            contract_json: "{}".to_owned(),
        };
        let sealed_task = node_a
            .seal_for("p", &node_b.device_fp, &task)
            .unwrap()
            .unwrap();
        assert_eq!(
            node_b
                .handle_inbound_frame(&sealed_task)
                .await
                .unwrap()
                .written,
            1
        );
        assert_eq!(
            node_b
                .handle_inbound_frame(&sealed_task)
                .await
                .unwrap()
                .written,
            0
        );
        sqlx::query("DELETE FROM tasks WHERE project_id = 'p' AND task_id = 't-receipt-1'")
            .execute(node_b.store.pool())
            .await
            .unwrap();
        assert_eq!(
            node_b.handle_inbound_frame(&sealed_task).await.unwrap_err(),
            ErrorCode::HashMismatch
        );

        // 4. Rate limiter caps duplicate retry floods on a committed Board frame.
        let flood = node_a
            .seal_for(
                "p",
                &node_b.device_fp,
                &receipt_test_board("p", "m-flood", "flood", 4),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            node_b.handle_inbound_frame(&flood).await.unwrap().written,
            1
        );
        let mut saw_rate_limit = false;
        for _ in 0..=MSG_PER_MIN_PER_PEER {
            match node_b.handle_inbound_frame(&flood).await {
                Ok(out) => assert_eq!(out.written, 0),
                Err(ErrorCode::RateLimited) => {
                    saw_rate_limit = true;
                    break;
                }
                Err(other) => panic!("unexpected error during duplicate retry flood: {other:?}"),
            }
        }
        assert!(
            saw_rate_limit,
            "rate_limiter must cap duplicate retry floods"
        );

        // 5. Crash between SQLite commit and save_peer_session recovers on restart.
        let crash_frame = node_a
            .seal_for(
                "p",
                &node_b.device_fp,
                &receipt_test_board("p", "m-crash", "crash", 5),
            )
            .unwrap()
            .unwrap();
        let pre_snap = node_b
            .peer
            .state
            .lock()
            .unwrap()
            .find_session(&node_a.device_fp)
            .unwrap()
            .session
            .as_ref()
            .unwrap()
            .snapshot();
        node_b.rate_limiter.reset();
        assert_eq!(
            node_b
                .handle_inbound_frame(&crash_frame)
                .await
                .unwrap()
                .written,
            1
        );
        // Simulate crash before save_peer_session by restoring pre-commit recv_counter and clearing receipt.
        {
            let mut st = node_b.peer.state.lock().unwrap();
            st.find_session_mut_untracked(&node_a.device_fp)
                .unwrap()
                .session = Some(Session::from_snapshot(&pre_snap));
        }
        node_b.save_peer_session(&node_a.device_fp).await.unwrap();
        sqlx::query("DELETE FROM local_device WHERE k = ?")
            .bind(crate::inbound_receipt::receipt_storage_key(
                &node_a.device_fp,
            ))
            .execute(node_b.store.pool())
            .await
            .unwrap();
        let id_b_sign = node_b.signing_secret_bytes();
        let id_b_static = node_b.identity.static_secret_bytes();
        drop(node_b);
        let reopened = Node::with_identity(
            Store::open(&dir_b.path().join("b.db")).await.unwrap(),
            Ports::default(),
            Identity::from_secret_bytes(&id_b_sign, &id_b_static).unwrap(),
            None,
            dir_b.path().join("blobs"),
        )
        .unwrap();
        reopened.restore_persisted_sessions().await.unwrap();
        let rec = reopened.handle_inbound_frame(&crash_frame).await.unwrap();
        assert_eq!(rec.written, 0);
        assert!(rec.event.is_none());
        let rec2 = reopened.handle_inbound_frame(&crash_frame).await.unwrap();
        assert_eq!(rec2.written, 0);
        assert!(rec2.event.is_none());
        let crash_msg_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM messages WHERE project_id = 'p' AND msg_id = 'm-crash'",
        )
        .fetch_one(reopened.store.pool())
        .await
        .unwrap();
        assert_eq!(crash_msg_count, 1);
        assert_eq!(reopened.events.len(), 0);
    }

    #[tokio::test]
    async fn inbound_receipt_rejects_mismatched_header_kind_spoofing_heartbeat() {
        use crate::peer::frame::FrameHeader;

        let (node_a, node_b, _dir_a, _dir_b) = paired_probe_nodes().await;
        let body = receipt_test_board("p", "m-spoof", "spoofed board", 1);
        let plaintext = body.encode().unwrap();
        let header = FrameHeader {
            version: peerpact_proto::PROTOCOL_VERSION,
            sender: node_a.device_fp.clone(),
            recipient: node_b.device_fp.clone(),
            kind: peerpact_proto::FrameKind::Heartbeat,
            seq: 1,
            sent_at_ms: 1000,
            project_id: "p".to_owned(),
        };
        let aad = header.aad().unwrap();
        let mut signed = aad.clone();
        signed.extend_from_slice(&plaintext);
        let signature = hex::encode(node_a.identity.sign(&signed));
        let (direction_tag, counter, ciphertext) = {
            let mut st = node_a.peer.state.lock().unwrap();
            let sess = st
                .find_session_mut_untracked(&node_b.device_fp)
                .unwrap()
                .session
                .as_mut()
                .unwrap();
            let dir = sess.send_direction().tag();
            let ctr = sess.sent();
            let ct = sess.seal_frame(&aad, &plaintext).unwrap();
            (dir, ctr, ct)
        };
        let spoofed = SealedFrame {
            header,
            direction_tag,
            counter,
            signature,
            ciphertext,
        };

        // Even if accepted as collaborator, mismatched header/body kind is never recorded.
        let _initial = node_b.handle_inbound_frame(&spoofed).await.unwrap();
        assert!(
            crate::inbound_receipt::load_committed_receipts(&node_b.store, &node_a.device_fp)
                .await
                .unwrap()
                .is_empty()
        );

        // Downgrade to observer and retry: must fail closed (never ACKed).
        let (session_key_digest, peer_signing_key) = {
            let mut st = node_b.peer.state.lock().unwrap();
            let s = st.find_session_mut_untracked(&node_a.device_fp).unwrap();
            s.role = "observer".to_owned();
            (
                crate::inbound_receipt::session_recv_key_commitment(s.session.as_ref().unwrap()),
                s.identity.signing_key.trim().to_ascii_lowercase(),
            )
        };
        assert_eq!(
            node_b.handle_inbound_frame(&spoofed).await.unwrap_err(),
            ErrorCode::HashMismatch
        );

        // Defense-in-depth: even a pre-seeded mismatched receipt cannot bypass verify.
        let forged_receipt = crate::inbound_receipt::CommittedFrameReceipt {
            frame_digest: crate::inbound_receipt::committed_frame_digest(&spoofed).unwrap(),
            sender_fp: node_a.device_fp.to_ascii_lowercase(),
            recipient_fp: node_b.device_fp.to_ascii_lowercase(),
            project_id: "p".to_owned(),
            peer_signing_key,
            session_key_digest,
            counter: spoofed.counter,
            kind: peerpact_proto::FrameKind::Heartbeat,
            durable_board_msg_id: Some("m-spoof".to_owned()),
            durable_task_id: None,
            committed_at_ms: peerpact_store::now_ms(),
        };
        let encoded = serde_json::to_string(&vec![forged_receipt]).unwrap();
        node_b
            .store
            .set_local(
                &crate::inbound_receipt::receipt_storage_key(&node_a.device_fp),
                &encoded,
            )
            .await
            .unwrap();
        assert_eq!(
            node_b.handle_inbound_frame(&spoofed).await.unwrap_err(),
            ErrorCode::HashMismatch
        );
    }

    #[tokio::test]
    async fn board_delivery_notifies_ui_and_pull_packet_compacts_outbox() {
        let (node_a, node_b, _dir_a, _dir_b) = paired_probe_nodes().await;
        node_a.record_flow_event_with_evidence(
            "p",
            "frame_sent",
            &node_a.device_fp,
            Some(&node_b.device_fp),
            Some("general"),
            "board msg acked",
            Some("msg-delivery-1"),
            "hosted_relay",
            vec![],
            Some(DeliveryEvidence::RelayAccepted),
        );
        let ui = node_a.ui_events.pending_after(0, 64);
        assert!(
            ui.iter().any(|ev| ev.panel == "board"
                && ev.kind == "board.delivery"
                && ev.entity_id.as_deref() == Some("msg-delivery-1")),
            "expected board.delivery UI notification, got: {ui:?}"
        );

        let pull_0 = PeerFrame::Artifact {
            project_id: "p".to_owned(),
            packet: crate::artifact_transfer::Packet::Pull {
                id: "xfer-m2".to_owned(),
                index: 0,
            },
        };
        assert!(node_a
            .enqueue_frame_to("p", &node_b.device_fp, &pull_0)
            .await
            .unwrap());
        let markers: Vec<String> =
            sqlx::query_scalar("SELECT v FROM local_device WHERE k LIKE 'artifact.pull.outbox.%'")
                .fetch_all(node_a.store.pool())
                .await
                .unwrap();
        assert_eq!(markers.len(), 1);
        let marker: Value = serde_json::from_str(&markers[0]).unwrap();
        assert_eq!(marker["kind"], "pull");
        assert_eq!(marker["transfer_id"], "xfer-m2");
        assert_eq!(marker["index"], 0);
    }
}
