//! Tool behaviour: the 50 handlers, plus the node state they share.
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

use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
use crate::events::{Event, EventQueue};
use crate::git_collab::{
    self, GitBranchAction, GitBranchOpts, GitCommitOpts, GitDiffOpts, GitSyncMode, GitSyncOpts,
};
use crate::killswitch::KillSwitch;
use crate::manual_auth::{self, AuthExportOptions, AuthFormat, AuthImportOptions};
use crate::mcp::{self, TOOLS};
use crate::peer::exchange;
use crate::peer::exchange::{GithubCheckWire, PairingProof, PairingRequest, PairingResponse};
use crate::peer::frame::{
    open_frame, seal_frame, BoardMarker, PeerFrame, SealedFrame, SessionState,
};
use crate::peer::github::{GithubContext, GithubEndpoints};
use crate::peer::pairing::{PairingSession, PairingSessions, PendingPairing};
use crate::peer::server::{DirectTcpSink, FrameSink};
use crate::peer::sync::{self, InboundOutcome};
use crate::rate_limit::{RateLimiter, MSG_PER_HOUR_PER_PROJECT, MSG_PER_MIN_PER_PEER};
use crate::workflow::{self, GoalCreateParams, SubtaskPlan, WorkflowRunParams};

/// Maximum inline blob size (64 KiB) supported by `peerpact_file_send` and `peerpact_sync_now`.
pub const INLINE_BLOB_LIMIT: usize = 64 * 1024;

const KEY_PAIR_HOST_SESSIONS: &str = "pair.host_sessions.v1";
const KEY_PAIR_HOST_REQUEST: &str = "pair.host_request.v1";
const KEY_PAIR_JOINER_RESPONSE: &str = "pair.joiner_response.v1";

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

    /// The peer address, which is the one surface that binds every interface.
    #[must_use]
    pub fn peer_addr(&self) -> String {
        format!("0.0.0.0:{}", self.peer)
    }
}

/// What one peer session holds: the cipher, the pin, and the role.
///
/// A node keeps at most one session per peer. [`Session`] is not `Clone` and its
/// counters are strictly increasing per direction, so it lives behind the same
/// lock as the pin and is borrowed for the duration of one seal or one open — never
/// across an await, which is why the sealing helpers are synchronous.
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
    /// Where the session is in its lifecycle.
    state: SessionState,
}

/// The mutable half of a node's peer state, behind one lock.
#[derive(Debug)]
struct PeerState {
    /// Live sessions, keyed by peer fingerprint.
    sessions: HashMap<String, PeerSession>,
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
    /// In-flight ephemeral `Hello` handshakes keyed by `(peer_fp, nonce)`.
    pending_hello: HashMap<(String, String), InitiatorHandshake>,
    /// Recently observed `Hello` nonces to prevent replay or reply loops.
    seen_hello_nonces: HashSet<String>,
}

impl Default for PeerState {
    fn default() -> Self {
        Self {
            sessions: HashMap::new(),
            pending: None,
            codes: PairingSessions::new(),
            code_roles: HashMap::new(),
            host_request: None,
            // A joiner is never granted ownership: the host decides, and the safe
            // default for a peer nobody has vetted is the weakest role.
            next_role: "observer".to_owned(),
            pairing_response: None,
            pending_hello: HashMap::new(),
            seen_hello_nonces: HashSet::new(),
        }
    }
}

/// The node's live peer state, kept private so no caller can reach into a session.
#[derive(Debug)]
struct PeerCell {
    /// Sessions, pairing exchanges and the code table.
    state: Mutex<PeerState>,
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
    relay_projects_notify: Arc<tokio::sync::Notify>,
    /// Per-peer 1 Hz outbox retry cooldown deadlines (epoch ms).
    outbox_retry_until_ms: Mutex<HashMap<String, i64>>,
    /// Reset SQLite `next_attempt_at` backoff on the next flush after `set_sink`.
    outbox_reset_backoff: AtomicBool,
    /// Serializes `flush_outbox` passes so two callers never race on outbox rows or watermarks.
    outbox_flush_lock: tokio::sync::Mutex<()>,
}

impl Default for PeerCell {
    fn default() -> Self {
        Self {
            state: Mutex::new(PeerState::default()),
            sink: Mutex::new(None),
            direct_sink: Arc::new(DirectTcpSink::new()),
            transport: Mutex::new((TransportState::OfflineOutbox, None)),
            listening: AtomicBool::new(false),
            frame_seq: AtomicU64::new(0),
            relay_projects_notify: Arc::new(tokio::sync::Notify::new()),
            outbox_retry_until_ms: Mutex::new(HashMap::new()),
            outbox_reset_backoff: AtomicBool::new(false),
            outbox_flush_lock: tokio::sync::Mutex::new(()),
        }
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
    /// Content-addressed blobs.
    pub blobs: BlobStore,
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
    /// Peer sessions, pairing exchanges and the outbound sink.
    peer: Arc<PeerCell>,
    /// Plans produced by `peerpact_env_doctor`, keyed by `plan_sha256`.
    plans: Arc<Mutex<HashMap<String, PendingPlan>>>,
    /// The most recent doctor report, for `peerpact_diagnostics`.
    last_doctor: Arc<Mutex<Option<DoctorReport>>>,
    /// How many telemetry events have been accepted, for diagnostics.
    telemetry_count: Arc<AtomicU64>,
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
        let blobs = BlobStore::open(&blob_root).map_err(StoreError::Protocol)?;
        Ok(Self {
            store,
            kill_switch: KillSwitch::new(),
            rate_limiter: RateLimiter::new(),
            events: EventQueue::new(),
            blobs,
            ports,
            device_fp,
            identity,
            workspace_root: Arc::new(RwLock::new(workspace_root)),
            peer: Arc::new(PeerCell::default()),
            plans: Arc::new(Mutex::new(HashMap::new())),
            last_doctor: Arc::new(Mutex::new(None)),
            telemetry_count: Arc::new(AtomicU64::new(0)),
        })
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

    /// This node's 32-byte Ed25519 signing secret for relay proof-of-possession.
    #[must_use]
    pub fn signing_secret_bytes(&self) -> [u8; 32] {
        self.identity.signing_secret_bytes()
    }

    pub(crate) fn relay_projects_notify(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.peer.relay_projects_notify)
    }

    pub(crate) fn notify_relay_projects(&self) {
        self.peer.relay_projects_notify.notify_one();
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
        projects
    }

    async fn local_display_name(&self) -> Option<String> {
        self.store
            .get_local("alias")
            .await
            .ok()
            .flatten()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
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

    /// Validate `raw` against workspace path policy (when bound) and return its
    /// canonical forward-slash lease key.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::PathEscape`], [`ErrorCode::PathConflict`],
    /// [`ErrorCode::SymlinkRefused`], or [`ErrorCode::ConsentRequired`] when
    /// `raw` violates workspace or protocol lease-key policy.
    pub fn canonical_lease_path(&self, raw: &str) -> Result<String, peerpact_proto::ProtoError> {
        if let Some(root) = self.workspace_root() {
            let target = validate_rel_path(&root, raw)?;
            let rel_resolved = target.strip_prefix(&root).map_err(|_| {
                peerpact_proto::ProtoError::new(
                    ErrorCode::PathEscape,
                    "path escaped workspace root",
                )
            })?;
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

    /// The transport state and the path behind it.
    #[must_use]
    pub fn transport_state(&self) -> (TransportState, Option<TransportKind>) {
        self.peer
            .transport
            .lock()
            .map(|guard| *guard)
            .unwrap_or((TransportState::OfflineOutbox, None))
    }

    /// The peers with an established session.
    #[must_use]
    pub fn peers_online(&self) -> usize {
        self.peer
            .state
            .lock()
            .map(|guard| {
                guard
                    .sessions
                    .values()
                    .filter(|session| session.state == SessionState::Established)
                    .count()
            })
            .unwrap_or(0)
    }

    /// The project each live session belongs to, keyed by peer fingerprint.
    ///
    /// `peerpact_peer_list` needs this to say which project a peer is online *for*: a
    /// node can be paired with the same person in two projects, and a bare
    /// `peers_online` count would not tell an operator which of them is live.
    #[must_use]
    pub fn online_sessions(&self) -> Vec<(String, String)> {
        self.peer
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
            .unwrap_or_default()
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

        match name {
            "peerpact_status" => self.status(),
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
            "peerpact_goal_create" => self.goal_create_tool(args).await,
            "peerpact_goal_list" => self.goal_list_tool(args).await,
            "peerpact_workflow_run" => self.workflow_run_tool(args).await,
            "peerpact_workflow_status" => self.workflow_status_tool(args).await,
            "peerpact_git_status" => self.git_status_tool().await,
            "peerpact_git_diff" => self.git_diff_tool(args),
            "peerpact_git_branch" => self.git_branch_tool(args).await,
            "peerpact_git_commit" => self.git_commit_tool(args).await,
            "peerpact_git_sync" => self.git_sync_tool(args).await,
            "peerpact_auth_export" => self.auth_export_tool(args).await,
            "peerpact_auth_import" => self.auth_import_tool(args).await,
            _ => mcp::err(
                ErrorCode::VersionUnsupported,
                format!("tool {name} is declared but not implemented"),
            ),
        }
    }

    fn status(&self) -> Value {
        let engaged = self.kill_switch.is_engaged();
        let (state, kind) = self.transport_state();
        mcp::ok(json!({
            "device_fp": self.device_fp,
            "killed": engaged,
            "transport": kind.map(TransportKind::as_str),
            "transport_state": transport_name(state),
            "peers_online": self.peers_online(),
            "workspace_bound": self.workspace_root().is_some(),
            "listening": self.peer.listening.load(Ordering::SeqCst),
            "dropped_events": self.events.dropped_events(),
            "ports": {
                "mcp": self.ports.mcp_addr(),
                "peer": self.ports.peer_addr(),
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

    async fn pair_join(&self, args: &Value) -> Value {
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
        let mut pending = match self.peer.state.lock() {
            Ok(mut state) => match state.pending.take() {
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
                self.install_session(&peer, &response.project_id, &response.role, session);
                if let Err(code) = self.save_peer_session(&peer_fp).await {
                    tracing::warn!(
                        code = code.as_str(),
                        peer = %peer_fp,
                        "failed to persist joiner peer session"
                    );
                }
                self.record_peer(
                    &response.project_id,
                    &peer,
                    "pending",
                    &response.role,
                    response.display_name.as_deref(),
                    response.github.username.as_deref(),
                )
                .await;
                // Hand the proof to the host now, over whatever sink is installed. The
                // tool result still carries it, because a caller with no sink (a test, a
                // shell on a machine with no relay) must be able to deliver it by hand.
                if let Some(sink) = self.sink() {
                    if let Ok(body) = serde_json::to_vec(&proof) {
                        let _sent = sink
                            .submit(&response.project_id, &peer.fingerprint.to_hex(), &body)
                            .await;
                    }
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
                    "github": response.github,
                    "note": "proof queued for the host over the relay (or pass `proof` to host_pair_complete to finish)",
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

        let update = sqlx::query(
            "UPDATE peers SET trust_state = 'pinned', role = ?
             WHERE fingerprint = ? AND project_id = ?",
        )
        .bind(&role)
        .bind(&fingerprint)
        .bind(&project_id)
        .execute(self.store.pool())
        .await;
        let rows = match update {
            Ok(result) => result.rows_affected(),
            Err(err) => return store_error(StoreError::Sqlx(err)),
        };
        if rows == 0 {
            return mcp::err_with_hint(
                ErrorCode::NotPaired,
                format!("no pending peer {fingerprint}"),
                "call peerpact_peer_list to see the fingerprints waiting for approval",
            );
        }
        if let Ok(mut state) = self.peer.state.lock() {
            if let Some(session) = state.sessions.get_mut(&fingerprint) {
                session.role = role.clone();
            }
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

    async fn pair_revoke(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let fingerprint = str_arg(args, "fingerprint").unwrap_or_default().to_owned();
        let update = sqlx::query("UPDATE peers SET trust_state = 'revoked' WHERE fingerprint = ?")
            .bind(&fingerprint)
            .execute(self.store.pool())
            .await;
        match update {
            Ok(result) => {
                // Dropping the session is what makes the revocation real: a peer whose
                // cipher was kept could still send a frame that opens.
                if let Ok(mut state) = self.peer.state.lock() {
                    if let Some(session) = state.sessions.get_mut(&fingerprint) {
                        session.state = SessionState::Revoked;
                        session.session = None;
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
                        Some(&fingerprint),
                        AuditResult::Ok,
                        None,
                    )
                    .await;
                match rotated {
                    Ok(rotated) => mcp::ok(json!({
                        "fingerprint": fingerprint,
                        "revoked_rows": result.rows_affected(),
                        "content_key_rotated": rotated.rows_affected() > 0,
                    })),
                    Err(err) => store_error(StoreError::Sqlx(err)),
                }
            }
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    async fn peer_list(&self, args: &Value) -> Value {
        let filter_project = str_arg(args, "project_id")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let rows = if let Some(pid) = filter_project {
            sqlx::query(
                "SELECT fingerprint, display_name, role, trust_state, os_arch, github_username,
                        project_id
                 FROM peers WHERE project_id = ? ORDER BY fingerprint",
            )
            .bind(pid)
            .fetch_all(self.store.pool())
            .await
        } else {
            sqlx::query(
                "SELECT fingerprint, display_name, role, trust_state, os_arch, github_username,
                        project_id
                 FROM peers ORDER BY fingerprint",
            )
            .fetch_all(self.store.pool())
            .await
        };
        match rows {
            Ok(rows) => {
                use sqlx::Row;
                let online = self.peers_online();
                let online_sessions: HashSet<(String, String)> =
                    self.online_sessions().into_iter().collect();
                let now = peerpact_store::now_ms();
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
                    let github_username: Option<String> = row.try_get("github_username").ok();
                    let project_id: String = row.try_get("project_id").unwrap_or_default();
                    // A row can exist while the peer is offline: the pin outlives the
                    // session, so `online` is a property of the process, not the table.
                    let is_online =
                        online_sessions.contains(&(fingerprint.clone(), project_id.clone()));
                    let activity_state = if !is_online {
                        "offline"
                    } else {
                        let has_active_task: Option<i64> = sqlx::query_scalar(
                            "SELECT 1 FROM tasks
                             WHERE project_id = ? AND assignee_fp = ? AND state = 'active'
                             LIMIT 1",
                        )
                        .bind(&project_id)
                        .bind(&fingerprint)
                        .fetch_optional(self.store.pool())
                        .await
                        .ok()
                        .flatten();
                        let has_live_lease: Option<i64> = if has_active_task.is_some() {
                            None
                        } else {
                            sqlx::query_scalar(
                                "SELECT 1 FROM file_leases
                                 WHERE project_id = ? AND holder_fp = ? AND expires_at > ?
                                 LIMIT 1",
                            )
                            .bind(&project_id)
                            .bind(&fingerprint)
                            .bind(now)
                            .fetch_optional(self.store.pool())
                            .await
                            .ok()
                            .flatten()
                        };
                        if has_active_task.is_some() || has_live_lease.is_some() {
                            "working"
                        } else {
                            "waiting"
                        }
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
                        "activity_state": activity_state,
                    }));
                }
                mcp::ok(json!({"peers": peers, "peers_online": online}))
            }
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    async fn board_post(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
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

        let tags = string_vec_arg(args, "tags").unwrap_or_default();
        if let Err(err) = validate_tags(&tags) {
            return mcp::err(err.code, err.detail);
        }
        let markers = match parse_markers_arg(args) {
            Ok(m) => m,
            Err(err) => return mcp::err(err.code, err.detail),
        };
        let explicit_mentions = string_vec_arg(args, "mentions").unwrap_or_default();
        let ref_seq = i64_arg(args, "ref_seq");
        let explicit_thread_id = str_arg(args, "thread_id")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let to = str_arg(args, "to")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Some(ref target_fp) = to {
            if let Err(code) = self.ensure_unicast_session(&project_id, target_fp) {
                return mcp::err(
                    code,
                    format!("peer {target_fp} is not paired for project {project_id}"),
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
        if let Err(err) = self
            .store
            .ensure_channel(&channel_id, &project_id, &channel)
            .await
        {
            return store_error(err);
        }

        let mentions = self
            .extract_and_resolve_mentions(&project_id, &text, &explicit_mentions)
            .await;
        let thread_id = if let Some(parent_seq) = ref_seq {
            self.resolve_thread_id_for_ref_seq(&project_id, &channel_id, parent_seq)
                .await
                .or(explicit_thread_id)
        } else {
            explicit_thread_id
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
        let body = Value::Object(body_obj).to_string();
        let msg_id = format!("{}-{}-{seq}", self.device_fp, peerpact_store::now_ms());

        if let Err(err) = self
            .store
            .insert_message(&NewMessage {
                msg_id: &msg_id,
                project_id: &project_id,
                channel_id: &channel_id,
                seq: Some(seq_i64),
                author_fp: &self.device_fp,
                kind: "board",
                body_json: &body,
                ref_seq,
                created_at: peerpact_store::now_ms(),
            })
            .await
        {
            return store_error(err);
        }
        if let Err(err) = self
            .store
            .audit("user", "board.post", Some(&msg_id), AuditResult::Ok, None)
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
            thread_id: thread_id.clone(),
        };
        if let Some(ref target_fp) = to {
            if let Err(code) = self.send_frame_to(&project_id, target_fp, &frame).await {
                return mcp::err(code, format!("unicast delivery to {target_fp} failed"));
            }
        } else if let Err(code) = self.send_frame(&project_id, &frame).await {
            tracing::debug!(code = code.as_str(), "board frame stayed in the outbox");
        }

        mcp::ok(json!({
            "msg_id": msg_id,
            "seq": seq_i64,
            "channel": channel,
            "project_id": project_id,
            "mentions": mentions,
            "thread_id": thread_id,
        }))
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
                            json!({
                                "msg_id": message.msg_id,
                                "seq": message.seq,
                                "author_fp": message.author_fp,
                                "kind": message.kind,
                                "body": message.body_json,
                                "ref_seq": message.ref_seq,
                                "created_at": message.created_at,
                            })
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
                    items.push(json!({
                        "msg_id": row.try_get::<String, _>("msg_id").unwrap_or_default(),
                        "seq": row.try_get::<Option<i64>, _>("seq").ok().flatten(),
                        "author_fp": row.try_get::<String, _>("author_fp").unwrap_or_default(),
                        "kind": row.try_get::<String, _>("kind").unwrap_or_default(),
                        "body": row.try_get::<String, _>("body_json").unwrap_or_default(),
                        "ref_seq": row.try_get::<Option<i64>, _>("ref_seq").ok().flatten(),
                        "created_at": row.try_get::<i64, _>("created_at").unwrap_or(0),
                    }));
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
                    hits.push(json!({
                        "msg_id": row.try_get::<String, _>("msg_id").unwrap_or_default(),
                        "seq": row.try_get::<Option<i64>, _>("seq").ok().flatten(),
                        "author_fp": row.try_get::<String, _>("author_fp").unwrap_or_default(),
                        "body": row.try_get::<String, _>("body_json").unwrap_or_default(),
                    }));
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
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        let channel = str_arg(args, "channel").unwrap_or_default().to_owned();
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
        let channel_id = format!("{project_id}:{channel}");
        if let Err(err) = self
            .store
            .upsert_project(&project_id, &project_id, None)
            .await
        {
            return store_error(err);
        }
        if let Err(err) = self
            .store
            .ensure_channel(&channel_id, &project_id, &channel)
            .await
        {
            return store_error(err);
        }
        let sub_key = format!("channel_sub.{project_id}.{channel}");
        if let Err(err) = self.store.set_local(&sub_key, sub_state).await {
            return store_error(err);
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
        let task_id = format!("{}-{}", self.device_fp, peerpact_store::now_ms());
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
            let ev = Event {
                seq: self.events.allocate_seq(),
                project_id: project_id.to_owned(),
                channel_id: format!("{project_id}:tasks"),
                kind: "task.ready".to_owned(),
                author_fp: self.device_fp.clone(),
                author_name: self.device_fp.clone(),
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
        let task_id = str_arg(args, "task_id").unwrap_or_default().to_owned();
        if task_id.is_empty() {
            return mcp::err(ErrorCode::ConsentRequired, "task_id is required");
        }
        if next == "declined" {
            let reason = str_arg(args, "reason").unwrap_or_default();
            if reason.trim().is_empty() {
                return mcp::err(ErrorCode::ConsentRequired, "a decline must carry a reason");
            }
        }
        let evidence_val = value_arg(args, "evidence").filter(|v| !v.is_null());
        if next == "submitted" && evidence_val.is_none() {
            return mcp::err(ErrorCode::ConsentRequired, "evidence is required");
        }
        let requested_project = str_arg(args, "project_id")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let existing: Option<(String, String, String, Option<String>)> =
            if let Some(pid) = requested_project {
                match sqlx::query_as(
                    "SELECT project_id, contract_json, state, assignee_fp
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
                    "SELECT project_id, contract_json, state, assignee_fp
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
        let Some((project_id, existing_contract_json, current_state, assignee_fp)) = existing
        else {
            return mcp::err_with_hint(
                ErrorCode::NotPaired,
                format!("no task {task_id} on this replica"),
                "propose the task first with peerpact_task_propose",
            );
        };

        if !sync::is_valid_task_transition(Some(&current_state), next) {
            return mcp::err(
                ErrorCode::VersionUnsupported,
                format!("invalid task transition {current_state} -> {next}"),
            );
        }

        if matches!(next, "accepted" | "active" | "submitted") {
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

        if matches!(next, "verified" | "rejected") {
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

        let updated_contract_json = if let Some(ev) = evidence_val {
            let mut map =
                serde_json::from_str::<serde_json::Map<String, Value>>(&existing_contract_json)
                    .unwrap_or_default();
            map.insert("evidence".to_owned(), ev);
            Value::Object(map).to_string()
        } else {
            existing_contract_json
        };

        let now = peerpact_store::now_ms();
        let result = if matches!(next, "accepted" | "active") {
            sqlx::query(
                "UPDATE tasks
                 SET state = ?, assignee_fp = COALESCE(assignee_fp, ?), updated_at = ?
                 WHERE task_id = ? AND state = ?",
            )
            .bind(next)
            .bind(&self.device_fp)
            .bind(now)
            .bind(&task_id)
            .bind(&current_state)
            .execute(self.store.pool())
            .await
        } else if next == "submitted" {
            sqlx::query(
                "UPDATE tasks SET state = ?, contract_json = ?, updated_at = ? WHERE task_id = ? AND state = ?",
            )
            .bind(next)
            .bind(&updated_contract_json)
            .bind(now)
            .bind(&task_id)
            .bind(&current_state)
            .execute(self.store.pool())
            .await
        } else if matches!(next, "verified" | "rejected") {
            sqlx::query(
                "UPDATE tasks SET state = ?, verifier_fp = ?, updated_at = ? WHERE task_id = ? AND state = ?",
            )
            .bind(next)
            .bind(Some(&self.device_fp))
            .bind(now)
            .bind(&task_id)
            .bind(&current_state)
            .execute(self.store.pool())
            .await
        } else {
            sqlx::query(
                "UPDATE tasks SET state = ?, updated_at = ? WHERE task_id = ? AND state = ?",
            )
            .bind(next)
            .bind(now)
            .bind(&task_id)
            .bind(&current_state)
            .execute(self.store.pool())
            .await
        };
        match result {
            Ok(outcome) if outcome.rows_affected() == 0 => {
                let observed: Result<Option<String>, sqlx::Error> =
                    sqlx::query_scalar("SELECT state FROM tasks WHERE task_id = ?")
                        .bind(&task_id)
                        .fetch_optional(self.store.pool())
                        .await;
                match observed {
                    Ok(None) => mcp::err_with_hint(
                        ErrorCode::NotPaired,
                        format!("no task {task_id} on this replica"),
                        "propose the task first with peerpact_task_propose",
                    ),
                    Ok(Some(observed_state)) => mcp::err_with_hint(
                        ErrorCode::VersionUnsupported,
                        format!("task {task_id} is now {observed_state}, not {current_state}"),
                        "the task changed since this call read it; re-read and retry once",
                    ),
                    Err(err) => store_error(StoreError::Sqlx(err)),
                }
            }
            Ok(_) => {
                let frame_contract = if next == "submitted" {
                    updated_contract_json
                } else {
                    String::new()
                };
                let frame = PeerFrame::Task {
                    project_id: project_id.clone(),
                    task_id: task_id.clone(),
                    title: String::new(),
                    state: next.to_owned(),
                    contract_json: frame_contract,
                };
                if let Err(code) = self.send_frame(&project_id, &frame).await {
                    tracing::debug!(code = code.as_str(), "task frame stayed in the outbox");
                }
                let _reconciled = workflow::handle_task_event(
                    self,
                    &project_id,
                    &task_id,
                    next,
                    Some(&self.device_fp),
                )
                .await;
                if next == "verified" {
                    self.emit_ready_dependents(&project_id, &task_id).await;
                }
                mcp::ok(json!({"task_id": task_id, "state": next}))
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
        let boost_id = format!("{}-boost-{}", self.device_fp, peerpact_store::now_ms());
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
        if conclusion.is_empty() {
            return mcp::err(
                ErrorCode::ConsentRequired,
                "a boost conclusion must carry a conclusion",
            );
        }
        let result = sqlx::query(
            "UPDATE boost_sessions SET state = 'concluded', conclusion = ?, updated_at = ?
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
                let meta: Option<(String, i64, i64, i64)> = sqlx::query_as(
                    "SELECT project_id, rounds_used, max_rounds, turn_budget
                     FROM boost_sessions WHERE boost_id = ?",
                )
                .bind(&boost_id)
                .fetch_optional(self.store.pool())
                .await
                .ok()
                .flatten();
                let (project_id, rounds_used, max_rounds, turn_budget) = match meta {
                    Some(m) => m,
                    None => (self.project_of_boost(&boost_id).await, 0, 4, 12),
                };
                let turns_used = self.read_boost_turns(&boost_id).await;
                let frame = PeerFrame::Boost {
                    project_id: project_id.clone(),
                    boost_id: boost_id.clone(),
                    text: conclusion.clone(),
                    state: "concluded".to_owned(),
                    round_index: Some(rounds_used),
                    max_rounds: Some(max_rounds),
                    turn_budget: Some(turn_budget),
                    turns_used: Some(turns_used),
                    conclusion: Some(conclusion),
                };
                if let Err(code) = self.send_frame(&project_id, &frame).await {
                    tracing::debug!(code = code.as_str(), "boost frame stayed in the outbox");
                }
                mcp::ok(json!({"boost_id": boost_id, "state": "concluded"}))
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
        let path = PathBuf::from(&abs_root);
        if !path.is_dir() {
            return mcp::err(
                ErrorCode::PathEscape,
                format!("{abs_root} is not a directory"),
            );
        }
        // `abs_root` is local-only and never leaves this machine (spec §7.2).
        let binding_id = format!("{}:{project_id}", self.device_fp);
        let result = sqlx::query(
            "INSERT INTO workspace_bindings
               (binding_id, project_id, device_fp, abs_root, rel_root, is_default, created_at)
             VALUES (?, ?, ?, ?, '.', 1, ?)
             ON CONFLICT(binding_id) DO UPDATE SET abs_root = excluded.abs_root",
        )
        .bind(&binding_id)
        .bind(&project_id)
        .bind(&self.device_fp)
        .bind(&abs_root)
        .bind(peerpact_store::now_ms())
        .execute(self.store.pool())
        .await;
        match result {
            Ok(_) => {
                // The lock is what makes the bind take effect on the next tool call
                // instead of on the next restart: every handler reads the root through
                // it, so all of `file_send`, `file_fetch`, `workspace_status`,
                // `conflict_*` and `env_doctor` see the new value immediately.
                self.set_workspace_root(Some(path));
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
        let engage = args.get("engage").and_then(Value::as_bool).unwrap_or(true);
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
        if dispatch {
            if let Err(code) = self.kill_switch.guard() {
                return mcp::err(code, "kill switch is engaged");
            }
        }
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
        match workflow::workflow_run(self, params).await {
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

    async fn git_status_tool(&self) -> Value {
        let Some(root) = self.workspace_root() else {
            return mcp::err_with_hint(
                ErrorCode::NotPaired,
                "no workspace is bound to this node",
                "call peerpact_workspace_bind first",
            );
        };
        match git_collab::git_status(&root) {
            Ok(status) => mcp::ok(serde_json::to_value(status).unwrap_or(Value::Null)),
            Err(err) => mcp::err(err.code, err.detail),
        }
    }

    fn git_diff_tool(&self, args: &Value) -> Value {
        let Some(root) = self.workspace_root() else {
            return mcp::err_with_hint(
                ErrorCode::NotPaired,
                "no workspace is bound to this node",
                "call peerpact_workspace_bind first",
            );
        };
        let max_bytes = match i64_arg(args, "max_bytes") {
            Some(v) if v <= 0 => {
                return mcp::err(ErrorCode::VersionUnsupported, "max_bytes must be positive");
            }
            Some(v) => usize::try_from(v).ok(),
            None => None,
        };
        let opts = GitDiffOpts {
            staged: bool_arg(args, "staged").unwrap_or(false),
            base_ref: str_arg(args, "base_ref").map(str::to_owned),
            head_ref: str_arg(args, "head_ref").map(str::to_owned),
            paths: string_vec_arg(args, "paths").unwrap_or_default(),
            max_bytes,
        };
        match git_collab::git_diff(&root, opts) {
            Ok(diff) => mcp::ok(serde_json::to_value(diff).unwrap_or(Value::Null)),
            Err(err) => mcp::err(err.code, err.detail),
        }
    }

    async fn git_branch_tool(&self, args: &Value) -> Value {
        let Some(root) = self.workspace_root() else {
            return mcp::err_with_hint(
                ErrorCode::NotPaired,
                "no workspace is bound to this node",
                "call peerpact_workspace_bind first",
            );
        };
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
        match git_collab::git_branch(&root, opts) {
            Ok(res) => {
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
            Err(err) => mcp::err(err.code, err.detail),
        }
    }

    async fn git_commit_tool(&self, args: &Value) -> Value {
        let Some(root) = self.workspace_root() else {
            return mcp::err_with_hint(
                ErrorCode::NotPaired,
                "no workspace is bound to this node",
                "call peerpact_workspace_bind first",
            );
        };
        let opts = GitCommitOpts {
            message: str_arg(args, "message").unwrap_or_default().to_owned(),
            paths: string_vec_arg(args, "paths").unwrap_or_default(),
            author_name: str_arg(args, "author_name").map(str::to_owned),
            author_email: str_arg(args, "author_email").map(str::to_owned),
            allow_secret_consent: bool_arg(args, "allow_secret_consent").unwrap_or(false),
        };
        match git_collab::git_commit(&root, opts) {
            Ok(res) => {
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
            Err(err) => mcp::err(err.code, err.detail),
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
        let opts = GitSyncOpts {
            project_id: str_arg(args, "project_id").map(str::to_owned),
            mode,
            target_branch: str_arg(args, "target_branch").map(str::to_owned),
            base_ref: str_arg(args, "base_ref").map(str::to_owned),
            to: str_arg(args, "to").map(str::to_owned),
            apply_patch: bool_arg(args, "apply_patch").unwrap_or(true),
            bundle_hash: str_arg(args, "bundle_hash").map(str::to_owned),
        };
        match git_collab::git_sync(self, opts).await {
            Ok(res) => mcp::ok(serde_json::to_value(res).unwrap_or(Value::Null)),
            Err(err) => mcp::err(err.code, err.detail),
        }
    }

    async fn auth_export_tool(&self, args: &Value) -> Value {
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
        let opts = AuthImportOptions {
            content: str_arg(args, "content").map(str::to_owned),
            path,
            format,
            role: str_arg(args, "role").map(str::to_owned),
            accept_pair,
        };
        match manual_auth::import_peer_auth(self, &self.identity, opts).await {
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

    /// Install a session for `peer`, replacing any previous one.
    ///
    /// Replacing rather than refusing is deliberate: a re-pair after a revoke must
    /// produce a working session, and the SPAKE2 key behind the new one is fresh.
    fn install_session(
        &self,
        peer: &PublicIdentity,
        project_id: &str,
        role: &str,
        session: Session,
    ) {
        self.install_persisted_session(peer, project_id, role, session);
    }

    /// Install an established session for `peer` in memory.
    ///
    /// Call [`Self::save_peer_session`] afterward when durable counter
    /// persistence across restarts is required.
    pub fn install_persisted_session(
        &self,
        peer: &PublicIdentity,
        project_id: &str,
        role: &str,
        session: Session,
    ) {
        let Ok(mut state) = self.peer.state.lock() else {
            return;
        };
        state.sessions.insert(
            peer.fingerprint.to_hex(),
            PeerSession {
                identity: peer.clone(),
                role: role.to_owned(),
                project_id: project_id.to_owned(),
                session: Some(session),
                state: SessionState::Established,
            },
        );
    }

    /// Persist a peer's [`SessionSnapshot`] and pinned metadata into `local_device`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::HashMismatch`] if serialization or SQLite write fails.
    pub async fn save_peer_session(&self, peer_fp: &str) -> Result<(), ErrorCode> {
        #[derive(serde::Serialize)]
        struct Persisted<'a> {
            identity: &'a PublicIdentity,
            role: &'a str,
            project_id: &'a str,
            revoked: bool,
            snapshot: Option<SessionSnapshot>,
        }
        let payload = {
            let Ok(state) = self.peer.state.lock() else {
                return Err(ErrorCode::NotPaired);
            };
            let Some(peer_session) = state.sessions.get(peer_fp) else {
                return Ok(());
            };
            let entry = Persisted {
                identity: &peer_session.identity,
                role: &peer_session.role,
                project_id: &peer_session.project_id,
                revoked: peer_session.state == SessionState::Revoked,
                snapshot: peer_session.session.as_ref().map(Session::snapshot),
            };
            serde_json::to_string(&entry).map_err(|_| ErrorCode::HashMismatch)?
        };
        self.store
            .set_local(&format!("session.{peer_fp}"), &payload)
            .await
            .map_err(|_| ErrorCode::HashMismatch)
    }

    /// Restore all persisted [`SessionSnapshot`] entries from `local_device`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::HashMismatch`] if querying `local_device` fails.
    pub async fn restore_persisted_sessions(&self) -> Result<usize, ErrorCode> {
        use sqlx::Row;
        #[derive(serde::Deserialize)]
        struct Persisted {
            identity: PublicIdentity,
            role: String,
            project_id: String,
            #[serde(default)]
            revoked: bool,
            snapshot: Option<SessionSnapshot>,
        }
        let rows = sqlx::query("SELECT k, v FROM local_device WHERE k LIKE 'session.%'")
            .fetch_all(self.store.pool())
            .await
            .map_err(|_| ErrorCode::HashMismatch)?;
        let mut restored = 0usize;
        let Ok(mut state) = self.peer.state.lock() else {
            return Err(ErrorCode::NotPaired);
        };
        for row in rows {
            let Ok(key) = row.try_get::<String, _>("k") else {
                continue;
            };
            let Ok(val) = row.try_get::<String, _>("v") else {
                continue;
            };
            let Some(fp) = key.strip_prefix("session.") else {
                continue;
            };
            let Ok(parsed) = serde_json::from_str::<Persisted>(&val) else {
                continue;
            };
            let session_state = if parsed.revoked {
                SessionState::Revoked
            } else if parsed.snapshot.is_some() {
                SessionState::Established
            } else {
                SessionState::Unpaired
            };
            let session = if parsed.revoked {
                None
            } else {
                parsed.snapshot.as_ref().map(Session::from_snapshot)
            };
            state.sessions.insert(
                fp.to_owned(),
                PeerSession {
                    identity: parsed.identity,
                    role: parsed.role,
                    project_id: parsed.project_id,
                    session,
                    state: session_state,
                },
            );
            if session_state == SessionState::Established {
                restored = restored.saturating_add(1);
            }
        }
        Ok(restored)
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
        .map_err(|err| StoreError::Sqlx(err).code().unwrap_or(ErrorCode::HashMismatch))?;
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
             ORDER BY created_at DESC LIMIT ?",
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

    fn ensure_unicast_session(&self, project_id: &str, to: &str) -> Result<(), ErrorCode> {
        let Ok(state) = self.peer.state.lock() else {
            return Err(ErrorCode::NotPaired);
        };
        let Some(session) = state.sessions.get(to) else {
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
        let Ok(mut state) = self.peer.state.lock() else {
            return Err(ErrorCode::NotPaired);
        };
        let Some(session) = state.sessions.get_mut(to) else {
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
        let peers = self.established_peers_for(project_id);
        let mut queued = 0usize;
        for peer in peers {
            let sealed = match self.seal_for(project_id, &peer, body) {
                Ok(Some(sealed)) => sealed,
                Ok(None) => continue,
                Err(ErrorCode::PeerRevoked) => continue,
                Err(code) => return Err(code),
            };
            let bytes = match serde_json::to_vec(&sealed) {
                Ok(bytes) => bytes,
                Err(_) => return Err(ErrorCode::HashMismatch),
            };
            let msg_id = format!(
                "{}-{}-{}",
                self.device_fp,
                sealed.header.seq,
                peerpact_store::now_ms()
            );
            if let Err(err) = self
                .store
                .enqueue_to(&msg_id, project_id, Some(&peer), &bytes)
                .await
            {
                return Err(err.code().unwrap_or(ErrorCode::HashMismatch));
            }
            let _saved = self.save_peer_session(&peer).await;
            queued = queued.saturating_add(1);
        }
        if queued > 0 {
            let _flushed = self.flush_outbox().await;
        }
        Ok(queued)
    }

    /// Seal `body` for one specific established peer and queue it in the outbox.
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
        let Some(sealed) = self.seal_for(project_id, peer_fp, body)? else {
            return Err(ErrorCode::NotPaired);
        };
        let bytes = serde_json::to_vec(&sealed).map_err(|_| ErrorCode::HashMismatch)?;
        let msg_id = format!(
            "{}-{}-{}",
            self.device_fp,
            sealed.header.seq,
            peerpact_store::now_ms()
        );
        self.store
            .enqueue_to(&msg_id, project_id, Some(peer_fp), &bytes)
            .await
            .map_err(|err| err.code().unwrap_or(ErrorCode::HashMismatch))?;
        let _saved = self.save_peer_session(peer_fp).await;
        let _flushed = self.flush_outbox().await;
        Ok(true)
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
        let Some(peer_session) = state.sessions.get(peer_fp) else {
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
    /// Returns [`ErrorCode::NotPaired`] / [`ErrorCode::PeerRevoked`] when no
    /// active session exists for `peer_fp`.
    pub async fn initiate_hello_rekey(
        &self,
        project_id: &str,
        peer_fp: &str,
    ) -> Result<bool, ErrorCode> {
        let peer_fp_parsed = Fingerprint::parse(peer_fp).map_err(|_| ErrorCode::NotPaired)?;
        let handshake = InitiatorHandshake::start(&self.identity, &peer_fp_parsed);
        let eph_hex = hex::encode(handshake.public_key());
        let nonce_id = Identity::generate();
        let nonce = hex::encode(&nonce_id.fingerprint().as_bytes()[..4]);
        let msg = format!(
            "peerpact-hello-v2:init:{nonce}:{project_id}:{}:{eph_hex}",
            self.device_fp
        );
        let sig_hex = hex::encode(self.identity.sign(msg.as_bytes()));
        {
            let Ok(mut state) = self.peer.state.lock() else {
                return Err(ErrorCode::NotPaired);
            };
            state
                .pending_hello
                .insert((peer_fp.to_owned(), nonce.clone()), handshake);
        }
        let frame = PeerFrame::Hello {
            project_id: project_id.to_owned(),
            ephemeral_key: eph_hex,
            signature: format!("v2:init:{nonce}:{sig_hex}"),
        };
        self.send_frame_to(project_id, peer_fp, &frame).await
    }

    /// Answer an inbound `v2:init` `PeerFrame::Hello`, returning the signed
    /// `v2:reply` frame and installing + persisting the derived ephemeral session
    /// (with `direction_for_pair(own_fp, sender_fp)`) after sending the reply.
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
        let (peer_pub, role, stored_project) = self.pinned_peer_identity(sender_fp)?;
        let responder =
            ResponderHandshake::answer(&self.identity, &peer_pub.fingerprint, peer_eph_bytes)
                .map_err(|_| ErrorCode::HashMismatch)?;
        let reply_eph_hex = hex::encode(responder.public_key());
        let session = responder.finish().map_err(|_| ErrorCode::HashMismatch)?;
        let mut snap = session.snapshot();
        snap.send = direction_for_pair(&self.fingerprint(), &peer_pub.fingerprint);
        let aligned_session = Session::from_snapshot(&snap);

        let reply_msg = format!(
            "peerpact-hello-v2:reply:{nonce}:{project_id}:{}:{reply_eph_hex}",
            self.device_fp
        );
        let reply_sig = hex::encode(self.identity.sign(reply_msg.as_bytes()));
        let reply_frame = PeerFrame::Hello {
            project_id: project_id.to_owned(),
            ephemeral_key: reply_eph_hex,
            signature: format!("v2:reply:{nonce}:{reply_sig}"),
        };
        // Send reply under the current active session before switching keys so the
        // initiator can open the reply with its current session.
        if let Err(code) = self
            .send_frame_to(project_id, sender_fp, &reply_frame)
            .await
        {
            tracing::debug!(code = code.as_str(), "hello reply frame stayed in outbox");
        }

        let target_project = if project_id.is_empty() {
            stored_project.as_str()
        } else {
            project_id
        };
        self.install_persisted_session(&peer_pub, target_project, &role, aligned_session);
        self.save_peer_session(sender_fp).await?;
        Ok(())
    }

    /// Complete an inbound `v2:reply` `PeerFrame::Hello` for a pending handshake,
    /// installing and persisting the derived ephemeral session without replying.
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
        let (peer_pub, role, stored_project) = self.pinned_peer_identity(sender_fp)?;
        let handshake = {
            let Ok(mut state) = self.peer.state.lock() else {
                return Err(ErrorCode::NotPaired);
            };
            state
                .pending_hello
                .remove(&(sender_fp.to_owned(), nonce.to_owned()))
        }
        .ok_or(ErrorCode::NotPaired)?;

        let session = handshake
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
        self.install_persisted_session(&peer_pub, target_project, &role, aligned_session);
        self.save_peer_session(sender_fp).await?;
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
        if self.kill_switch.is_engaged() {
            return Err(ErrorCode::Killed);
        }
        let sender = frame.header.sender.clone();
        let own = self.fingerprint();
        // The cipher and the pin are read under the lock, then the lock is dropped
        // before any await. `Session` is not `Clone`, so the opened result is what
        // leaves the critical section — never the guard.
        let (opened, role_str, session_project) = {
            let Ok(mut state) = self.peer.state.lock() else {
                return Err(ErrorCode::NotPaired);
            };
            let Some(session) = state.sessions.get_mut(&sender) else {
                return Err(ErrorCode::NotPaired);
            };
            let peer_identity = session.identity.clone();
            let session_state = session.state;
            let role_str = session.role.clone();
            let session_project = session.project_id.clone();
            let Some(cipher) = session.session.as_mut() else {
                return Err(match session_state {
                    SessionState::Revoked => ErrorCode::PeerRevoked,
                    _ => ErrorCode::NotPaired,
                });
            };
            let opened = open_frame(cipher, session_state, &peer_identity, &own, frame)?;
            (opened, role_str, session_project)
        };
        if let Err(code) = self.save_peer_session(&sender).await {
            tracing::debug!(
                code = code.as_str(),
                sender = %sender,
                "failed to persist peer session after opening frame"
            );
        }
        let auth_res = PeerRole::parse(&role_str).and_then(|role| {
            authorize(
                role,
                &opened.body,
                &opened.header.project_id,
                &session_project,
                &self.kill_switch,
            )
        });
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
                tracing::warn!(error = %err, sender = %sender, "failed to record denied frame audit");
            }
            return Err(code);
        }
        if !matches!(opened.body, PeerFrame::Hello { .. }) {
            self.rate_limiter
                .admit(&sender, &session_project, peerpact_store::now_ms())
                .map_err(|_| ErrorCode::RateLimited)?;
        }
        sync::apply(self, &sender, &opened.body).await
    }

    /// Send every due outbox row through the installed sink.
    ///
    /// Returns how many rows were acknowledged. A row whose submit fails is left
    /// unacked and its `next_attempt_at` is pushed forward, so one dead peer cannot
    /// spin the loop or block the rows behind it.
    pub async fn flush_outbox(&self) -> usize {
        use sqlx::Row;
        if self.kill_switch.guard().is_err() {
            return 0;
        }
        let _flush_guard = self.peer.outbox_flush_lock.lock().await;
        if self.kill_switch.guard().is_err() {
            return 0;
        }
        // Clone the `Arc` out and drop the guard before the first await: holding a
        // `std::sync::MutexGuard` across an await is the deadlock this repo forbids.
        let Ok(sink) = self.peer.sink.lock().map(|guard| guard.clone()) else {
            return 0;
        };
        let Some(sink) = sink else {
            return 0;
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
            "SELECT msg_id, project_id, peer_fp, frame_blob FROM outbox
             WHERE acked_at IS NULL AND next_attempt_at <= ?
             ORDER BY created_at LIMIT 64",
        )
        .bind(now)
        .fetch_all(self.store.pool())
        .await;
        let Ok(rows) = rows else {
            return 0;
        };
        let mut skip_peers: HashSet<String> = self
            .peer
            .outbox_retry_until_ms
            .lock()
            .map(|guard| {
                guard
                    .iter()
                    .filter(|(_, &until)| now < until)
                    .map(|(fp, _)| fp.clone())
                    .collect()
            })
            .unwrap_or_default();
        let mut sent = 0usize;
        for row in rows {
            let Ok(msg_id) = row.try_get::<String, _>("msg_id") else {
                continue;
            };
            let project_id: String = row.try_get("project_id").unwrap_or_default();
            let Ok(Some(to)) = row.try_get::<Option<String>, _>("peer_fp") else {
                continue;
            };
            if skip_peers.contains(&to) {
                continue;
            }
            let Ok(frame) = row.try_get::<Vec<u8>, _>("frame_blob") else {
                continue;
            };
            match sink.submit(&project_id, &to, &frame).await {
                Ok(()) => {
                    let _acked = self.store.ack(&msg_id).await;
                    if let Ok(mut cooldowns) = self.peer.outbox_retry_until_ms.lock() {
                        cooldowns.remove(&to);
                    }
                    sent = sent.saturating_add(1);
                }
                Err(code) => {
                    tracing::debug!(code = code.as_str(), peer = %to, "outbox row will be retried");
                    let fail_now = peerpact_store::now_ms();
                    let next = fail_now.saturating_add(1_000);
                    if let Ok(mut cooldowns) = self.peer.outbox_retry_until_ms.lock() {
                        if cooldowns.len() > 256 {
                            cooldowns.retain(|_, &mut until| until > fail_now);
                        }
                        cooldowns.insert(to.clone(), next);
                    }
                    skip_peers.insert(to);
                    let _deferred = self.store.record_attempt(&msg_id, next).await;
                }
            }
        }
        sent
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
                if let Ok(mut state) = self.peer.state.lock() {
                    state.host_request = None;
                    state.codes.remove(&spent_code);
                    state.code_roles.remove(&spent_code);
                }
                let _cleared = self.clear_local_key(KEY_PAIR_HOST_REQUEST).await;
                let _persisted = self.persist_host_sessions().await;
                let fingerprint = established.peer.fingerprint.to_hex();
                self.install_session(
                    &established.peer,
                    &request.project_id,
                    &established.role,
                    established.session,
                );
                if let Err(code) = self.save_peer_session(&fingerprint).await {
                    tracing::warn!(
                        code = code.as_str(),
                        peer = %fingerprint,
                        "failed to persist host peer session"
                    );
                }
                self.record_peer(
                    &request.project_id,
                    &established.peer,
                    &established.trust_state,
                    &established.role,
                    request.display_name.as_deref(),
                    request.github_username.as_deref(),
                )
                .await;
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

    pub(crate) async fn channel_subscription_state(
        &self,
        project_id: &str,
        channel: &str,
    ) -> Option<String> {
        self.store
            .get_local(&format!("channel_sub.{project_id}.{channel}"))
            .await
            .ok()
            .flatten()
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
                for fp in fps {
                    push_unique(format!("@{fp}"));
                }
            }
        }
        resolved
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
                let raw = text[start..end].trim_end_matches('.');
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
    if role == PeerRole::Observer && !matches!(frame, PeerFrame::Hello { .. }) {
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
            node_a.install_persisted_session(&pub_b, "p1", "collaborator", sess_a);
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
                        thread_id: None,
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
        node_b.install_persisted_session(&pub_a, "p1", "collaborator", sess_b);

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
                    thread_id: None,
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

        node_a.install_persisted_session(&pub_b, "p1", "collaborator", sess_a);
        node_b.install_persisted_session(&pub_a, "p1", "collaborator", sess_b);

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
            thread_id: None,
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
        node_b.install_persisted_session(&pub_a, "p1", "observer", sess_b);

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
            thread_id: None,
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
                thread_id: None,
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
            thread_id: None,
        };
        let s31 = seal_frame(&mut sess_a, &id_a, &fp_b, "p1", 33, 2000, &msg_31).unwrap();
        assert_eq!(
            node_b.handle_inbound_frame(&s31).await.unwrap_err(),
            ErrorCode::RateLimited
        );
        let _ = pub_b;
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
                    &json!({"task_id": t2, "evidence": "ok"})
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

        node_a.install_persisted_session(&pub_b, "p-tel", "collaborator", sess_a);
        node_b.install_persisted_session(&pub_a, "p-tel", "collaborator", sess_b);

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
}
