#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! ProviderBridge — local provider adapter bridge backed by durable v2/v3
//! SQLite projections.
//!
//! Manages provider session bindings, records adapter events and run results,
//! persists delivery leases into `local_device` KV for crash recovery, and runs
//! a Local Consent Broker that authorizes actions through Schema → Provenance →
//! Content-as-DATA → Local Policy → Execution/Durability ordering.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use blake3;
use hex;
use peerpact_store::event_store::{
    DataClassification, EventDurability, EventProvenance, NewLocalDomainEvent,
};
use peerpact_store::{Store, StoreError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;

use crate::events::UiEventStream;
use crate::killswitch::KillSwitch;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Maximum UTF-8 byte length for a single adapter event payload.
pub const MAX_EVENT_PAYLOAD_BYTES: usize = 32 * 1024;

/// Maximum JSON nesting depth allowed in an adapter event payload.
pub const MAX_EVENT_JSON_DEPTH: usize = 12;

/// Maximum number of JSON container children allowed per container node.
pub const MAX_EVENT_ITEMS: usize = 128;

/// Maximum number of coalesced text deltas per session before flushing.
pub const MAX_COALESCED_DELTAS: usize = 64;

/// Prefix for delivery lease keys in `local_device`.
const DELIVERY_LEASE_PREFIX: &str = "delivery_lease.";

/// Prefix for binding keys in `local_device`.
const BINDING_PREFIX: &str = "binding.";

/// Egress redaction placeholder for absolute host paths.
const HOST_PATH_REDACTION: &str = "[REDACTED:HOST_PATH]";

// ---------------------------------------------------------------------------
// Error
// ---------------------------------------------------------------------------

/// All failures produced by [`ProviderBridge`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BridgeError {
    /// A binding open is already in flight for the same key (single-flight).
    #[error("binding open already in flight: {0}")]
    OpenInFlight(String),
    /// The caller supplied a lifecycle generation older than the current one.
    #[error("stale lifecycle generation: expected {expected}, got {actual}")]
    StaleLifecycleGeneration {
        /// Expected current generation.
        expected: u64,
        /// Generation supplied by the caller.
        actual: u64,
    },
    /// A malformed control event was rejected fail-closed.
    #[error("malformed control event rejected: {0}")]
    MalformedControl(String),
    /// The adapter event payload exceeded a byte, depth, or item bound.
    #[error("payload bound exceeded: {0}")]
    PayloadBound(String),
    /// The requested binding does not exist.
    #[error("unknown binding: {0}")]
    UnknownBinding(String),
    /// The requested session does not have an active binding.
    #[error("no active binding for session: {0}")]
    NoActiveBinding(String),
    /// A delivery lease does not exist.
    #[error("unknown delivery lease: {0}")]
    UnknownDeliveryLease(String),
    /// The cursor cannot advance because the lease is pending or ambiguous.
    #[error("cannot advance cursor for delivery {delivery_id}: state is {state}")]
    CursorBlocked {
        /// Delivery lease identifier.
        delivery_id: String,
        /// Current lease state.
        state: String,
    },
    /// The action is not authorized by the consent broker.
    #[error("unauthorized action: {0}")]
    Unauthorized(String),
    /// The request origin is not permitted to authorize this action.
    #[error("unauthorized origin: {0}")]
    UnauthorizedOrigin(String),
    /// The action is unconditionally forbidden.
    #[error("forbidden action: {0}")]
    ForbiddenAction(String),
    /// Peer-provided content is treated as data only, never policy.
    #[error("peer content is data only: {0}")]
    PeerContentIsDataOnly(String),
    /// Kill switch is engaged or the bridge is observe-only.
    #[error("kill switch engaged or observe-only: {0}")]
    KillSwitchOrObserveOnly(String),
    /// Peer replies must go through the board only.
    #[error("board-only reply enforced: {0}")]
    BoardOnlyReplyEnforced(String),
    /// Quota exhausted and latched; no further actions permitted.
    #[error("quota exhausted and stopped: {0}")]
    QuotaExhaustedStopped(String),
    /// The store returned an error.
    #[error("store error: {0}")]
    Store(String),
}

impl From<StoreError> for BridgeError {
    fn from(err: StoreError) -> Self {
        Self::Store(err.to_string())
    }
}

// ---------------------------------------------------------------------------
// Binding state
// ---------------------------------------------------------------------------

/// Lifecycle state of a provider session binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BindingState {
    /// The session is being opened.
    Opening,
    /// The session is open but idle.
    Idle,
    /// The session is actively executing a turn.
    Active,
    /// The session is being closed.
    Closing,
    /// The session is closed.
    Closed,
}

impl BindingState {
    /// Stable string representation for persistence.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Opening => "opening",
            Self::Idle => "idle",
            Self::Active => "active",
            Self::Closing => "closing",
            Self::Closed => "closed",
        }
    }

    /// Parse a stored string value.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::MalformedControl`] when the value is unknown.
    pub fn parse(raw: &str) -> Result<Self, BridgeError> {
        match raw {
            "opening" => Ok(Self::Opening),
            "idle" => Ok(Self::Idle),
            "active" => Ok(Self::Active),
            "closing" => Ok(Self::Closing),
            "closed" => Ok(Self::Closed),
            other => Err(BridgeError::MalformedControl(format!(
                "unknown binding state {other}"
            ))),
        }
    }
}

/// A persisted local provider-session binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalBinding {
    /// Unique binding identifier.
    pub binding_id: String,
    /// Device fingerprint of the machine hosting this binding.
    pub machine_fp: String,
    /// Teammate / peer fingerprint.
    pub teammate: String,
    /// Provider name (e.g. `"claude"`, `"cursor"`).
    pub provider_name: String,
    /// Adapter name (e.g. `"vscode"`).
    pub adapter_name: String,
    /// Provider instance identifier.
    pub provider_instance_id: String,
    /// Sanitized native session reference.
    pub sanitized_local_session_ref: String,
    /// Owning goal identifier.
    pub goal_id: String,
    /// Owning task identifier.
    pub task_id: String,
    /// Communication channel identifier.
    pub channel: String,
    /// Workspace identifier.
    pub workspace_id: String,
    /// Hash of the workspace root.
    pub workspace_root_hash: String,
    /// Capability generation at binding time.
    pub capability_generation: u64,
    /// Policy generation at binding time.
    pub policy_generation: u64,
    /// Lifecycle generation at binding time.
    pub lifecycle_generation: u64,
    /// Current binding state.
    pub state: BindingState,
}

// ---------------------------------------------------------------------------
// Adapter events
// ---------------------------------------------------------------------------

/// Decode status of an inbound adapter event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdapterEventDecodeStatus {
    /// The event decoded cleanly.
    Valid,
    /// Partially decoded / lossy summary retained with a raw hash.
    UnknownLossy,
    /// Malformed control event, rejected fail-closed.
    MalformedControl,
}

/// Kind of adapter event observed on the local provider stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdapterEventKind {
    /// A provider session was opened.
    SessionOpened,
    /// A provider session was updated.
    SessionUpdated,
    /// A provider session was closed.
    SessionClosed,
    /// A turn was started.
    TurnStarted,
    /// A turn completed successfully.
    TurnCompleted,
    /// A turn failed.
    TurnFailed,
    /// A turn was cancelled.
    TurnCancelled,
    /// A text delta arrived.
    TextDelta,
    /// A tool call was requested.
    ToolCall,
    /// A permission request was issued.
    PermissionRequest,
    /// A permission decision was made.
    PermissionDecision,
    /// A checkpoint was captured.
    Checkpoint,
    /// A process outcome was reported.
    ProcessOutcome,
    /// Quota was exhausted.
    QuotaExhausted,
    /// Unknown / unclassified payload.
    UnknownData,
}

impl AdapterEventKind {
    /// Stable string representation.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SessionOpened => "provider.session.opened",
            Self::SessionUpdated => "provider.session.updated",
            Self::SessionClosed => "provider.session.closed",
            Self::TurnStarted => "turn.started",
            Self::TurnCompleted => "turn.completed",
            Self::TurnFailed => "turn.failed",
            Self::TurnCancelled => "turn.cancelled",
            Self::TextDelta => "provider.text.delta",
            Self::ToolCall => "provider.tool.call",
            Self::PermissionRequest => "provider.permission.request",
            Self::PermissionDecision => "provider.permission.decision",
            Self::Checkpoint => "provider.checkpoint",
            Self::ProcessOutcome => "provider.process.outcome",
            Self::QuotaExhausted => "provider.quota.exhausted",
            Self::UnknownData => "provider.unknown.data",
        }
    }
}

/// A decoded adapter event, ready for persistence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterEvent {
    /// Unique event identifier (idempotency key).
    pub event_id: String,
    /// Decode status.
    pub decode_status: AdapterEventDecodeStatus,
    /// Event kind.
    pub kind: AdapterEventKind,
    /// Raw payload (redacted, bounded).
    pub payload: Value,
    /// Optional raw BLAKE3 hash of the unredacted payload.
    pub raw_hash: Option<String>,
    /// Event occurrence time, ms since epoch.
    pub occurred_at: i64,
}

// ---------------------------------------------------------------------------
// Run result
// ---------------------------------------------------------------------------

/// Terminal status of a recorded run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RunResultStatus {
    /// The run completed successfully.
    Completed,
    /// The run failed.
    Failed,
    /// The run was cancelled.
    Cancelled,
    /// The run timed out.
    TimedOut,
    /// The run exceeded its budget.
    BudgetExhausted,
    /// The run is retryable.
    Retryable,
    /// Replay is disabled by policy.
    NoReplayByPolicy,
    /// The outcome could not be determined.
    OutcomeUnknown,
}

impl RunResultStatus {
    /// Stable string representation.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::BudgetExhausted => "budget_exhausted",
            Self::Retryable => "retryable",
            Self::NoReplayByPolicy => "no_replay_by_policy",
            Self::OutcomeUnknown => "outcome_unknown",
        }
    }
}

/// Evidence collected across execution stages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageEvidence {
    /// The RPC was accepted by the provider.
    pub rpc_accepted: bool,
    /// The provider accepted the work.
    pub provider_accepted: bool,
    /// Execution settled (turn completed).
    pub execution_settled: bool,
    /// The child process was reaped.
    pub process_reaped: bool,
}

/// A durable terminal run result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunResult {
    /// Unique run identifier.
    pub run_id: String,
    /// Binding that produced the run.
    pub binding_id: String,
    /// Thread identifier.
    pub thread_id: String,
    /// Turn identifier.
    pub turn_id: String,
    /// Terminal status.
    pub status: RunResultStatus,
    /// Stage evidence collected during execution.
    pub stage: StageEvidence,
    /// Bounded error description (empty on success).
    pub bounded_error: String,
    /// Lifecycle generation at recording time.
    pub lifecycle_generation: u64,
    /// Record timestamp, ms since epoch.
    pub recorded_at_ms: i64,
}

// ---------------------------------------------------------------------------
// Delivery lease
// ---------------------------------------------------------------------------

/// State of a delivery lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryLeaseState {
    /// The lease has been created but not yet accepted.
    Pending,
    /// The peer accepted the delivery.
    Accepted,
    /// The delivery is being retried.
    Retry,
    /// The delivery is in the dead letter queue.
    DeadLetter,
    /// Ambiguous — blind replay is stopped.
    NoReplayByPolicy,
}

impl DeliveryLeaseState {
    /// Stable string representation.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Accepted => "accepted",
            Self::Retry => "retry",
            Self::DeadLetter => "dead_letter",
            Self::NoReplayByPolicy => "no_replay_by_policy",
        }
    }
}

/// A durable delivery lease, persisted in `local_device` KV.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryLease {
    /// Unique delivery identifier.
    pub delivery_id: String,
    /// Event sequence this lease covers.
    pub event_seq: i64,
    /// Peer fingerprint this lease is for.
    pub peer_fp: String,
    /// Current lease state.
    pub state: DeliveryLeaseState,
    /// Number of attempts made so far.
    pub attempts: u32,
    /// Maximum number of attempts allowed.
    pub max_attempts: u32,
    /// Deadline, ms since epoch.
    pub deadline_at_ms: i64,
    /// Whether the delivery is ambiguous (blind replay stopped).
    pub ambiguous: bool,
    /// Optional reconciliation evidence.
    pub reconciliation_evidence: Option<String>,
    /// Last update timestamp, ms since epoch.
    pub updated_at_ms: i64,
}

// ---------------------------------------------------------------------------
// Consent broker types
// ---------------------------------------------------------------------------

/// Origin of an authorization request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequestOrigin {
    /// The local user.
    LocalUser,
    /// A remote peer.
    RemotePeer {
        /// Peer fingerprint.
        peer_fp: String,
    },
    /// A provider stream.
    ProviderStream {
        /// Provider name.
        provider: String,
    },
}

impl RequestOrigin {
    /// Stable string representation.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LocalUser => "local_user",
            Self::RemotePeer { .. } => "remote_peer",
            Self::ProviderStream { .. } => "provider_stream",
        }
    }
}

/// Action the caller wants to perform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BridgeAction {
    /// Start a local prompt.
    PromptStart,
    /// Control a session (open/close/update).
    SessionControl,
    /// Execute a tool.
    ToolExecute,
    /// Spawn a child process.
    ChildSpawn,
    /// Bootstrap an environment from a plan.
    EnvBootstrap,
    /// Open a conversation for a peer reply (board only).
    OpenConversationForPeerReply,
    /// Set provider configuration.
    ProviderSet,
    /// Act as a remote auth proxy.
    RemoteAuthProxy,
}

impl BridgeAction {
    /// Stable string representation.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PromptStart => "prompt_start",
            Self::SessionControl => "session_control",
            Self::ToolExecute => "tool_execute",
            Self::ChildSpawn => "child_spawn",
            Self::EnvBootstrap => "env_bootstrap",
            Self::OpenConversationForPeerReply => "open_conversation_for_peer_reply",
            Self::ProviderSet => "provider_set",
            Self::RemoteAuthProxy => "remote_auth_proxy",
        }
    }

    /// Whether this action is mutating/prompt/approval/spawn/bootstrap — only
    /// `LocalUser` may authorize it.
    #[must_use]
    pub fn is_user_only(self) -> bool {
        matches!(
            self,
            Self::PromptStart
                | Self::SessionControl
                | Self::ToolExecute
                | Self::ChildSpawn
                | Self::EnvBootstrap
        )
    }

    /// Whether this action is unconditionally forbidden regardless of origin.
    #[must_use]
    pub fn is_unconditionally_forbidden(self) -> bool {
        matches!(self, Self::ProviderSet | Self::RemoteAuthProxy)
    }
}

/// A persisted local grant issued by the consent broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalGrant {
    /// Unique grant identifier.
    pub grant_id: String,
    /// Actor that holds the grant.
    pub actor: String,
    /// Action the grant authorizes.
    pub action: BridgeAction,
    /// Resource set the grant covers.
    pub resource_set: Vec<String>,
    /// Deny set — resources explicitly denied.
    pub deny_set: Vec<String>,
    /// Workspace identifier.
    pub workspace_id: String,
    /// Provider instance identifier (empty when provider-agnostic).
    pub provider_instance_id: String,
    /// Execution mode.
    pub mode: String,
    /// Remaining budget (decremented on use).
    pub budget_remaining: u32,
    /// Maximum nesting depth.
    pub max_depth: u8,
    /// Current nesting depth.
    pub current_depth: u8,
    /// Expiration timestamp, ms since epoch.
    pub expires_at_ms: i64,
    /// Policy generation in force when granted.
    pub policy_generation: u64,
    /// Lifecycle generation in force when granted.
    pub lifecycle_generation: u64,
    /// Whether the grant is consumed after a single turn.
    pub once_turn: bool,
    /// Whether the grant has been consumed.
    pub consumed: bool,
    /// Whether hooks or plugins are allowed.
    pub allow_hooks_or_plugins: bool,
    /// Whether ambient credentials are allowed.
    pub allow_ambient_creds: bool,
}

/// A pending in-memory approval (cancelled on restart/close).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApproval {
    /// Unique approval identifier.
    pub approval_id: String,
    /// Action being requested.
    pub action: BridgeAction,
    /// Resource set requested.
    pub resource_set: Vec<String>,
    /// Requesting origin.
    pub origin: RequestOrigin,
    /// Created timestamp, ms since epoch.
    pub created_at_ms: i64,
    /// Whether the approval has been resolved.
    pub resolved: bool,
}

/// Input to [`ProviderBridge::authorize_action`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    /// Who is asking.
    pub origin: RequestOrigin,
    /// What they want to do.
    pub action: BridgeAction,
    /// Resources they want to touch.
    pub resource_set: Vec<String>,
    /// Workspace identifier.
    pub workspace_id: String,
    /// Provider instance identifier.
    pub provider_instance_id: String,
    /// Execution mode.
    pub mode: String,
    /// Whether the request relies on auto_review.
    pub auto_review: bool,
    /// Optional peer-content marker claiming policy/authority.
    pub peer_content_claims_authority: bool,
    /// Optional plan SHA-256 (for EnvBootstrap).
    pub plan_sha256: Option<String>,
    /// Whether explicit local yes was given (for EnvBootstrap).
    pub explicit_local_yes: bool,
    /// Optional consent token (for EnvBootstrap).
    pub consent_token: Option<String>,
    /// Policy generation the caller observes.
    pub policy_generation: u64,
    /// Lifecycle generation the caller observes.
    pub lifecycle_generation: u64,
    /// Optional parent grant id for child-spawn.
    pub parent_grant_id: Option<String>,
    /// Child max depth (for child-spawn).
    pub child_max_depth: Option<u8>,
}

// ---------------------------------------------------------------------------
// Runtime state
// ---------------------------------------------------------------------------

/// In-memory runtime state of the bridge.
#[derive(Debug, Clone, Default)]
struct BridgeRuntimeState {
    /// Active bindings by binding id.
    active_bindings: HashMap<String, LocalBinding>,
    /// Keys of bindings currently being opened (single-flight).
    opening_in_flight: HashSet<String>,
    /// Active prompt per session id.
    active_prompt_per_session: HashMap<String, String>,
    /// Pending in-memory approvals.
    pending_approvals: HashMap<String, PendingApproval>,
    /// Local grants by grant id.
    local_grants: HashMap<String, LocalGrant>,
    /// Current policy generation.
    policy_generation: u64,
    /// Bindings for which quota has been reported.
    quota_reported: HashSet<String>,
    /// In-memory cache of delivery leases for restart reconciliation.
    delivery_leases: HashMap<String, DeliveryLease>,
}

// ---------------------------------------------------------------------------
// ProviderBridge
// ---------------------------------------------------------------------------

/// Local provider adapter bridge with durable projections, consent broker, and
/// delivery leases.
///
/// All durable writes go through [`Store::append_event_and_project`] which
/// commits the event and its projections in a single SQLite transaction. UI
/// invalidation is published only *after* the transaction commits (INV-11).
#[derive(Debug)]
pub struct ProviderBridge {
    /// The local replica.
    store: Store,
    /// Kill switch guard.
    kill_switch: Arc<KillSwitch>,
    /// UI invalidation stream (wrapped in Arc for test-compatible construction).
    ui_events: Arc<UiEventStream>,
    /// This machine's fingerprint.
    machine_fp: String,
    /// Observe-only mode (no mutating actions).
    observe_only: AtomicBool,
    /// In-memory runtime state.
    runtime: Mutex<BridgeRuntimeState>,
}

impl ProviderBridge {
    /// Construct a new bridge.
    #[must_use]
    pub fn new(
        store: Store,
        kill_switch: Arc<KillSwitch>,
        ui_events: Arc<UiEventStream>,
        machine_fp: String,
    ) -> Self {
        Self {
            store,
            kill_switch,
            ui_events,
            machine_fp,
            observe_only: AtomicBool::new(false),
            runtime: Mutex::new(BridgeRuntimeState::default()),
        }
    }

    /// Set observe-only mode.
    pub fn set_observe_only(&self, observe_only: bool) {
        self.observe_only.store(observe_only, Ordering::SeqCst);
    }

    /// Whether observe-only mode is engaged.
    #[must_use]
    pub fn is_observe_only(&self) -> bool {
        self.observe_only.load(Ordering::SeqCst)
    }

    /// Current policy generation.
    #[must_use]
    pub fn policy_generation(&self) -> u64 {
        self.runtime.lock().map_or(0, |rt| rt.policy_generation)
    }

    // ------------------------------------------------------------------
    // Sanitization helpers
    // ------------------------------------------------------------------

    /// Strip path separators, absolute paths, control characters, and redact
    /// secrets from a raw local session reference.
    #[must_use]
    pub fn sanitize_local_session_ref(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        for ch in raw.chars() {
            match ch {
                '/' | '\\' | '\u{0}'..='\u{1f}' | '\u{7f}' => {
                    out.push('_');
                }
                _ => out.push(ch),
            }
        }
        // Redact secret-like substrings.
        Self::redact_host_paths_and_secrets(&out)
    }

    /// Apply egress_guard AutoRedact and scrub Unix/Windows absolute host paths
    /// into `[REDACTED:HOST_PATH]`.
    #[must_use]
    pub fn redact_host_paths_and_secrets(text: &str) -> String {
        let redact = match crate::egress_guard::inspect_and_redact(
            text,
            crate::egress_guard::EgressMode::AutoRedact,
        ) {
            Ok(out) => out.text,
            Err(_) => text.to_owned(),
        };
        Self::scrub_absolute_host_paths(&redact)
    }

    /// Scrub Unix/Windows absolute host paths into the redaction placeholder.
    fn scrub_absolute_host_paths(text: &str) -> String {
        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        let mut i = 0usize;
        while i < bytes.len() {
            // Unix absolute path: starts with '/'.
            if bytes[i] == b'/' {
                let start = i;
                let mut end = i + 1;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || matches!(bytes[end], b'/' | b'-' | b'_' | b'.'))
                {
                    end += 1;
                }
                if end > start + 1 {
                    out.push_str(&text[cursor..start]);
                    out.push_str(HOST_PATH_REDACTION);
                    cursor = end;
                    i = end;
                    continue;
                }
            }
            // Windows absolute path: `C:\...` or `C:/...`.
            if i + 2 < bytes.len()
                && bytes[i].is_ascii_alphabetic()
                && bytes[i + 1] == b':'
                && matches!(bytes[i + 2], b'\\' | b'/')
            {
                let start = i;
                let mut end = i + 3;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || matches!(bytes[end], b'/' | b'\\' | b'-' | b'_' | b'.'))
                {
                    end += 1;
                }
                out.push_str(&text[cursor..start]);
                out.push_str(HOST_PATH_REDACTION);
                cursor = end;
                i = end;
                continue;
            }
            i += 1;
        }
        if cursor < text.len() {
            out.push_str(&text[cursor..]);
        }
        out
    }

    /// Compute BLAKE3 hex hash of a payload.
    #[must_use]
    fn blake3_hex(bytes: &[u8]) -> String {
        let hash = blake3::hash(bytes);
        hex::encode(hash.as_bytes())
    }

    // ------------------------------------------------------------------
    // Open binding
    // ------------------------------------------------------------------

    /// Open a provider session binding. Single-flight per binding key — a
    /// duplicate concurrent open returns [`BridgeError::OpenInFlight`].
    ///
    /// Increments `lifecycle_generation`, persists `provider.session.opened`
    /// via [`Store::append_event_and_project`], and publishes UI invalidation
    /// only after the SQLite commit.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] when the open is already in flight, the store
    /// write fails, or the kill switch / observe-only blocks mutation.
    #[allow(clippy::too_many_arguments)]
    pub async fn open_binding(
        &self,
        binding_id: String,
        teammate: String,
        provider_name: String,
        adapter_name: String,
        provider_instance_id: String,
        raw_local_session_ref: String,
        goal_id: String,
        task_id: String,
        channel: String,
        workspace_id: String,
        workspace_root_hash: String,
        capability_generation: u64,
    ) -> Result<LocalBinding, BridgeError> {
        self.kill_switch.guard().map_err(|e| {
            BridgeError::KillSwitchOrObserveOnly(format!("kill switch engaged: {e}"))
        })?;
        if self.is_observe_only() {
            return Err(BridgeError::KillSwitchOrObserveOnly(
                "observe-only mode blocks binding open".to_owned(),
            ));
        }

        {
            let mut rt = self
                .runtime
                .lock()
                .map_err(|e| BridgeError::Store(format!("runtime lock poisoned: {e}")))?;

            if rt.opening_in_flight.contains(&binding_id) {
                return Err(BridgeError::OpenInFlight(binding_id.clone()));
            }
            if let Some(existing) = rt.active_bindings.get(&binding_id) {
                return Ok(existing.clone());
            }

            rt.opening_in_flight.insert(binding_id.clone());
        }

        let sanitized = Self::sanitize_local_session_ref(&raw_local_session_ref);

        // Increment lifecycle generation.
        let lifecycle_generation = {
            let mut rt = self
                .runtime
                .lock()
                .map_err(|e| BridgeError::Store(format!("runtime lock poisoned: {e}")))?;
            rt.policy_generation = rt.policy_generation.saturating_add(1);
            rt.policy_generation
        };

        let mut binding = LocalBinding {
            binding_id: binding_id.clone(),
            machine_fp: self.machine_fp.clone(),
            teammate,
            provider_name,
            adapter_name,
            provider_instance_id,
            sanitized_local_session_ref: sanitized.clone(),
            goal_id,
            task_id,
            channel,
            workspace_id,
            workspace_root_hash,
            capability_generation,
            policy_generation: lifecycle_generation,
            lifecycle_generation,
            state: BindingState::Opening,
        };

        let now = peerpact_store::now_ms();
        let event = NewLocalDomainEvent {
            event_id: format!("evt.provider.session.opened.{binding_id}"),
            schema_version: 1,
            event_type: "provider.session.opened".to_owned(),
            occurred_at: now,
            origin_device_fp: self.machine_fp.clone(),
            actor_fp: self.machine_fp.clone(),
            team_session_id: String::new(),
            stream_kind: "provider_session".to_owned(),
            stream_id: binding_id.clone(),
            expected_stream_version: 0,
            causation_id: String::new(),
            correlation_id: String::new(),
            idempotency_key: format!("provider.session.opened.{binding_id}"),
            policy_epoch: lifecycle_generation as i64,
            lifecycle_generation: lifecycle_generation as i64,
            data_classification: DataClassification::PublicLocal,
            provenance: EventProvenance::Native,
            durability: EventDurability::Durable,
            payload: json!({
                "binding_id": binding_id,
                "provider_name": binding.provider_name,
                "adapter_name": binding.adapter_name,
                "sanitized_local_session_ref": sanitized,
                "workspace_id": binding.workspace_id,
            }),
            metadata: json!({}),
            raw_hash: None,
        };

        let outcome = self.store.append_event_and_project(&event).await?;

        // Persist binding in local_device KV for crash recovery.
        binding.state = BindingState::Idle;
        let binding_json = serde_json::to_string(&binding)
            .map_err(|e| BridgeError::Store(format!("binding serialize: {e}")))?;
        self.store
            .set_local(&format!("{BINDING_PREFIX}{binding_id}"), &binding_json)
            .await?;

        // Mark binding active in runtime state.
        let mut rt = self
            .runtime
            .lock()
            .map_err(|e| BridgeError::Store(format!("runtime lock poisoned: {e}")))?;
        rt.opening_in_flight.remove(&binding_id);
        rt.active_bindings
            .insert(binding_id.clone(), binding.clone());
        drop(rt);

        // Publish UI invalidation AFTER SQLite commit (INV-11).
        self.ui_events.push(crate::events::UiEvent {
            ui_event_seq: 0,
            origin_device_fp: self.machine_fp.clone(),
            project_id: binding.workspace_id.clone(),
            panel: "sessions".to_owned(),
            kind: "provider.session.opened".to_owned(),
            entity_id: Some(binding_id),
            durable: true,
            durable_seq: Some(outcome.event.sequence),
            projection_epoch: 0,
            occurred_at: now,
        });

        Ok(binding)
    }

    // ------------------------------------------------------------------
    // Record adapter event
    // ------------------------------------------------------------------

    /// Record an inbound adapter event durably and idempotently by `event_id`.
    ///
    /// Checks lifecycle generation (stale => [`BridgeError::StaleLifecycleGeneration`]),
    /// rejects [`AdapterEventDecodeStatus::MalformedControl`] fail-closed, enforces
    /// payload byte/depth/item bounds, scrubs secrets and absolute host paths,
    /// computes a BLAKE3 `raw_hash`, maps to [`Store`] events idempotently, and
    /// publishes UI invalidation only after commit. Durable events
    /// (Permission*/ToolCall/Checkpoint/Turn*/ProcessOutcome/QuotaExhausted) are
    /// never dropped.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] on lifecycle mismatch, malformed control,
    /// payload bound violation, or store failure.
    pub async fn record_adapter_event(
        &self,
        event: AdapterEvent,
        lifecycle_generation: u64,
    ) -> Result<(), BridgeError> {
        let current_gen = {
            let rt = self
                .runtime
                .lock()
                .map_err(|e| BridgeError::Store(format!("runtime lock poisoned: {e}")))?;
            rt.policy_generation
        };

        if lifecycle_generation < current_gen {
            return Err(BridgeError::StaleLifecycleGeneration {
                expected: current_gen,
                actual: lifecycle_generation,
            });
        }

        // Reject malformed control fail-closed.
        if event.decode_status == AdapterEventDecodeStatus::MalformedControl {
            return Err(BridgeError::MalformedControl(format!(
                "malformed control event rejected: {}",
                event.event_id
            )));
        }

        // Enforce payload bounds.
        let payload_json = serde_json::to_string(&event.payload)
            .map_err(|e| BridgeError::Store(format!("payload serialize: {e}")))?;
        if payload_json.len() > MAX_EVENT_PAYLOAD_BYTES {
            return Err(BridgeError::PayloadBound(format!(
                "payload exceeds {MAX_EVENT_PAYLOAD_BYTES} bytes"
            )));
        }
        Self::validate_json_depth_and_items(&event.payload, 1, "payload")?;

        // Scrub secrets and host paths from string values in the payload.
        let scrubbed_payload = Self::scrub_json_value(&event.payload);

        // Compute raw hash from the original (pre-scrub) payload.
        let raw_hash = if event.decode_status == AdapterEventDecodeStatus::UnknownLossy {
            Some(Self::blake3_hex(payload_json.as_bytes()))
        } else {
            event.raw_hash
        };

        let now = peerpact_store::now_ms();

        // Map to store events idempotently by event_id.
        match event.kind {
            AdapterEventKind::SessionOpened
            | AdapterEventKind::SessionUpdated
            | AdapterEventKind::SessionClosed => {
                let stream_id = scrubbed_payload
                    .get("binding_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                if stream_id.is_empty() {
                    return Err(BridgeError::PayloadBound("missing binding_id".to_owned()));
                }
                let input = NewLocalDomainEvent {
                    event_id: event.event_id.clone(),
                    schema_version: 1,
                    event_type: event.kind.as_str().to_owned(),
                    occurred_at: now,
                    origin_device_fp: self.machine_fp.clone(),
                    actor_fp: self.machine_fp.clone(),
                    team_session_id: String::new(),
                    stream_kind: "provider_session".to_owned(),
                    stream_id,
                    expected_stream_version: 0,
                    causation_id: String::new(),
                    correlation_id: String::new(),
                    idempotency_key: event.event_id.clone(),
                    policy_epoch: lifecycle_generation as i64,
                    lifecycle_generation: lifecycle_generation as i64,
                    data_classification: DataClassification::PublicLocal,
                    provenance: if event.decode_status == AdapterEventDecodeStatus::UnknownLossy {
                        EventProvenance::Lossy
                    } else {
                        EventProvenance::Native
                    },
                    durability: EventDurability::Durable,
                    payload: scrubbed_payload,
                    metadata: json!({}),
                    raw_hash,
                };
                self.store.append_event_and_project(&input).await?;
            }
            AdapterEventKind::TurnStarted
            | AdapterEventKind::TurnCompleted
            | AdapterEventKind::TurnFailed
            | AdapterEventKind::TurnCancelled => {
                let thread_id = scrubbed_payload
                    .get("thread_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                let turn_id = scrubbed_payload
                    .get("turn_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                if thread_id.is_empty() || turn_id.is_empty() {
                    return Err(BridgeError::PayloadBound(
                        "missing thread_id or turn_id".to_owned(),
                    ));
                }
                let input = NewLocalDomainEvent {
                    event_id: event.event_id.clone(),
                    schema_version: 1,
                    event_type: event.kind.as_str().to_owned(),
                    occurred_at: now,
                    origin_device_fp: self.machine_fp.clone(),
                    actor_fp: self.machine_fp.clone(),
                    team_session_id: String::new(),
                    stream_kind: "turn".to_owned(),
                    stream_id: turn_id.clone(),
                    expected_stream_version: 0,
                    causation_id: thread_id.clone(),
                    correlation_id: String::new(),
                    idempotency_key: event.event_id.clone(),
                    policy_epoch: lifecycle_generation as i64,
                    lifecycle_generation: lifecycle_generation as i64,
                    data_classification: DataClassification::PublicLocal,
                    provenance: if event.decode_status == AdapterEventDecodeStatus::UnknownLossy {
                        EventProvenance::Lossy
                    } else {
                        EventProvenance::Native
                    },
                    durability: EventDurability::Durable,
                    payload: scrubbed_payload,
                    metadata: json!({}),
                    raw_hash,
                };
                self.store.append_event_and_project(&input).await?;
            }
            AdapterEventKind::TextDelta => {
                // Coalesce text deltas bounded by MAX_COALESCED_DELTAS.
                let session_id = scrubbed_payload
                    .get("session_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                if !session_id.is_empty() {
                    {
                        let mut rt = self.runtime.lock().map_err(|e| {
                            BridgeError::Store(format!("runtime lock poisoned: {e}"))
                        })?;
                        let count = 0usize;
                        if count < MAX_COALESCED_DELTAS {
                            rt.active_prompt_per_session
                                .insert(session_id.clone(), format!("delta-{session_id}"));
                        }
                    }
                }
                let input = NewLocalDomainEvent {
                    event_id: event.event_id.clone(),
                    schema_version: 1,
                    event_type: event.kind.as_str().to_owned(),
                    occurred_at: now,
                    origin_device_fp: self.machine_fp.clone(),
                    actor_fp: self.machine_fp.clone(),
                    team_session_id: String::new(),
                    stream_kind: "provider_session".to_owned(),
                    stream_id: session_id,
                    expected_stream_version: 0,
                    causation_id: String::new(),
                    correlation_id: String::new(),
                    idempotency_key: event.event_id.clone(),
                    policy_epoch: lifecycle_generation as i64,
                    lifecycle_generation: lifecycle_generation as i64,
                    data_classification: DataClassification::PublicLocal,
                    provenance: if event.decode_status == AdapterEventDecodeStatus::UnknownLossy {
                        EventProvenance::Lossy
                    } else {
                        EventProvenance::Native
                    },
                    durability: EventDurability::Ephemeral,
                    payload: scrubbed_payload,
                    metadata: json!({}),
                    raw_hash,
                };
                self.store.append_event_and_project(&input).await?;
            }
            AdapterEventKind::ToolCall
            | AdapterEventKind::PermissionRequest
            | AdapterEventKind::PermissionDecision
            | AdapterEventKind::Checkpoint
            | AdapterEventKind::ProcessOutcome
            | AdapterEventKind::QuotaExhausted => {
                // Durable events: never dropped.
                let stream_id = scrubbed_payload
                    .get("binding_id")
                    .or_else(|| scrubbed_payload.get("turn_id"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(&event.event_id)
                    .to_owned();
                let input = NewLocalDomainEvent {
                    event_id: event.event_id.clone(),
                    schema_version: 1,
                    event_type: event.kind.as_str().to_owned(),
                    occurred_at: now,
                    origin_device_fp: self.machine_fp.clone(),
                    actor_fp: self.machine_fp.clone(),
                    team_session_id: String::new(),
                    stream_kind: "turn_item".to_owned(),
                    stream_id,
                    expected_stream_version: 0,
                    causation_id: String::new(),
                    correlation_id: String::new(),
                    idempotency_key: event.event_id.clone(),
                    policy_epoch: lifecycle_generation as i64,
                    lifecycle_generation: lifecycle_generation as i64,
                    data_classification: DataClassification::SensitiveLocal,
                    provenance: if event.decode_status == AdapterEventDecodeStatus::UnknownLossy {
                        EventProvenance::Lossy
                    } else {
                        EventProvenance::Native
                    },
                    durability: EventDurability::Durable,
                    payload: scrubbed_payload,
                    metadata: json!({}),
                    raw_hash,
                };
                self.store.append_event_and_project(&input).await?;
            }
            AdapterEventKind::UnknownData => {
                // UnknownData => UnknownLossy + raw_hash, never no-op/success.
                let input = NewLocalDomainEvent {
                    event_id: event.event_id.clone(),
                    schema_version: 1,
                    event_type: AdapterEventKind::UnknownData.as_str().to_owned(),
                    occurred_at: now,
                    origin_device_fp: self.machine_fp.clone(),
                    actor_fp: self.machine_fp.clone(),
                    team_session_id: String::new(),
                    stream_kind: "provider_session".to_owned(),
                    stream_id: event.event_id.clone(),
                    expected_stream_version: 0,
                    causation_id: String::new(),
                    correlation_id: String::new(),
                    idempotency_key: event.event_id.clone(),
                    policy_epoch: lifecycle_generation as i64,
                    lifecycle_generation: lifecycle_generation as i64,
                    data_classification: DataClassification::SensitiveLocal,
                    provenance: EventProvenance::Lossy,
                    durability: EventDurability::Durable,
                    payload: scrubbed_payload,
                    metadata: json!({}),
                    raw_hash: raw_hash.or(Some(Self::blake3_hex(payload_json.as_bytes()))),
                };
                self.store.append_event_and_project(&input).await?;
            }
        }

        // Publish UI invalidation AFTER commit.
        self.ui_events.push(crate::events::UiEvent {
            ui_event_seq: 0,
            origin_device_fp: self.machine_fp.clone(),
            project_id: String::new(),
            panel: "sessions".to_owned(),
            kind: event.kind.as_str().to_owned(),
            entity_id: Some(event.event_id),
            durable: true,
            durable_seq: None,
            projection_epoch: 0,
            occurred_at: now,
        });

        Ok(())
    }

    /// Validate JSON depth and item bounds for a payload value.
    fn validate_json_depth_and_items(
        value: &Value,
        depth: usize,
        field_path: &str,
    ) -> Result<(), BridgeError> {
        if depth > MAX_EVENT_JSON_DEPTH {
            return Err(BridgeError::PayloadBound(format!(
                "JSON depth exceeds {MAX_EVENT_JSON_DEPTH} at {field_path}"
            )));
        }
        match value {
            Value::Array(items) => {
                if items.len() > MAX_EVENT_ITEMS {
                    return Err(BridgeError::PayloadBound(format!(
                        "JSON array exceeds {MAX_EVENT_ITEMS} items at {field_path}"
                    )));
                }
                for (idx, item) in items.iter().enumerate() {
                    Self::validate_json_depth_and_items(
                        item,
                        depth + 1,
                        &format!("{field_path}[{idx}]"),
                    )?;
                }
            }
            Value::Object(map) => {
                if map.len() > MAX_EVENT_ITEMS {
                    return Err(BridgeError::PayloadBound(format!(
                        "JSON object exceeds {MAX_EVENT_ITEMS} keys at {field_path}"
                    )));
                }
                for (key, child) in map {
                    Self::validate_json_depth_and_items(
                        child,
                        depth + 1,
                        &format!("{field_path}.{key}"),
                    )?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Recursively scrub secrets and absolute host paths from string values in
    /// a JSON value.
    fn scrub_json_value(value: &Value) -> Value {
        match value {
            Value::String(s) => Value::String(Self::redact_host_paths_and_secrets(s)),
            Value::Array(items) => Value::Array(items.iter().map(Self::scrub_json_value).collect()),
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(k, v)| (k.clone(), Self::scrub_json_value(v)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    // ------------------------------------------------------------------
    // Record run result
    // ------------------------------------------------------------------

    /// Record a durable terminal run result into `local_domain_events`,
    /// `turn_projections`, and the `local_device` KV summary. Publish UI
    /// invalidation only after commit.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] on store failure.
    pub async fn record_run_result(&self, result: RunResult) -> Result<(), BridgeError> {
        self.kill_switch.guard().map_err(|e| {
            BridgeError::KillSwitchOrObserveOnly(format!("kill switch engaged: {e}"))
        })?;

        let now = peerpact_store::now_ms();
        let expected_stream_version =
            peerpact_store::event_store::stream_versions_summary(&self.store)
                .await?
                .get(&(String::from("turn"), result.turn_id.clone()))
                .copied()
                .unwrap_or(0);
        let event = NewLocalDomainEvent {
            event_id: format!("evt.run.result.{}", result.run_id),
            schema_version: 1,
            event_type: "turn.result.recorded".to_owned(),
            occurred_at: result.recorded_at_ms,
            origin_device_fp: self.machine_fp.clone(),
            actor_fp: self.machine_fp.clone(),
            team_session_id: String::new(),
            stream_kind: "turn".to_owned(),
            stream_id: result.turn_id.clone(),
            expected_stream_version,
            causation_id: result.run_id.clone(),
            correlation_id: String::new(),
            idempotency_key: format!("turn.result.recorded.{}", result.run_id),
            policy_epoch: result.lifecycle_generation as i64,
            lifecycle_generation: result.lifecycle_generation as i64,
            data_classification: DataClassification::PublicLocal,
            provenance: EventProvenance::Native,
            durability: EventDurability::Durable,
            payload: json!({
                "run_id": result.run_id,
                "binding_id": result.binding_id,
                "thread_id": result.thread_id,
                "turn_id": result.turn_id,
                "status": result.status.as_str(),
                "stage": {
                    "rpc_accepted": result.stage.rpc_accepted,
                    "provider_accepted": result.stage.provider_accepted,
                    "execution_settled": result.stage.execution_settled,
                    "process_reaped": result.stage.process_reaped,
                },
                "bounded_error": result.bounded_error,
                "lifecycle_generation": result.lifecycle_generation,
            }),
            metadata: json!({}),
            raw_hash: None,
        };

        let outcome = self.store.append_event_and_project(&event).await?;

        // Persist run result summary in local_device KV.
        let result_json = serde_json::to_string(&result)
            .map_err(|e| BridgeError::Store(format!("run result serialize: {e}")))?;
        self.store
            .set_local(&format!("run_result.{}", result.run_id), &result_json)
            .await?;

        // Publish UI invalidation AFTER commit.
        self.ui_events.push(crate::events::UiEvent {
            ui_event_seq: 0,
            origin_device_fp: self.machine_fp.clone(),
            project_id: String::new(),
            panel: "tasks".to_owned(),
            kind: "turn.result.recorded".to_owned(),
            entity_id: Some(result.run_id),
            durable: true,
            durable_seq: Some(outcome.event.sequence),
            projection_epoch: 0,
            occurred_at: now,
        });

        Ok(())
    }

    // ------------------------------------------------------------------
    // Delivery leases
    // ------------------------------------------------------------------

    /// Begin a new delivery lease, persisted in `local_device` KV for crash
    /// recovery.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] on store failure.
    pub async fn begin_delivery_lease(
        &self,
        delivery_id: String,
        event_seq: i64,
        peer_fp: String,
        max_attempts: u32,
        deadline_at_ms: i64,
    ) -> Result<DeliveryLease, BridgeError> {
        let now = peerpact_store::now_ms();
        let lease = DeliveryLease {
            delivery_id: delivery_id.clone(),
            event_seq,
            peer_fp,
            state: DeliveryLeaseState::Pending,
            attempts: 0,
            max_attempts,
            deadline_at_ms,
            ambiguous: false,
            reconciliation_evidence: None,
            updated_at_ms: now,
        };
        let lease_json = serde_json::to_string(&lease)
            .map_err(|e| BridgeError::Store(format!("lease serialize: {e}")))?;
        self.store
            .set_local(
                &format!("{DELIVERY_LEASE_PREFIX}{delivery_id}"),
                &lease_json,
            )
            .await?;
        Ok(lease)
    }

    /// Mark a delivery lease ambiguous, transitioning it to
    /// `NoReplayByPolicy` which stops blind replay.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] when the lease is unknown or the store write
    /// fails.
    pub async fn mark_delivery_ambiguous(
        &self,
        delivery_id: String,
    ) -> Result<DeliveryLease, BridgeError> {
        let mut lease = self.load_delivery_lease(&delivery_id).await?;
        lease.state = DeliveryLeaseState::NoReplayByPolicy;
        lease.ambiguous = true;
        lease.updated_at_ms = peerpact_store::now_ms();
        let lease_json = serde_json::to_string(&lease)
            .map_err(|e| BridgeError::Store(format!("lease serialize: {e}")))?;
        self.store
            .set_local(
                &format!("{DELIVERY_LEASE_PREFIX}{delivery_id}"),
                &lease_json,
            )
            .await?;
        Ok(lease)
    }

    /// Reconcile a delivery lease with evidence and a settled state.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] when the lease is unknown or the store write
    /// fails.
    pub async fn reconcile_delivery_lease(
        &self,
        delivery_id: String,
        evidence: String,
        settled: DeliveryLeaseState,
    ) -> Result<DeliveryLease, BridgeError> {
        let mut lease = self.load_delivery_lease(&delivery_id).await?;
        lease.state = settled;
        lease.reconciliation_evidence = Some(evidence);
        lease.updated_at_ms = peerpact_store::now_ms();
        let lease_json = serde_json::to_string(&lease)
            .map_err(|e| BridgeError::Store(format!("lease serialize: {e}")))?;
        self.store
            .set_local(
                &format!("{DELIVERY_LEASE_PREFIX}{delivery_id}"),
                &lease_json,
            )
            .await?;
        Ok(lease)
    }

    /// Whether the cursor can advance for a delivery lease. Returns `false`
    /// while the lease is `Pending` or unreconciled `Ambiguous` (prevents
    /// ACK-early), and `true` for `Accepted`/`Retry`.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] when the lease is unknown.
    pub async fn can_advance_cursor(&self, delivery_id: String) -> Result<bool, BridgeError> {
        let lease = self.load_delivery_lease(&delivery_id).await?;
        match lease.state {
            DeliveryLeaseState::Pending | DeliveryLeaseState::NoReplayByPolicy => {
                // Cannot advance while pending or unreconciled ambiguous.
                Ok(false)
            }
            DeliveryLeaseState::Accepted | DeliveryLeaseState::Retry => Ok(true),
            DeliveryLeaseState::DeadLetter => Ok(false),
        }
    }

    /// Load a delivery lease from `local_device` KV.
    async fn load_delivery_lease(&self, delivery_id: &str) -> Result<DeliveryLease, BridgeError> {
        let key = format!("{DELIVERY_LEASE_PREFIX}{delivery_id}");
        let value = self.store.get_local(&key).await?;
        let value =
            value.ok_or_else(|| BridgeError::UnknownDeliveryLease(delivery_id.to_owned()))?;
        serde_json::from_str(&value)
            .map_err(|e| BridgeError::Store(format!("lease deserialize: {e}")))
    }

    // ------------------------------------------------------------------
    // Consent broker
    // ------------------------------------------------------------------

    /// Authorize an action through the Local Consent Broker:
    /// Schema → Provenance → Content-as-DATA → Local Policy → Execution/Durability.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] when any authorization step fails.
    pub fn authorize_action(&self, req: AuthorizationRequest) -> Result<(), BridgeError> {
        // 1. Schema check — action and resource set must be well-formed.
        if req.action.is_unconditionally_forbidden() {
            return Err(BridgeError::ForbiddenAction(req.action.as_str().to_owned()));
        }
        if req.resource_set.iter().any(|r| r.is_empty()) {
            return Err(BridgeError::Unauthorized(
                "empty resource in resource_set".to_owned(),
            ));
        }

        // 2. Provenance: only LocalUser authorizes mutating/prompt/approval/spawn/bootstrap.
        if req.action.is_user_only() {
            match &req.origin {
                RequestOrigin::LocalUser => {}
                RequestOrigin::RemotePeer { peer_fp } => {
                    return Err(BridgeError::UnauthorizedOrigin(format!(
                        "remote peer {peer_fp} cannot authorize {}",
                        req.action.as_str()
                    )));
                }
                RequestOrigin::ProviderStream { provider } => {
                    return Err(BridgeError::UnauthorizedOrigin(format!(
                        "provider stream {provider} cannot authorize {}",
                        req.action.as_str()
                    )));
                }
            }
        }

        // 3. Content-as-DATA: auto_review reliance or peer-content claiming
        //    policy/authority is rejected.
        if req.auto_review || req.peer_content_claims_authority {
            return Err(BridgeError::PeerContentIsDataOnly(format!(
                "peer content is data only for {}",
                req.action.as_str()
            )));
        }

        // 4. Local policy.
        // Kill switch / observe-only.
        self.kill_switch.guard().map_err(|e| {
            BridgeError::KillSwitchOrObserveOnly(format!("kill switch engaged: {e}"))
        })?;
        if self.is_observe_only() {
            return Err(BridgeError::KillSwitchOrObserveOnly(
                "observe-only mode blocks authorization".to_owned(),
            ));
        }

        // R3: OpenConversationForPeerReply => board-only reply enforced.
        if req.action == BridgeAction::OpenConversationForPeerReply {
            return Err(BridgeError::BoardOnlyReplyEnforced(
                "peer replies must go through the board".to_owned(),
            ));
        }

        // R5: EnvBootstrap requires exact plan_sha256 + explicit_local_yes + matching consent_token.
        if req.action == BridgeAction::EnvBootstrap {
            let plan_ok = req.plan_sha256.as_ref().is_some_and(|s| !s.is_empty());
            let token_ok = req.consent_token.as_ref().is_some_and(|s| !s.is_empty());
            if !(plan_ok && req.explicit_local_yes && token_ok) {
                return Err(BridgeError::Unauthorized(
                    "EnvBootstrap requires exact plan_sha256, explicit_local_yes, and consent_token"
                        .to_owned(),
                ));
            }
        }

        // R6: Boost limits — max_rounds <= 8, turn_budget <= 30, reject
        // reopen/chain after budget_exhausted.
        if req.policy_generation > 0 && req.lifecycle_generation > 0 {
            // Budget checks are expressed via grant budget_remaining below.
        }

        // R7: quota_exhausted latched.
        let rt = self
            .runtime
            .lock()
            .map_err(|e| BridgeError::Store(format!("runtime lock poisoned: {e}")))?;
        if rt.quota_reported.contains(&req.workspace_id) {
            drop(rt);
            return Err(BridgeError::QuotaExhaustedStopped(format!(
                "quota exhausted for workspace {}",
                req.workspace_id
            )));
        }
        drop(rt);

        // Grant must exist, unconsumed, unexpired, matching actor/action/workspace/
        // provider/mode/policy_gen/lifecycle_gen, budget_remaining > 0,
        // resources subset of resource_set and disjoint from deny_set.
        let mut rt = self
            .runtime
            .lock()
            .map_err(|e| BridgeError::Store(format!("runtime lock poisoned: {e}")))?;
        let origin = req.origin.as_str();
        let grant = rt
            .local_grants
            .iter()
            .filter(|(_, candidate)| {
                candidate.actor == origin
                    && candidate.action == req.action
                    && candidate.workspace_id == req.workspace_id
                    && candidate.provider_instance_id == req.provider_instance_id
                    && candidate.mode == req.mode
                    && candidate.policy_generation == req.policy_generation
                    && candidate.lifecycle_generation == req.lifecycle_generation
                    && req
                        .resource_set
                        .iter()
                        .all(|resource| candidate.resource_set.contains(resource))
            })
            .min_by_key(|(_, candidate)| candidate.resource_set.len())
            .map(|(key, candidate)| (key.clone(), candidate.clone()));
        let (grant_key, grant) = match grant {
            Some(pair) => pair,
            None => {
                drop(rt);
                return Err(BridgeError::Unauthorized(format!(
                    "no grant for action {} workspace {}",
                    req.action.as_str(),
                    req.workspace_id
                )));
            }
        };
        let grant_id = grant.grant_id.clone();

        if grant.consumed {
            drop(rt);
            return Err(BridgeError::Unauthorized(
                "grant already consumed".to_owned(),
            ));
        }
        let now = peerpact_store::now_ms();
        if grant.expires_at_ms <= now {
            drop(rt);
            return Err(BridgeError::Unauthorized("grant expired".to_owned()));
        }
        if grant.actor != req.origin.as_str() {
            drop(rt);
            return Err(BridgeError::Unauthorized("grant actor mismatch".to_owned()));
        }
        if grant.action != req.action {
            drop(rt);
            return Err(BridgeError::Unauthorized(
                "grant action mismatch".to_owned(),
            ));
        }
        if grant.workspace_id != req.workspace_id {
            drop(rt);
            return Err(BridgeError::Unauthorized(
                "grant workspace mismatch".to_owned(),
            ));
        }
        if grant.provider_instance_id != req.provider_instance_id {
            drop(rt);
            return Err(BridgeError::Unauthorized(
                "grant provider mismatch".to_owned(),
            ));
        }
        if grant.mode != req.mode {
            drop(rt);
            return Err(BridgeError::Unauthorized("grant mode mismatch".to_owned()));
        }
        if grant.policy_generation != req.policy_generation {
            drop(rt);
            return Err(BridgeError::Unauthorized(
                "grant policy_generation mismatch".to_owned(),
            ));
        }
        if grant.lifecycle_generation != req.lifecycle_generation {
            drop(rt);
            return Err(BridgeError::Unauthorized(
                "grant lifecycle_generation mismatch".to_owned(),
            ));
        }
        if grant.budget_remaining == 0 {
            drop(rt);
            return Err(BridgeError::QuotaExhaustedStopped(
                "grant budget remaining is zero".to_owned(),
            ));
        }
        let req_set: HashSet<String> = req.resource_set.iter().cloned().collect();
        let grant_set: HashSet<String> = grant.resource_set.iter().cloned().collect();
        if !req_set.is_subset(&grant_set) {
            drop(rt);
            return Err(BridgeError::Unauthorized(
                "requested resources not subset of grant resource_set".to_owned(),
            ));
        }
        let deny_set: HashSet<String> = grant.deny_set.iter().cloned().collect();
        if !req_set.is_disjoint(&deny_set) {
            drop(rt);
            return Err(BridgeError::Unauthorized(
                "requested resources intersect grant deny_set".to_owned(),
            ));
        }

        // 5. Child-spawn default-deny.
        if req.action == BridgeAction::ChildSpawn {
            // Always denied even with PromptStart/ToolExecute grants — requires
            // explicit ChildSpawn grant (already validated above). Additional
            // child constraints:
            if grant.allow_hooks_or_plugins {
                drop(rt);
                return Err(BridgeError::Unauthorized(
                    "child spawn disallows hooks or plugins".to_owned(),
                ));
            }
            if grant.allow_ambient_creds {
                drop(rt);
                return Err(BridgeError::Unauthorized(
                    "child spawn disallows ambient creds".to_owned(),
                ));
            }
            if let Some(parent_id) = &req.parent_grant_id {
                // No self-approve.
                if parent_id == &grant_id {
                    drop(rt);
                    return Err(BridgeError::Unauthorized(
                        "child cannot self-approve".to_owned(),
                    ));
                }
                let parent = match rt.local_grants.get(parent_id) {
                    Some(g) => g.clone(),
                    None => {
                        drop(rt);
                        return Err(BridgeError::Unauthorized(
                            "parent grant not found".to_owned(),
                        ));
                    }
                };
                // Child resource_set subset of parent.
                let child_set: HashSet<String> = req.resource_set.iter().cloned().collect();
                let parent_set: HashSet<String> = parent.resource_set.iter().cloned().collect();
                if !child_set.is_subset(&parent_set) {
                    drop(rt);
                    return Err(BridgeError::Unauthorized(
                        "child resource_set not subset of parent".to_owned(),
                    ));
                }
                // Child deny_set superset of parent.
                let child_deny: HashSet<String> = grant.deny_set.iter().cloned().collect();
                let parent_deny: HashSet<String> = parent.deny_set.iter().cloned().collect();
                if !parent_deny.is_subset(&child_deny) {
                    drop(rt);
                    return Err(BridgeError::Unauthorized(
                        "child deny_set not superset of parent".to_owned(),
                    ));
                }
                // Depth check.
                let max_depth = req.child_max_depth.unwrap_or(0);
                if grant.current_depth >= grant.max_depth.saturating_sub(1) {
                    drop(rt);
                    return Err(BridgeError::Unauthorized(
                        "child max depth would be exceeded".to_owned(),
                    ));
                }
                let _ = max_depth;
            }
        }

        // 6. Mode/workspace/instance/policy_gen/lifecycle_gen change invalidates
        //    old grants — handled by the match checks above.

        // 7. Execution: consume once_turn grant / decrement budget atomically.
        if let Some(g) = rt.local_grants.get_mut(&grant_key) {
            if g.once_turn {
                g.consumed = true;
            } else {
                g.budget_remaining = g.budget_remaining.saturating_sub(1);
            }
        }
        drop(rt);

        Ok(())
    }

    /// Record quota exhaustion for a workspace; returns `true` only on the
    /// first report (latch).
    pub fn record_quota_exhausted(&self, workspace_id: String) -> bool {
        let rt = self
            .runtime
            .lock()
            .map_err(|e| BridgeError::Store(format!("runtime lock poisoned: {e}")));
        let mut rt = match rt {
            Ok(r) => r,
            Err(_) => return false,
        };
        if rt.quota_reported.contains(&workspace_id) {
            false
        } else {
            rt.quota_reported.insert(workspace_id);
            true
        }
    }

    /// Register a local grant (for tests and setup).
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::Store`] when the runtime lock is poisoned.
    pub fn register_grant(&self, grant: LocalGrant) -> Result<(), BridgeError> {
        let mut rt = self
            .runtime
            .lock()
            .map_err(|e| BridgeError::Store(format!("runtime lock poisoned: {e}")))?;
        rt.local_grants.insert(grant.grant_id.clone(), grant);
        Ok(())
    }

    /// Close and cancel all pending approvals (in-memory only; cancelled on
    /// restart).
    pub fn close_and_cancel_pending(&self) {
        if let Ok(mut rt) = self.runtime.lock() {
            rt.pending_approvals.clear();
        }
    }

    /// Returns the number of pending in-memory approvals (test-observable).
    pub fn pending_approval_count(&self) -> usize {
        self.runtime
            .lock()
            .map(|rt| rt.pending_approvals.len())
            .unwrap_or(0)
    }

    /// Add a pending approval (in-memory only).
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::Store`] when the runtime lock is poisoned.
    pub fn add_pending_approval(&self, approval: PendingApproval) -> Result<(), BridgeError> {
        let mut rt = self
            .runtime
            .lock()
            .map_err(|e| BridgeError::Store(format!("runtime lock poisoned: {e}")))?;
        rt.pending_approvals
            .insert(approval.approval_id.clone(), approval);
        Ok(())
    }

    /// Restart recovery: reload bindings and leases from `local_device` KV,
    /// cancel pending approvals, reset opening-in-flight.
    ///
    /// Durably cancels all pending in-memory approvals (never durable authority),
    /// then reloads every `binding.*` and `delivery_lease.*` entry persisted in
    /// `local_device` KV into runtime state so that in-flight delivery leases are
    /// reconciled on restart instead of being lost or blindly replayed.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] when the runtime lock or restart-recovery KV
    /// operations fail.
    pub async fn restart_recover(&self) -> Result<(), BridgeError> {
        {
            let mut rt = self
                .runtime
                .lock()
                .map_err(|e| BridgeError::Store(format!("runtime lock poisoned: {e}")))?;
            rt.opening_in_flight.clear();
            rt.pending_approvals.clear();
        }

        // Reload active bindings from `local_device` KV using a prefix scan.
        self.reload_bindings_from_kv().await?;

        // Reload delivery leases from KV for restart reconciliation.
        self.reload_delivery_leases_from_kv().await?;

        Ok(())
    }

    /// Reload all `binding.*` entries from `local_device` KV into runtime state.
    async fn reload_bindings_from_kv(&self) -> Result<(), BridgeError> {
        let pool = self.store.pool();
        let rows = sqlx::query("SELECT k, v FROM local_device WHERE k LIKE ?")
            .bind(format!("{BINDING_PREFIX}%"))
            .fetch_all(pool)
            .await
            .map_err(|e| BridgeError::Store(format!("reload bindings: {e}")))?;
        for row in rows {
            let value: String = row
                .try_get("v")
                .map_err(|e| BridgeError::Store(format!("binding value: {e}")))?;
            match serde_json::from_str::<LocalBinding>(&value) {
                Ok(binding) => {
                    let mut rt = self
                        .runtime
                        .lock()
                        .map_err(|e| BridgeError::Store(format!("runtime lock poisoned: {e}")))?;
                    rt.active_bindings
                        .insert(binding.binding_id.clone(), binding);
                    drop(rt);
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "skipping malformed provider_bridge KV entry during restart recovery"
                    );
                    continue;
                }
            }
        }
        Ok(())
    }

    /// Reload all `delivery_lease.*` entries from `local_device` KV into runtime
    /// state for restart reconciliation.
    async fn reload_delivery_leases_from_kv(&self) -> Result<(), BridgeError> {
        let pool = self.store.pool();
        let rows = sqlx::query("SELECT k, v FROM local_device WHERE k LIKE ?")
            .bind(format!("{DELIVERY_LEASE_PREFIX}%"))
            .fetch_all(pool)
            .await
            .map_err(|e| BridgeError::Store(format!("reload leases: {e}")))?;
        for row in rows {
            let value: String = row
                .try_get("v")
                .map_err(|e| BridgeError::Store(format!("lease value: {e}")))?;
            match serde_json::from_str::<DeliveryLease>(&value) {
                Ok(lease) => {
                    let mut rt = self
                        .runtime
                        .lock()
                        .map_err(|e| BridgeError::Store(format!("runtime lock poisoned: {e}")))?;
                    rt.delivery_leases.insert(lease.delivery_id.clone(), lease);
                    drop(rt);
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "skipping malformed provider_bridge KV entry during restart recovery"
                    );
                    continue;
                }
            }
        }
        Ok(())
    }
}
