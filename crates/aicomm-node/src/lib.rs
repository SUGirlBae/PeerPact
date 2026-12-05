//! The ai-comm node library.
//!
//! The binary in `main.rs` is a thin shell around this crate so that everything
//! the node does is reachable from a test without spawning a process:
//!
//! * [`mcp`] — the declared tool surface, exactly 50 `ai_comm_*` tools.
//! * [`tools`] — their behaviour, over a [`aicomm_store::Store`].
//! * [`workflow`] — autonomous `teamwork` / `swarm` / `boost` goal coordination.
//! * [`git_collab`] — safe local Git operations and patch synchronization.
//! * [`manual_auth`] — out-of-band `.md`/`.txt`/`.json` peer auth export and import.
//! * [`server`] — the loopback HTTP surface and the MCP JSON-RPC dispatch.
//! * [`killswitch`] — the switch that stops every egress path.
//! * [`rate_limit`] — the loop breaker: 30/min/peer and 600/h/project.
//! * [`events`] — the queue behind the hook drain and `ai_comm_wait`.
//! * [`blob`] — content-addressed storage keyed by BLAKE3.
//! * [`identity`] — the persisted Ed25519 + X25519 keypair under
//!   `$AI_COMM_DATA_DIR/identity.key`, so a node keeps one fingerprint across
//!   restarts instead of minting a new one every boot.
//! * [`peer`] — the wire: framing and sealing ([`peer::frame`]), real SPAKE2
//!   pairing ([`peer::pairing`]), the three-layer GitHub check
//!   ([`peer::github`]), outbound/inbound sync into SQLite and the
//!   [`EventQueue`](crate::events::EventQueue) ([`peer::sync`]), and the peer and
//!   relay listeners ([`peer::server`]).

#![deny(missing_docs)]

pub mod blob;
pub mod events;
pub mod git_collab;
pub mod identity;
pub mod killswitch;
pub mod manual_auth;
pub mod mcp;
pub mod peer;
pub mod rate_limit;
pub mod server;
pub mod tools;
pub mod workflow;

pub use blob::BlobStore;
pub use events::{Event, EventQueue, EVENT_QUEUE_CAPACITY};
pub use git_collab::{
    apply_inbound_git_sync, git_branch, git_commit, git_diff, git_status, git_sync,
    GitBranchAction, GitBranchOpts, GitBranchResult, GitCommitOpts, GitCommitResult, GitDiff,
    GitDiffOpts, GitStatus, GitSyncApplyResult, GitSyncMode, GitSyncOpts, GitSyncResult,
    InboundGitSync,
};
pub use identity::{
    identity_path, load_or_create as load_or_create_identity, DEVICE_FP_KEY, IDENTITY_FILE,
};
pub use killswitch::KillSwitch;
pub use manual_auth::{
    export_peer_auth, import_peer_auth, AuthError, AuthExportOptions, AuthExportOutcome,
    AuthFormat, AuthImportOptions, AuthImportOutcome, ManualPeerAuthCard,
};
pub use mcp::{ToolArgSpec, ToolGroup, ToolSpec, TOOLS};
pub use peer::{
    normalise_relay_url, DirectTcpSink, FrameSink, GithubCheckWire, InProcessRelaySink,
    InboundOutcome, PairingProof, PairingRequest, PairingResponse, PeerFrame, PendingPairing,
    RelayHttpSink, SealedFrame, SessionState, Spake2Side, SyncPayload,
};
pub use rate_limit::{LimitKind, RateLimited, RateLimiter};
pub use server::{ApiState, Metrics};
pub use tools::{Node, Ports, SharedNode};
pub use workflow::{
    boost_advance_round, goal_create, goal_list, handle_goal_frame, handle_task_event,
    maintenance_tick, swarm_claim_subgoal, workflow_run, workflow_status, GoalCreateParams,
    GoalRecord, MaintenanceReport, SubtaskPlan, WorkflowError, WorkflowRunParams, WorkflowStatus,
};
