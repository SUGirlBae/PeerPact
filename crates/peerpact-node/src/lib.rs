//! The PeerPact node library.
//!
//! The binary in `main.rs` is a thin shell around this crate so that everything
//! the node does is reachable from a test without spawning a process:
//!
//! * [`mcp`] — the declared tool surface, 52 `peerpact_*` tools.
//! * [`tools`] — their behaviour, over a [`peerpact_store::Store`].
//! * [`workflow`] — autonomous `teamwork` / `swarm` / `boost` goal coordination.
//! * [`git_collab`] — safe local Git operations and patch synchronization.
//! * [`manual_auth`] — out-of-band `.md`/`.txt`/`.json` peer auth export and import.
//! * [`server`] — the loopback HTTP surface and the MCP JSON-RPC dispatch.
//! * [`killswitch`] — the switch that stops every egress path.
//! * [`rate_limit`] — the loop breaker: 30/min/peer and 600/h/project.
//! * [`events`] — the queue behind the hook drain and `peerpact_wait`.
//! * [`blob`] — content-addressed storage keyed by BLAKE3.
//! * [`egress_guard`] — outbound secret and PII inspection/redaction guard.
//! * [`identity`] — the persisted Ed25519 + X25519 keypair under
//!   `$PEERPACT_DATA_DIR/identity.key`, so a node keeps one fingerprint across
//!   restarts instead of minting a new one every boot.
//! * [`graph`] — swarm-like network, comms, and workflow graph snapshots.
//! * [`member_tags`] — validated member tags persisted in `local_device` KV.
//! * [`node_profile`] — per-node AI model, provider, and adapter profiles.
//! * [`tunnel`] — external publishing via Cloudflare Tunnel and Tailscale.
//! * [`version_check`] — cached release check and Keep-a-Changelog parser.
//! * [`peer`] — the wire: framing and sealing ([`peer::frame`]), real SPAKE2
//!   pairing ([`peer::pairing`]), the three-layer GitHub check
//!   ([`peer::github`]), outbound/inbound sync into SQLite and the
//!   [`EventQueue`] ([`peer::sync`]), and the peer and
//!   relay listeners ([`peer::server`]).

#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub(crate) mod adaptive_probe;
pub mod artifact_transfer;
pub mod blob;
/// Pure signed Board persistence evidence primitives; no transport integration.
pub mod board_receipt;
pub mod bound_auth;
pub mod checkpoint;
mod checkpoint_scope;
pub mod control_ws;
mod conversation;
mod direct_wake;
pub mod egress_guard;
pub mod events;
pub mod git_collab;
pub mod graph;
mod graph_observation;
pub mod handoff_capsule;
#[cfg(any(unix, windows))]
pub(crate) mod hosted_renewal;
pub mod identity;
pub mod inbound_receipt;
pub mod killswitch;
pub mod manual_auth;
pub mod mcp;
pub mod member_tags;
pub mod mesh;
pub mod node_profile;
pub mod ops_log;
pub mod peer;
pub mod process_lease;
pub mod project_transport_policy;
pub mod provider_bridge;
pub mod rate_limit;
/// Explicit owner-sponsored discovery snapshots.
pub mod roster;
pub mod route_set;
pub mod route_sign;
pub mod server;
mod task_status;
mod team_scope;
pub mod tools;
pub mod tunnel;
pub mod version_check;
#[cfg(windows)]
pub mod win_acl;
pub mod workflow;
pub mod worktree_lease;

pub use blob::BlobStore;
pub use checkpoint::{
    CaptureResult, CheckpointCapture, CheckpointDiff, CheckpointPhase, CheckpointRecord,
    CheckpointStatus, DiffHunk, DiffLine, NumstatEntry, RestoreResult, CHECKPOINT_DIFF_PAGE_MAX,
    CHECKPOINT_REF_NAMESPACE,
};
pub use egress_guard::{inspect_and_redact, EgressMode, EgressOutcome, EgressViolation};
pub use events::{
    Event, EventQueue, UiEvent, UiEventStream, EVENT_QUEUE_CAPACITY, UI_EVENT_QUEUE_CAPACITY,
};
pub use git_collab::{
    apply_inbound_git_sync, git_branch, git_commit, git_diff, git_harness_create_worktree,
    git_harness_integrate_validated, git_harness_list_worktrees, git_harness_review_or_integrate,
    git_harness_review_proposal, git_status, git_sync, validate_harness_worktree_path,
    CheckpointSummary, CommittedDiff, CommittedFile, Evidence, GitBranchAction, GitBranchOpts,
    GitBranchResult, GitCommitOpts, GitCommitResult, GitDiff, GitDiffOpts,
    GitHarnessIntegrateResult, GitHarnessWorktreeInfo, GitStatus, GitSyncApplyResult, GitSyncMode,
    GitSyncOpts, GitSyncResult, InboundGitSync, IntegrateError, ReviewHunk, ReviewLine,
    ReviewProposal, WorkingTreeDiff, WorkingTreeFile,
};
pub use graph::{
    build_graph_snapshot, load_deck_and_graph, DeckSnapshot, FlowEvent, GraphChannelGroup,
    GraphConversationMessage, GraphConversationSummary, GraphEdge, GraphFlowItem, GraphGoalGroup,
    GraphGroups, GraphMemberSummary, GraphNode, GraphOverviewSummary, GraphPlanGoal,
    GraphPlanSubtask, GraphPlanSummary, GraphProjectSummary, GraphRoleGroup, GraphSnapshot,
    GraphStats, GraphTagGroup, GraphTunnelSummary, LocalNodeInfo, DEFAULT_FLOW_LIMIT,
    FLOW_RING_CAPACITY, MAX_FLOW_LIMIT,
};
pub use handoff_capsule::{
    advance_capsule_receipt_state, build_capsule_peer_frame, evaluate_receiver_decision,
    extract_capsule_from_peer_frame, receive_handoff_capsule, scan_capsule_forbidden_content,
    seal_capsule_frame, sign_handoff_capsule, verify_handoff_capsule, CapsuleError,
    CapsuleReceiptState, ReceiveCapsuleOutcome, ReceiverDecision, HANDOFF_CAPSULE_V2_MIME,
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
pub use member_tags::{
    load_local_member_tags, load_peer_member_tags, merge_member_tags, normalize_member_tag,
    normalize_member_tags, LocalMemberTagsRecord, MemberTagsOutcome, MemberTagsUpdateParams,
    PeerMemberTagsRecord, MAX_MEMBER_TAGS,
};
pub use node_profile::{
    env_default_profile, load_all_peer_profiles, load_local_node_profile, validate_profile_fields,
    NodeProfile, NodeProfileUpdateParams, MAX_PROFILE_FIELD_LEN,
};
pub use peer::{
    normalise_relay_url, BoardAttachment, BoardMarker, DirectTcpSink, FrameSink, GithubCheckWire,
    InProcessRelaySink, InboundOutcome, PairingProof, PairingRequest, PairingResponse, PeerFrame,
    PendingPairing, RelayHttpSink, SealedFrame, SessionState, Spake2Side, SubmitReceipt,
    SyncPayload,
};
pub use rate_limit::{LimitKind, RateLimited, RateLimiter};
pub use server::{ApiState, Metrics};
pub use tools::{wrap_peer_content, Node, Ports, SharedNode};
pub use tunnel::{
    extract_trycloudflare_url, validate_publish_port, CloudflareEnableRequest,
    TailscaleCheckResult, TailscaleEnableRequest, TunnelError, TunnelManager, TunnelStatus,
    DEFAULT_TUNNEL_INGRESS_PORT,
};
pub use version_check::{
    fetch_remote_manifest_with_endpoints, is_newer_version, parse_changelog, parse_semver,
    parse_workspace_package_version, ApplyStagedOutcome, ChangelogRelease, ChangelogSection,
    PendingUpdate, PendingUpdateState, UpdateCoordinator, UpdateEndpoints, UpdateSnapshot,
    VersionCheckReport, VersionChecker, CURRENT_VERSION,
};
pub use workflow::{
    boost_advance_round, goal_create, goal_list, handle_goal_frame, handle_task_event,
    maintenance_tick, swarm_claim_subgoal, workflow_run, workflow_status, BoostProgress,
    GoalCreateParams, GoalRecord, LeaseSummary, MaintenanceReport, ResidualRisk, StallDiagnostic,
    SubtaskPlan, WorkflowAttentionItem, WorkflowError, WorkflowOverview, WorkflowPhase,
    WorkflowRunParams, WorkflowStatus,
};
pub use worktree_lease::{
    LeaseRegistry, LeaseState, ProvisionResult, RenewResult, WorktreeLease,
    DEFAULT_LEASE_TTL_SECONDS,
};
