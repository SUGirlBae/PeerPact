//! Swarm-like network, communication, and organization graph synthesizer (M1 F4).
//!
//! Combines local node metadata, paired peers, member tags, transport path
//! status, channel participation, board interactions, tasks & `depends_on` DAGs,
//! active file leases, boost sessions, git sync bundles, and the bounded
//! in-memory [`FlowEvent`] ring buffer in a single shared pass for `GET /v1/deck`
//! and `GET /v1/graph`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use peerpact_sync::env::host_os_arch;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;

use crate::events::Event;
use crate::member_tags::{
    load_all_local_member_tags, load_all_peer_member_tags, merge_member_tags,
    LocalMemberTagsRecord, PeerMemberTagsRecord,
};
use crate::tools::{transport_name, Node};
use crate::workflow::{GoalRecord, WorkflowStatus, STALL_IDLE_MS};

/// Maximum number of structural [`FlowEvent`] entries retained in memory.
pub const FLOW_RING_CAPACITY: usize = 512;

/// Default number of chronological flow items returned when `limit` is omitted.
pub const DEFAULT_FLOW_LIMIT: usize = 200;

/// Maximum number of chronological flow items returned for one graph snapshot.
pub const MAX_FLOW_LIMIT: usize = 500;

/// What this node actually observed about a delivery. These are observations
/// from the local node, not end-to-end signed receipts or exactly-once claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryEvidence {
    /// A local Board row exists; no evidence of remote receipt.
    LocalPersisted,
    /// An outbound sealed frame was durably queued locally.
    LocalQueued,
    /// A relay accepted the sealed bytes; recipient persistence is not known.
    RelayAccepted,
    /// A transport reported a positive peer ACK without a signed Board receipt.
    PeerAckUnverified,
    /// This receiving node just persisted an inbound Board row.
    RecipientPersistedLocal,
    /// This receiving node applied a non-Board frame with a DB write.
    RecipientAppliedLocal,
    /// An inbound frame was handled without a new write (e.g. duplicate or no-op).
    RecipientAcceptedNoWrite,
    /// Local recipient rejected the frame; no receipt of the Board content.
    RecipientRejectedLocal,
    /// This local attempt must wait; delivery is not established.
    DeferredLocal,
    /// A resolved relay payload has no known Board/application outcome.
    RecipientResolutionUnknown,
}

impl DeliveryEvidence {
    /// Classify an inbound application outcome; only an actual Board write
    /// accompanied by the Board event is evidence of local recipient persistence.
    #[must_use]
    pub(crate) fn inbound(outcome: &crate::peer::sync::InboundOutcome) -> Self {
        if outcome.written == 0 {
            Self::RecipientAcceptedNoWrite
        } else if outcome
            .event
            .as_ref()
            .is_some_and(|event| event.kind == "board.post")
        {
            Self::RecipientPersistedLocal
        } else {
            Self::RecipientAppliedLocal
        }
    }

    /// Human-readable structural label; never includes frame payload data.
    #[must_use]
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::LocalPersisted => "persisted locally; remote receipt unverified",
            Self::LocalQueued => "queued locally",
            Self::RelayAccepted => "accepted by relay; recipient persistence unverified",
            Self::PeerAckUnverified => "transport ACK; signed Board receipt unverified",
            Self::RecipientPersistedLocal => "persisted on this recipient",
            Self::RecipientAppliedLocal => "applied on this recipient",
            Self::RecipientAcceptedNoWrite => "accepted without a new local write",
            Self::RecipientRejectedLocal => "rejected on this recipient",
            Self::DeferredLocal => "deferred locally",
            Self::RecipientResolutionUnknown => "resolved without known application outcome",
        }
    }
}

/// Privacy-preserving structural flow event recorded in the node's bounded ring buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowEvent {
    /// Unique flow identifier.
    pub id: String,
    /// Strictly monotonic node-local flow sequence number.
    pub seq: i64,
    /// Timestamp in milliseconds since the Unix epoch.
    pub ts_ms: i64,
    /// Project scope.
    pub project_id: String,
    /// Structural flow event kind (`"frame_queued"`, `"frame_sent"`, `"frame_deferred"`,
    /// `"frame_received"`, `"frame_denied"`, `"member_tags"`).
    pub kind: String,
    /// Source peer fingerprint.
    pub from_fp: String,
    /// Optional recipient/target fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_fp: Option<String>,
    /// Optional bare channel name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// Structural metadata summary (never message plaintext, secrets, tokens, or IPs).
    pub summary: String,
    /// Local delivery evidence, if available; absence means unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_evidence: Option<DeliveryEvidence>,
    /// Optional reference entity identifier (`msg_id`, `task_id`, `boost_id`, `bundle_hash`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<String>,
    /// Transport path label (`"direct_tcp"`, `"relay_ws_http"`, `"offline_outbox"`, `"local"`).
    pub transport_path: String,
    /// Associated normalized member tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// Local self-node summary surfaced in `GET /v1/deck` (`local_node`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalNodeInfo {
    /// Local device fingerprint.
    pub fingerprint: String,
    /// Local human-readable display name (`alias` or fingerprint fallback).
    pub display_name: String,
    /// Local role configured for the active/scoped project, if set.
    pub role: Option<String>,
    /// Local OS and CPU architecture.
    pub os_arch: String,
    /// Optional local GitHub username label.
    pub github_username: Option<String>,
    /// Effective normalized tags for the local node.
    pub tags: Vec<String>,
    /// Channels subscribed to or authored on by the local node.
    pub channels: Vec<String>,
    /// Node-level transport state name (`"tunnel_ws_http"`, `"relay_ws_http"`, `"offline_outbox"`).
    pub transport_state: String,
    /// Whether the peer TCP listener is bound and listening.
    pub listening: bool,
    /// Bound workspace root path, if any.
    pub workspace_root: Option<String>,
    /// Current local node activity (`"working"` or `"waiting"`).
    pub activity_state: String,
    /// Active AI model identifier configured on this node, if any.
    #[serde(default)]
    pub ai_model: Option<String>,
    /// Active AI provider label configured on this node, if any.
    #[serde(default)]
    pub ai_provider: Option<String>,
    /// Active host agent adapter label configured on this node, if any.
    #[serde(default)]
    pub adapter: Option<String>,
    /// Active `@role(Agent)` callsign configured on this node, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_callsign: Option<String>,
}

/// One node (self or paired peer) in [`GraphSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphNode {
    /// Node fingerprint identifier.
    pub id: String,
    /// Resolved display name.
    pub display_name: String,
    /// Whether this entry represents the local self node.
    pub is_self: bool,
    /// Role (`"owner"`, `"collaborator"`, `"observer"`, or `None` if unset on self).
    pub role: Option<String>,
    /// Trust state (`"self"`, `"pinned"`, `"pending"`, `"revoked"`).
    pub trust_state: String,
    /// Whether the peer currently has an established session (or local node is un-killed).
    pub online: bool,
    /// Activity state (`"working"`, `"waiting"`, or `"offline"`).
    pub activity_state: String,
    /// Whether any unfinished task assigned to this node has been idle beyond `STALL_IDLE_MS`.
    pub stalled: bool,
    /// Host OS and architecture string.
    pub os_arch: String,
    /// Optional GitHub username.
    pub github_username: Option<String>,
    /// Merged sorted deduplicated tags (`self_tags ∪ local_tags`).
    pub tags: Vec<String>,
    /// Observed/subscribed bare channels.
    pub channels: Vec<String>,
    /// Active transport path (`"direct_tcp"`, `"relay_ws_http"`, or `"offline_outbox"`).
    pub transport_path: String,
    /// Persisted direct TCP `host:port` endpoint, if configured.
    pub endpoint: Option<String>,
    /// Pending unacked outbox frame count toward this node.
    pub outbox_pending: usize,
    /// Count of active tasks assigned to this node.
    pub active_tasks_count: usize,
    /// Count of unexpired file leases held by this node.
    pub active_leases_count: usize,
    /// Latest seen timestamp (epoch ms), if known.
    pub last_seen_at: Option<i64>,
    /// Reported AI model identifier for this node, if known.
    #[serde(default)]
    pub ai_model: Option<String>,
    /// Reported AI provider label for this node, if known.
    #[serde(default)]
    pub ai_provider: Option<String>,
    /// Reported host agent adapter label for this node, if known.
    #[serde(default)]
    pub adapter: Option<String>,
    /// Reported `@role(Agent)` callsign for this node, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_callsign: Option<String>,
}

/// Channel cluster membership in [`GraphGroups`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphChannelGroup {
    /// Bare channel name.
    pub name: String,
    /// Sorted member fingerprints participating in or subscribed to the channel.
    pub members: Vec<String>,
}

/// Member tag cluster in [`GraphGroups`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphTagGroup {
    /// Normalized lowercase tag.
    pub tag: String,
    /// Sorted member fingerprints holding this tag.
    pub members: Vec<String>,
}

/// Role cluster in [`GraphGroups`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphRoleGroup {
    /// Role name (`"owner"`, `"collaborator"`, `"observer"`).
    pub role: String,
    /// Sorted member fingerprints with this role.
    pub members: Vec<String>,
}

/// Goal and subtask progress cluster in [`GraphGroups`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphGoalGroup {
    /// Goal identifier.
    pub goal_id: String,
    /// Project identifier.
    pub project_id: String,
    /// Goal title.
    pub title: String,
    /// Optional parent goal identifier.
    pub parent_goal_id: Option<String>,
    /// Workflow mode (`"teamwork"`, `"swarm"`, or `"boost"`).
    pub workflow_mode: String,
    /// Goal state.
    pub state: String,
    /// Linked workflow identifier, if started via `workflow_run`.
    pub workflow_id: Option<String>,
    /// Assigned peer fingerprint, if any.
    pub assigned_to: Option<String>,
    /// Total subtasks under this goal.
    pub subtasks_total: usize,
    /// Verified subtasks count.
    pub subtasks_verified: usize,
    /// Sorted member fingerprints participating in this goal.
    pub members: Vec<String>,
}

/// Organizational groupings for the hive/cluster view.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphGroups {
    /// Channel clusters.
    pub channels: Vec<GraphChannelGroup>,
    /// Member-tag clusters.
    pub tags: Vec<GraphTagGroup>,
    /// Role clusters.
    pub roles: Vec<GraphRoleGroup>,
    /// Goal/workflow clusters.
    pub goals: Vec<GraphGoalGroup>,
}

/// Directed or self-loop edge in [`GraphSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdge {
    /// Unique edge identifier.
    pub id: String,
    /// One of the 12 edge kinds: `"transport"`, `"mention"`, `"broadcast"`, `"unicast"`,
    /// `"reply"`, `"task_assign"`, `"task_verify"`, `"task_dep"`, `"boost"`, `"lease"`,
    /// `"git_sync"`, `"reclaim"`.
    pub kind: String,
    /// Source node fingerprint.
    pub from: String,
    /// Target node fingerprint.
    pub to: String,
    /// Human-readable edge label.
    pub label: String,
    /// Edge weight (e.g. `1 + outbox_pending` for transport edges).
    pub weight: usize,
    /// Current state label (e.g. `"online"`, `"offline"`, `"active"`, `"verified"`).
    pub state: String,
    /// Transport path label when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_path: Option<String>,
    /// Bare channel name when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// Sequence number when message-backed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<i64>,
    /// Reference entity identifier (`msg_id`, `task_id`, `boost_id`, `rel_path`, `bundle_hash`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<String>,
    /// Event timestamp in milliseconds since the Unix epoch.
    pub ts_ms: i64,
}

/// Chronological item in the [`GraphSnapshot`] replay stream (`flows`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphFlowItem {
    /// Unique flow item identifier.
    pub id: String,
    /// Sequence number within its source or node flow counter.
    pub seq: i64,
    /// Event timestamp in milliseconds since the Unix epoch.
    pub ts_ms: i64,
    /// Flow item kind.
    pub kind: String,
    /// Source fingerprint.
    pub from_fp: String,
    /// Resolved source display name.
    pub from_name: String,
    /// Optional target fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_fp: Option<String>,
    /// Optional resolved target display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_name: Option<String>,
    /// Optional bare channel name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// Concise structural summary.
    pub summary: String,
    /// Local delivery evidence, if available; absence means unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_evidence: Option<DeliveryEvidence>,
    /// Optional reference entity identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<String>,
    /// Transport path label, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_path: Option<String>,
    /// Associated tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Reported AI model of the source node, if known.
    #[serde(default)]
    pub from_model: Option<String>,
    /// Reported AI model of the target node, if known.
    #[serde(default)]
    pub to_model: Option<String>,
}

/// Aggregate network/workflow statistics in [`GraphSnapshot`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphStats {
    /// Total nodes (`self` + peers) in the snapshot.
    pub total_nodes: usize,
    /// Count of nodes marked `online == true`.
    pub online_nodes: usize,
    /// Total edges in the snapshot.
    pub total_edges: usize,
    /// Total unacknowledged frames waiting in `outbox`.
    pub outbox_pending_total: usize,
    /// Active (non-terminal) workflows in scope.
    pub active_workflows: usize,
    /// Unfinished tasks whose `updated_at` is older than `STALL_IDLE_MS`.
    pub stalled_tasks: usize,
}

/// Unified member summary (`self` + peers) exposed on [`GraphSnapshot::members`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphMemberSummary {
    /// Node fingerprint.
    pub fingerprint: String,
    /// Resolved display name.
    pub display_name: String,
    /// Whether this entry is the local node.
    pub is_self: bool,
    /// Assigned role (`"owner"`, `"collaborator"`, `"observer"`, or `None`).
    pub role: Option<String>,
    /// Optional group label (from `local_group` or `group:*` tag).
    pub group: Option<String>,
    /// Effective normalized tags.
    pub tags: Vec<String>,
    /// Online/activity state (`"working"`, `"waiting"`, or `"offline"`).
    pub online_state: String,
    /// Active AI model identifier, if known.
    pub ai_model: Option<String>,
    /// Active AI provider label, if known.
    pub ai_provider: Option<String>,
    /// Active agent adapter label, if known.
    pub adapter: Option<String>,
    /// Active `@role(Agent)` callsign, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_callsign: Option<String>,
    /// Active transport kind (`"direct_tcp"`, `"relay_ws_http"`, or `"offline_outbox"`).
    pub transport_kind: String,
    /// Latest seen timestamp (epoch ms), if known.
    pub last_seen_ms: Option<i64>,
}

/// Project summary exposed on [`GraphSnapshot::projects`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphProjectSummary {
    /// Project identifier.
    pub project_id: String,
    /// Project display name.
    pub name: String,
    /// Optional sanitized workspace directory basename hint (for active project).
    pub root_hint: Option<String>,
    /// Whether this is the node's active/effective project.
    pub is_active: bool,
    /// Count of non-revoked peers in this project.
    pub peer_count: usize,
    /// Count of tasks in this project.
    pub task_count: usize,
    /// Count of goals in this project.
    pub goal_count: usize,
}

/// Subtask item within [`GraphPlanGoal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphPlanSubtask {
    /// Linked task ID, if created.
    pub task_id: Option<String>,
    /// Subtask title.
    pub title: String,
    /// Current lifecycle state (`proposed`, `accepted`, `active`, `submitted`, `verified`, etc.).
    pub status: String,
    /// Assigned peer fingerprint, if any.
    pub assignee_fp: Option<String>,
    /// Reported AI model of the assigned peer, if known.
    pub assignee_model: Option<String>,
    /// Blocking dependency IDs/titles.
    pub depends_on: Vec<String>,
}

/// Goal and subtask DAG summary within [`GraphPlanSummary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphPlanGoal {
    /// Goal identifier.
    pub goal_id: String,
    /// Project identifier.
    pub project_id: String,
    /// Goal title.
    pub title: String,
    /// Workflow mode (`"teamwork"`, `"swarm"`, or `"boost"`).
    pub mode: String,
    /// Goal status (`open`, `active`, `completed`, `failed`, `cancelled`).
    pub status: String,
    /// Primary assigned peer fingerprint, if any.
    pub assigned_to: Option<String>,
    /// Planned/active subtasks under this goal.
    pub subtasks: Vec<GraphPlanSubtask>,
}

/// Consolidated plan & task DAG summary exposed on [`GraphSnapshot::plan`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphPlanSummary {
    /// Goals and their subtask DAGs.
    pub goals: Vec<GraphPlanGoal>,
    /// Total goals in scope.
    pub total_goals: usize,
    /// Non-terminal goals in scope.
    pub active_goals: usize,
    /// Total tasks in scope.
    pub total_tasks: usize,
    /// Open (unfinished) tasks in scope.
    pub open_tasks: usize,
    /// Verified/completed tasks in scope.
    pub completed_tasks: usize,
    /// Stalled tasks in scope.
    pub stalled_tasks: usize,
}

/// Concise message preview item inside [`GraphConversationSummary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphConversationMessage {
    /// Unique message identifier.
    pub msg_id: String,
    /// Channel sequence number, if assigned.
    pub seq: Option<i64>,
    /// Author fingerprint.
    pub author_fp: String,
    /// Resolved author display name.
    pub author_name: String,
    /// Reported AI model of the author, if known.
    pub author_model: Option<String>,
    /// Optional recipient fingerprint for directed messages.
    pub to_fp: Option<String>,
    /// Sanitized bounded preview of message text (max 200 UTF-8 bytes).
    pub body_preview: String,
    /// Structured board markers (`[checkpoint]`, `[done]`, `[stall]`, etc.).
    pub markers: Vec<Value>,
    /// Message creation timestamp (epoch ms).
    pub ts_ms: i64,
}

/// Channel conversation thread summary exposed on [`GraphSnapshot::conversations`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphConversationSummary {
    /// Bare channel name.
    pub channel: String,
    /// Number of recent messages in scope on this channel.
    pub message_count: usize,
    /// Timestamp of the latest message on this channel (0 if empty).
    pub last_ts_ms: i64,
    /// Sorted participating member fingerprints.
    pub participants: Vec<String>,
    /// Recent messages in chronological order (up to 25 per channel).
    pub recent_messages: Vec<GraphConversationMessage>,
}

/// Compact tunnel status summary embedded in [`GraphOverviewSummary`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphTunnelSummary {
    /// Active provider (`"cloudflare"`, `"tailscale"`, or `None`).
    pub provider: Option<String>,
    /// Status string (`"stopped"`, `"active"`, `"degraded"`, `"error"`).
    pub status: String,
    /// Effective published HTTPS URL, if active.
    pub effective_url: Option<String>,
    /// Whether health probes currently pass.
    pub healthy: bool,
    /// Post-bind loopback ingress port (`0` when unbound).
    pub ingress_port: u16,
}

/// Swarm overview summary exposed on [`GraphSnapshot::overview`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphOverviewSummary {
    /// Number of online nodes (`self` + peers).
    pub online_count: usize,
    /// Total member count (`self` + peers).
    pub total_members: usize,
    /// Active (non-terminal) goal count.
    pub active_goals: usize,
    /// Open (non-verified/non-cancelled) task count.
    pub open_tasks: usize,
    /// Completed (`verified`) task count.
    pub completed_tasks: usize,
    /// Stalled task count.
    pub stalled_tasks: usize,
    /// Number of flow items in [`GraphSnapshot::flows`].
    pub flow_count: usize,
    /// Current external tunnel publishing summary.
    pub tunnel_status: GraphTunnelSummary,
}

/// Complete Swarm Graph Snapshot returned by `GET /v1/graph` and embedded in `GET /v1/deck`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphSnapshot {
    /// Effective project identifier (`project_filter` or `node.active_project()`).
    pub project_id: String,
    /// Explicit project filter (`None` when querying all projects).
    pub project_filter: Option<String>,
    /// Snapshot generation timestamp (epoch ms).
    pub generated_at_ms: i64,
    /// Local device fingerprint.
    pub self_fp: String,
    /// Topology nodes (`self` + paired peers).
    pub nodes: Vec<GraphNode>,
    /// Organizational groupings (`channels`, `tags`, `roles`, `goals`).
    pub groups: GraphGroups,
    /// Directed and resource edges across all 12 kinds.
    pub edges: Vec<GraphEdge>,
    /// Chronological replay timeline (`ts_ms ASC, seq ASC`).
    pub flows: Vec<GraphFlowItem>,
    /// Aggregate summary counts.
    pub stats: GraphStats,
    /// Unified member roster (`self` + peers) with AI model & transport metadata.
    #[serde(default)]
    pub members: Vec<GraphMemberSummary>,
    /// Known workspace projects with peer/task/goal counts.
    #[serde(default)]
    pub projects: Vec<GraphProjectSummary>,
    /// Active goals, workflows, and task DAG summary.
    #[serde(default)]
    pub plan: GraphPlanSummary,
    /// Channel conversations and recent message previews.
    #[serde(default)]
    pub conversations: Vec<GraphConversationSummary>,
    /// High-level swarm overview (strictly scoped to `GraphSnapshot.overview`).
    #[serde(default)]
    pub overview: GraphOverviewSummary,
    /// Cached external tunnel publisher status snapshot.
    #[serde(default = "default_tunnel_status")]
    pub tunnel: crate::tunnel::TunnelStatus,
}

fn default_tunnel_status() -> crate::tunnel::TunnelStatus {
    crate::tunnel::TunnelStatus {
        enabled: false,
        provider: None,
        mode: None,
        tailscale_mode: None,
        status: "stopped".to_owned(),
        healthy: false,
        ingress_port: 0,
        public_url: None,
        static_url: None,
        effective_url: None,
        has_token: false,
        pid: None,
        started_at_ms: None,
        checked_at_ms: None,
        auto_restart: false,
        last_error: None,
        public_probe_status: None,
        public_probe_latency_ms: None,
        local_probe_ok: None,
    }
}

/// Consolidated payload produced in a single pass for `GET /v1/deck` and `GET /v1/graph`.
#[derive(Debug, Clone, Serialize)]
pub struct DeckSnapshot {
    /// Effective project identifier (matches `project_filter` or `node.active_project()`).
    pub project_id: String,
    /// Explicit project filter (`None` for all-projects view).
    pub project_filter: Option<String>,
    /// Local device fingerprint.
    pub device_fp: String,
    /// Whether the kill switch is engaged.
    pub killed: bool,
    /// Node-level transport state name (`"tunnel_ws_http"`, `"relay_ws_http"`, `"offline_outbox"`).
    pub transport_state: &'static str,
    /// Effective project transport policy summary (`mode`, `revision`, `approved_relays`).
    pub transport_policy: Value,
    /// Local self-node metadata.
    pub local_node: LocalNodeInfo,
    /// Known projects in the local replica.
    pub projects: Vec<Value>,
    /// Enriched peer list entries.
    pub peers: Vec<Value>,
    /// Bare channel names in scope.
    pub channels: Vec<String>,
    /// Goals in scope.
    pub goals: Vec<GoalRecord>,
    /// Workflows in scope.
    pub workflows: Vec<WorkflowStatus>,
    /// Tasks in scope.
    pub tasks: Vec<Value>,
    /// Unexpired file leases in scope.
    pub leases: Vec<Value>,
    /// Enriched board/boost messages in scope.
    pub board_messages: Vec<Value>,
    /// Boost sessions in scope.
    pub boost_sessions: Vec<Value>,
    /// Recent telemetry events in scope.
    pub telemetry_events: Vec<Value>,
    /// Unacked outbox frame count in scope.
    pub outbox_pending: usize,
    /// Pending undrained events in scope.
    pub pending_events: Vec<Event>,
    /// Dropped event count from `EventQueue`.
    pub dropped_events: u64,
    /// Recent audit log entries.
    pub audit_tail: Vec<Value>,
    /// Synthesized swarm graph snapshot.
    pub graph: GraphSnapshot,
}

#[derive(Debug, Clone, Default)]
struct BoardBodyMeta {
    mentions: Vec<String>,
    tags: Vec<String>,
    markers: Vec<Value>,
    thread_id: Option<String>,
    to_fp: Option<String>,
}

fn parse_board_body_meta(raw: &str) -> BoardBodyMeta {
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(raw) else {
        return BoardBodyMeta::default();
    };
    let str_list = |key: &str| -> Vec<String> {
        obj.get(key)
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    };
    let markers = obj
        .get("markers")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let thread_id = obj
        .get("thread_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let to_fp = obj
        .get("to_fp")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    BoardBodyMeta {
        mentions: str_list("mentions"),
        tags: str_list("tags"),
        markers,
        thread_id,
        to_fp,
    }
}

fn bare_channel(project_id: &str, channel_id: &str) -> String {
    let prefix = format!("{project_id}:");
    channel_id
        .strip_prefix(&prefix)
        .unwrap_or(channel_id)
        .to_owned()
}

#[derive(Debug, Clone)]
struct RawPeerRow {
    fingerprint: String,
    display_name: String,
    role: String,
    trust_state: String,
    os_arch: String,
    github_username: Option<String>,
    project_id: String,
    paired_at: i64,
    last_seen_at: Option<i64>,
}

#[derive(Debug, Clone)]
struct RawTaskRow {
    task_id: String,
    project_id: String,
    title: String,
    contract_json: String,
    state: String,
    author_fp: String,
    assignee_fp: Option<String>,
    verifier_fp: Option<String>,
    created_at: i64,
    updated_at: i64,
}

#[derive(Debug, Clone)]
struct RawLeaseRow {
    project_id: String,
    rel_path: String,
    holder_fp: String,
    acquired_at: i64,
    expires_at: i64,
    reason: Option<String>,
}

#[derive(Debug, Clone)]
struct RawMessageRow {
    msg_id: String,
    project_id: String,
    channel_id: String,
    channel: String,
    seq: Option<i64>,
    author_fp: String,
    kind: String,
    body_json: String,
    ref_seq: Option<i64>,
    created_at: i64,
    received_at: i64,
    meta: BoardBodyMeta,
}

#[derive(Debug, Clone)]
struct RawBoostRow {
    boost_id: String,
    project_id: String,
    requester_fp: String,
    responder_fp: String,
    question: String,
    max_rounds: i64,
    turn_budget: i64,
    rounds_used: i64,
    state: String,
    conclusion: Option<String>,
    created_at: i64,
    updated_at: i64,
}

#[derive(Debug, Clone)]
struct RawGitSyncRow {
    project_id: String,
    repo_name: String,
    branch: String,
    bundle_hash: String,
    author_fp: String,
    received_at: i64,
    applied: Option<bool>,
}

fn role_rank(role: &str) -> u8 {
    match role {
        "owner" => 3,
        "collaborator" => 2,
        "observer" => 1,
        _ => 0,
    }
}

fn trust_rank(trust: &str) -> u8 {
    match trust {
        "pinned" => 3,
        "pending" => 2,
        "revoked" => 1,
        _ => 0,
    }
}

fn transport_rank(path: &str) -> u8 {
    match path {
        "direct_tcp" => 3,
        "relay_ws_http" => 2,
        _ => 1,
    }
}

/// Build the consolidated deck and swarm graph snapshot in one pass.
pub async fn load_deck_and_graph(
    node: &Node,
    project_filter: Option<&str>,
    window_ms: Option<i64>,
    limit: usize,
) -> DeckSnapshot {
    let filter_trimmed = project_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let effective_project_id = filter_trimmed
        .clone()
        .unwrap_or_else(|| node.active_project());
    let now = peerpact_store::now_ms();
    let flow_limit = limit.clamp(1, MAX_FLOW_LIMIT);
    let cutoff_ms = window_ms.filter(|&w| w > 0).map(|w| now.saturating_sub(w));

    let transport_policy = node.project_transport_summary(&effective_project_id).await;
    let (transport, _) = node.effective_transport_state();
    let transport_state = if filter_trimmed.as_deref().is_some_and(|pid| {
        node.project_relay_is_offline(pid)
            && transport_policy.get("mode").and_then(Value::as_str) == Some("server_only")
    }) {
        "offline_outbox"
    } else {
        transport_name(transport)
    };
    let killed = node.kill_switch.is_engaged();
    let listening = node.is_listening();

    // 1. Load projects.
    let projects: Vec<Value> = match sqlx::query(
        "SELECT project_id, name, created_at, updated_at
         FROM projects ORDER BY updated_at DESC",
    )
    .fetch_all(node.store.pool())
    .await
    {
        Ok(rows) => rows
            .into_iter()
            .map(|r| {
                json!({
                    "project_id": r.try_get::<String, _>("project_id").unwrap_or_default(),
                    "name": r.try_get::<String, _>("name").unwrap_or_default(),
                    "created_at": r.try_get::<i64, _>("created_at").unwrap_or(0),
                    "updated_at": r.try_get::<i64, _>("updated_at").unwrap_or(0),
                })
            })
            .collect(),
        Err(_) => Vec::new(),
    };

    // 2. Load peers.
    let peer_rows_res = if let Some(ref pid) = filter_trimmed {
        sqlx::query(
            "SELECT fingerprint, display_name, role, trust_state, os_arch, github_username,
                    project_id, paired_at, last_seen_at
             FROM peers WHERE project_id = ? ORDER BY fingerprint",
        )
        .bind(pid)
        .fetch_all(node.store.pool())
        .await
    } else {
        sqlx::query(
            "SELECT fingerprint, display_name, role, trust_state, os_arch, github_username,
                    project_id, paired_at, last_seen_at
             FROM peers ORDER BY fingerprint, project_id",
        )
        .fetch_all(node.store.pool())
        .await
    };
    let raw_peers: Vec<RawPeerRow> = match peer_rows_res {
        Ok(rows) => rows
            .into_iter()
            .filter_map(|row| {
                let fp: String = row.try_get("fingerprint").ok()?;
                Some(RawPeerRow {
                    fingerprint: fp,
                    display_name: row.try_get("display_name").unwrap_or_default(),
                    role: row.try_get("role").unwrap_or_default(),
                    trust_state: row.try_get("trust_state").unwrap_or_default(),
                    os_arch: row.try_get("os_arch").unwrap_or_default(),
                    github_username: row.try_get("github_username").ok().flatten(),
                    project_id: row.try_get("project_id").unwrap_or_default(),
                    paired_at: row.try_get("paired_at").unwrap_or(0),
                    last_seen_at: row.try_get::<Option<i64>, _>("last_seen_at").ok().flatten(),
                })
            })
            .collect(),
        Err(_) => Vec::new(),
    };

    // 3. Load KV maps: tags, endpoints, channel subscriptions, workflows, goals, git_sync.
    let all_peer_tags: HashMap<(String, String), PeerMemberTagsRecord> =
        load_all_peer_member_tags(&node.store)
            .await
            .unwrap_or_default();
    let all_local_tags: HashMap<String, LocalMemberTagsRecord> =
        load_all_local_member_tags(&node.store)
            .await
            .unwrap_or_default();
    let endpoint_map: HashMap<String, String> = node
        .list_peer_endpoints()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(fp, ep)| (fp.to_ascii_lowercase(), ep))
        .collect();

    let db_known_projects: Vec<String> = projects
        .iter()
        .filter_map(|p| p.get("project_id").and_then(Value::as_str))
        .filter(|pid| !pid.trim().is_empty())
        .map(str::to_owned)
        .collect();
    let mut known_projects = db_known_projects.clone();
    if let Some(ref pid) = filter_trimmed {
        if !pid.is_empty() && !known_projects.contains(pid) {
            known_projects.push(pid.clone());
        }
    }

    let all_channel_pairs: Vec<(String, String)> =
        match sqlx::query("SELECT project_id, name FROM channels ORDER BY project_id, name")
            .fetch_all(node.store.pool())
            .await
        {
            Ok(rows) => rows
                .into_iter()
                .filter_map(|r| {
                    let pid = r.try_get::<String, _>("project_id").ok()?;
                    let name = r.try_get::<String, _>("name").ok()?;
                    Some((pid, name))
                })
                .collect(),
            Err(_) => Vec::new(),
        };

    let mut channel_sub_rows: Vec<(String, String)> = Vec::new();
    let mut workflows: Vec<WorkflowStatus> = Vec::new();
    let mut git_syncs: Vec<RawGitSyncRow> = Vec::new();
    if let Ok(kv_rows) = sqlx::query(
        "SELECT k, v FROM local_device
         WHERE k LIKE 'workflow.%' OR k LIKE 'channel_sub.%' OR k LIKE 'channel_sub_v2.%' OR k LIKE 'git_sync.%'
         ORDER BY k",
    )
    .fetch_all(node.store.pool())
    .await
    {
        for row in kv_rows {
            let Ok(k) = row.try_get::<String, _>("k") else {
                continue;
            };
            let Ok(v) = row.try_get::<String, _>("v") else {
                continue;
            };
            if k.starts_with("workflow.") {
                if let Ok(wf) = serde_json::from_str::<WorkflowStatus>(&v) {
                    if filter_trimmed
                        .as_deref()
                        .is_none_or(|pid| wf.project_id == pid)
                    {
                        let snapshot = crate::workflow::reconcile_workflow_snapshot(node, &wf)
                            .await
                            .unwrap_or(wf);
                        workflows.push(snapshot);
                    }
                }
            } else if k.starts_with("channel_sub.") || k.starts_with("channel_sub_v2.") {
                channel_sub_rows.push((k, v));
            } else if let Some(rest) = k.strip_prefix("git_sync.") {
                if let Some((pid, hash_from_key)) = rest.rsplit_once('.') {
                    if filter_trimmed.as_deref().is_some_and(|f| f != pid) {
                        continue;
                    }
                    if let Ok(val) = serde_json::from_str::<Value>(&v) {
                        let author_fp = val
                            .get("author_fp")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        if !author_fp.is_empty() {
                            git_syncs.push(RawGitSyncRow {
                                project_id: pid.to_owned(),
                                repo_name: val
                                    .get("repo_name")
                                    .and_then(Value::as_str)
                                    .unwrap_or("repo")
                                    .to_owned(),
                                branch: val
                                    .get("branch")
                                    .and_then(Value::as_str)
                                    .unwrap_or("main")
                                    .to_owned(),
                                bundle_hash: val
                                    .get("bundle_hash")
                                    .and_then(Value::as_str)
                                    .unwrap_or(hash_from_key)
                                    .to_owned(),
                                author_fp,
                                received_at: val
                                    .get("received_at")
                                    .and_then(Value::as_i64)
                                    .unwrap_or(now),
                                applied: val.get("applied").and_then(Value::as_bool),
                            });
                        }
                    }
                }
            }
        }
    }
    let legacy_tails: Vec<&str> = channel_sub_rows
        .iter()
        .filter_map(|(k, _)| k.strip_prefix("channel_sub."))
        .collect();
    let augmented_channel_pairs = augment_channel_pairs_from_known_projects(
        &all_channel_pairs,
        &db_known_projects,
        &legacy_tails,
    );
    let local_subscribed_channels = resolve_subscribed_channels(
        &channel_sub_rows,
        &augmented_channel_pairs,
        &known_projects,
        filter_trimmed.as_deref(),
    );

    let goals = crate::workflow::goal_list_snapshot(node, filter_trimmed.as_deref(), None)
        .await
        .unwrap_or_default();

    // 4. Load tasks, leases, outbox counts, messages, boost_sessions, channels, telemetry, audit.
    let task_rows_res = if let Some(ref pid) = filter_trimmed {
        sqlx::query(
            "SELECT task_id, project_id, title, contract_json, state, author_fp, assignee_fp,
                    verifier_fp, created_at, updated_at
             FROM tasks WHERE project_id = ? ORDER BY updated_at DESC, rowid DESC LIMIT 200",
        )
        .bind(pid)
        .fetch_all(node.store.pool())
        .await
    } else {
        sqlx::query(
            "SELECT task_id, project_id, title, contract_json, state, author_fp, assignee_fp,
                    verifier_fp, created_at, updated_at
             FROM tasks ORDER BY updated_at DESC, rowid DESC LIMIT 200",
        )
        .fetch_all(node.store.pool())
        .await
    };
    let raw_tasks: Vec<RawTaskRow> = match task_rows_res {
        Ok(rows) => rows
            .into_iter()
            .filter_map(|r| {
                Some(RawTaskRow {
                    task_id: r.try_get("task_id").ok()?,
                    project_id: r.try_get("project_id").unwrap_or_default(),
                    title: r.try_get("title").unwrap_or_default(),
                    contract_json: r.try_get("contract_json").unwrap_or_default(),
                    state: r.try_get("state").unwrap_or_default(),
                    author_fp: r.try_get("author_fp").unwrap_or_default(),
                    assignee_fp: r.try_get::<Option<String>, _>("assignee_fp").ok().flatten(),
                    verifier_fp: r.try_get::<Option<String>, _>("verifier_fp").ok().flatten(),
                    created_at: r.try_get("created_at").unwrap_or(0),
                    updated_at: r.try_get("updated_at").unwrap_or(0),
                })
            })
            .collect(),
        Err(_) => Vec::new(),
    };

    let lease_rows_res = if let Some(ref pid) = filter_trimmed {
        sqlx::query(
            "SELECT project_id, rel_path, holder_fp, acquired_at, expires_at, reason
             FROM file_leases WHERE project_id = ? AND expires_at > ? ORDER BY rel_path",
        )
        .bind(pid)
        .bind(now)
        .fetch_all(node.store.pool())
        .await
    } else {
        sqlx::query(
            "SELECT project_id, rel_path, holder_fp, acquired_at, expires_at, reason
             FROM file_leases WHERE expires_at > ? ORDER BY rel_path",
        )
        .bind(now)
        .fetch_all(node.store.pool())
        .await
    };
    let raw_leases: Vec<RawLeaseRow> = match lease_rows_res {
        Ok(rows) => rows
            .into_iter()
            .filter_map(|r| {
                Some(RawLeaseRow {
                    project_id: r.try_get("project_id").unwrap_or_default(),
                    rel_path: r.try_get("rel_path").ok()?,
                    holder_fp: r.try_get("holder_fp").unwrap_or_default(),
                    acquired_at: r.try_get("acquired_at").unwrap_or(0),
                    expires_at: r.try_get("expires_at").unwrap_or(0),
                    reason: r.try_get::<Option<String>, _>("reason").ok().flatten(),
                })
            })
            .collect(),
        Err(_) => Vec::new(),
    };

    let mut outbox_by_proj_fp: HashMap<(String, String), usize> = HashMap::new();
    let mut outbox_total: usize = 0;
    let outbox_rows_res = if let Some(ref pid) = filter_trimmed {
        sqlx::query(
            "SELECT project_id, peer_fp, COUNT(*) AS cnt
             FROM outbox WHERE project_id = ? AND acked_at IS NULL
             GROUP BY project_id, peer_fp",
        )
        .bind(pid)
        .fetch_all(node.store.pool())
        .await
    } else {
        sqlx::query(
            "SELECT project_id, peer_fp, COUNT(*) AS cnt
             FROM outbox WHERE acked_at IS NULL
             GROUP BY project_id, peer_fp",
        )
        .fetch_all(node.store.pool())
        .await
    };
    if let Ok(rows) = outbox_rows_res {
        for r in rows {
            let pid: String = r.try_get("project_id").unwrap_or_default();
            let peer_fp: Option<String> = r.try_get("peer_fp").ok().flatten();
            let cnt_i64: i64 = r.try_get("cnt").unwrap_or(0);
            let cnt = usize::try_from(cnt_i64.max(0)).unwrap_or(0);
            outbox_total = outbox_total.saturating_add(cnt);
            if let Some(fp) = peer_fp {
                *outbox_by_proj_fp
                    .entry((pid, fp.to_ascii_lowercase()))
                    .or_insert(0) += cnt;
            }
        }
    }

    let msg_rows_res = if let Some(ref pid) = filter_trimmed {
        sqlx::query(
            "SELECT msg_id, project_id, channel_id, seq, author_fp, kind, body_json, ref_seq,
                    created_at, received_at
             FROM messages WHERE project_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 200",
        )
        .bind(pid)
        .fetch_all(node.store.pool())
        .await
    } else {
        sqlx::query(
            "SELECT msg_id, project_id, channel_id, seq, author_fp, kind, body_json, ref_seq,
                    created_at, received_at
             FROM messages ORDER BY created_at DESC, rowid DESC LIMIT 200",
        )
        .fetch_all(node.store.pool())
        .await
    };
    let mut raw_messages: Vec<RawMessageRow> = match msg_rows_res {
        Ok(rows) => rows
            .into_iter()
            .filter_map(|r| {
                let msg_id: String = r.try_get("msg_id").ok()?;
                let pid: String = r.try_get("project_id").unwrap_or_default();
                let channel_id: String = r.try_get("channel_id").unwrap_or_default();
                let body_json: String = r.try_get("body_json").unwrap_or_default();
                let meta = parse_board_body_meta(&body_json);
                Some(RawMessageRow {
                    msg_id,
                    channel: bare_channel(&pid, &channel_id),
                    project_id: pid,
                    channel_id,
                    seq: r.try_get::<Option<i64>, _>("seq").ok().flatten(),
                    author_fp: r.try_get("author_fp").unwrap_or_default(),
                    kind: r.try_get("kind").unwrap_or_default(),
                    body_json,
                    ref_seq: r.try_get::<Option<i64>, _>("ref_seq").ok().flatten(),
                    created_at: r.try_get("created_at").unwrap_or(0),
                    received_at: r.try_get("received_at").unwrap_or(0),
                    meta,
                })
            })
            .collect(),
        Err(_) => Vec::new(),
    };
    raw_messages.reverse();

    let boost_rows_res = if let Some(ref pid) = filter_trimmed {
        sqlx::query(
            "SELECT boost_id, project_id, requester_fp, responder_fp, question, max_rounds,
                    turn_budget, rounds_used, state, conclusion, created_at, updated_at
             FROM boost_sessions WHERE project_id = ? ORDER BY updated_at DESC, rowid DESC LIMIT 100",
        )
        .bind(pid)
        .fetch_all(node.store.pool())
        .await
    } else {
        sqlx::query(
            "SELECT boost_id, project_id, requester_fp, responder_fp, question, max_rounds,
                    turn_budget, rounds_used, state, conclusion, created_at, updated_at
             FROM boost_sessions ORDER BY updated_at DESC, rowid DESC LIMIT 100",
        )
        .fetch_all(node.store.pool())
        .await
    };
    let raw_boosts: Vec<RawBoostRow> = match boost_rows_res {
        Ok(rows) => rows
            .into_iter()
            .filter_map(|r| {
                Some(RawBoostRow {
                    boost_id: r.try_get("boost_id").ok()?,
                    project_id: r.try_get("project_id").unwrap_or_default(),
                    requester_fp: r.try_get("requester_fp").unwrap_or_default(),
                    responder_fp: r.try_get("responder_fp").unwrap_or_default(),
                    question: r.try_get("question").unwrap_or_default(),
                    max_rounds: r.try_get("max_rounds").unwrap_or(4),
                    turn_budget: r.try_get("turn_budget").unwrap_or(12),
                    rounds_used: r.try_get("rounds_used").unwrap_or(0),
                    state: r.try_get("state").unwrap_or_default(),
                    conclusion: r.try_get::<Option<String>, _>("conclusion").ok().flatten(),
                    created_at: r.try_get("created_at").unwrap_or(0),
                    updated_at: r.try_get("updated_at").unwrap_or(0),
                })
            })
            .collect(),
        Err(_) => Vec::new(),
    };

    let telemetry_rows_res = if let Some(ref pid) = filter_trimmed {
        sqlx::query(
            "SELECT event_id, project_id, kind, severity, peer_fp, detail_json, created_at
             FROM telemetry_events WHERE project_id = ? AND kind NOT IN ('graph.board.observe.v1','graph.board.pending.v1') ORDER BY created_at DESC, rowid DESC LIMIT 100",
        )
        .bind(pid)
        .fetch_all(node.store.pool())
        .await
    } else {
        sqlx::query(
            "SELECT event_id, project_id, kind, severity, peer_fp, detail_json, created_at
             FROM telemetry_events WHERE kind NOT IN ('graph.board.observe.v1','graph.board.pending.v1') ORDER BY created_at DESC, rowid DESC LIMIT 100",
        )
        .fetch_all(node.store.pool())
        .await
    };
    let telemetry_events: Vec<Value> = match telemetry_rows_res {
        Ok(rows) => rows
            .into_iter()
            .map(|r| {
                json!({
                    "event_id": r.try_get::<String, _>("event_id").unwrap_or_default(),
                    "project_id": r.try_get::<String, _>("project_id").unwrap_or_default(),
                    "kind": r.try_get::<String, _>("kind").unwrap_or_default(),
                    "severity": r.try_get::<String, _>("severity").unwrap_or_default(),
                    "peer_fp": r.try_get::<Option<String>, _>("peer_fp").ok().flatten(),
                    "detail_json": r.try_get::<Option<String>, _>("detail_json").ok().flatten(),
                    "created_at": r.try_get::<i64, _>("created_at").unwrap_or(0),
                })
            })
            .collect(),
        Err(_) => Vec::new(),
    };

    let mut all_channels_set: BTreeSet<String> = local_subscribed_channels.clone();
    for (ch_pid, ch_name) in &all_channel_pairs {
        if filter_trimmed.as_deref().is_none_or(|pid| pid == ch_pid) {
            let trimmed = ch_name.trim();
            if !trimmed.is_empty() {
                all_channels_set.insert(trimmed.to_owned());
            }
        }
    }

    // 5. Build display name map, AI node profile map, and channel participation map.
    let local_profile = node.get_node_profile().await;
    let peer_profiles = crate::node_profile::load_all_peer_profiles(&node.store)
        .await
        .unwrap_or_default();
    let local_ai_model =
        (!local_profile.ai_model.trim().is_empty()).then(|| local_profile.ai_model.clone());
    let local_ai_provider = local_profile.ai_provider.clone();
    let local_adapter = local_profile.adapter.clone();
    let local_role_callsign = local_profile.role_callsign.clone();

    let mut model_by_fp: HashMap<String, Option<String>> = HashMap::new();
    let mut provider_by_fp: HashMap<String, Option<String>> = HashMap::new();
    let mut adapter_by_fp: HashMap<String, Option<String>> = HashMap::new();
    let mut callsign_by_fp: HashMap<String, Option<String>> = HashMap::new();
    model_by_fp.insert(node.device_fp.to_ascii_lowercase(), local_ai_model.clone());
    provider_by_fp.insert(
        node.device_fp.to_ascii_lowercase(),
        local_ai_provider.clone(),
    );
    adapter_by_fp.insert(node.device_fp.to_ascii_lowercase(), local_adapter.clone());
    callsign_by_fp.insert(
        node.device_fp.to_ascii_lowercase(),
        local_role_callsign.clone(),
    );
    for (fp_low, prof) in &peer_profiles {
        let model_opt = (!prof.ai_model.trim().is_empty()).then(|| prof.ai_model.clone());
        model_by_fp.insert(fp_low.clone(), model_opt);
        provider_by_fp.insert(fp_low.clone(), prof.ai_provider.clone());
        adapter_by_fp.insert(fp_low.clone(), prof.adapter.clone());
        callsign_by_fp.insert(fp_low.clone(), prof.role_callsign.clone());
    }
    let resolve_model = |fp: &str| -> Option<String> {
        model_by_fp.get(&fp.to_ascii_lowercase()).cloned().flatten()
    };

    let local_display_name = node
        .local_display_name()
        .await
        .unwrap_or_else(|| node.device_fp.clone());
    let local_github = node.local_github_username().await;
    let local_role = node.local_role_for_project(&effective_project_id).await;

    let mut display_names_by_proj_fp: HashMap<(String, String), String> = HashMap::new();
    let mut display_names_by_fp: HashMap<String, String> = HashMap::new();
    display_names_by_fp.insert(
        node.device_fp.to_ascii_lowercase(),
        local_display_name.clone(),
    );
    for p in &raw_peers {
        let name = p.display_name.trim();
        if !name.is_empty() {
            let fp_low = p.fingerprint.to_ascii_lowercase();
            display_names_by_proj_fp
                .insert((p.project_id.clone(), fp_low.clone()), name.to_owned());
            let should_overwrite = display_names_by_fp
                .get(&fp_low)
                .is_none_or(|existing| existing.eq_ignore_ascii_case(&p.fingerprint));
            if should_overwrite {
                display_names_by_fp.insert(fp_low, name.to_owned());
            }
        }
    }
    let resolve_name = |pid: &str, fp: &str| -> String {
        if fp.eq_ignore_ascii_case(&node.device_fp) {
            return local_display_name.clone();
        }
        let fp_low = fp.to_ascii_lowercase();
        display_names_by_proj_fp
            .get(&(pid.to_owned(), fp_low.clone()))
            .or_else(|| display_names_by_fp.get(&fp_low))
            .cloned()
            .unwrap_or_else(|| fp.to_owned())
    };

    let mut channels_by_proj_fp: HashMap<(String, String), BTreeSet<String>> = HashMap::new();
    let mut channels_by_fp: HashMap<String, BTreeSet<String>> = HashMap::new();
    for ch in &local_subscribed_channels {
        channels_by_fp
            .entry(node.device_fp.to_ascii_lowercase())
            .or_default()
            .insert(ch.clone());
    }
    for msg in &raw_messages {
        if !msg.channel.is_empty() {
            all_channels_set.insert(msg.channel.clone());
            let fp_low = msg.author_fp.to_ascii_lowercase();
            channels_by_proj_fp
                .entry((msg.project_id.clone(), fp_low.clone()))
                .or_default()
                .insert(msg.channel.clone());
            channels_by_fp
                .entry(fp_low)
                .or_default()
                .insert(msg.channel.clone());
        }
    }

    // 6. Task & lease counts per `(project_id, fp_lower)` and global `fp_lower`.
    let mut active_tasks_by_proj_fp: HashMap<(String, String), usize> = HashMap::new();
    let mut stalled_by_proj_fp: HashMap<(String, String), bool> = HashMap::new();
    let mut stalled_tasks_total: usize = 0;
    let stall_cutoff = now.saturating_sub(STALL_IDLE_MS);
    for t in &raw_tasks {
        let is_unfinished = matches!(
            t.state.as_str(),
            "proposed" | "accepted" | "active" | "blocked"
        );
        let is_stalled = is_unfinished && t.updated_at < stall_cutoff;
        if is_stalled {
            stalled_tasks_total = stalled_tasks_total.saturating_add(1);
        }
        if let Some(ref assignee) = t.assignee_fp {
            let key = (t.project_id.clone(), assignee.to_ascii_lowercase());
            if t.state == "active" {
                *active_tasks_by_proj_fp.entry(key.clone()).or_insert(0) += 1;
            }
            if is_stalled {
                stalled_by_proj_fp.insert(key, true);
            }
        }
    }

    let mut active_leases_by_proj_fp: HashMap<(String, String), usize> = HashMap::new();
    for l in &raw_leases {
        let key = (l.project_id.clone(), l.holder_fp.to_ascii_lowercase());
        *active_leases_by_proj_fp.entry(key).or_insert(0) += 1;
    }

    // 7. Build self node metadata + enriched deck peers + deduplicated GraphNodes.
    let self_low = node.device_fp.to_ascii_lowercase();
    let self_tags: Vec<String> = if let Some(ref pid) = filter_trimmed {
        all_local_tags
            .get(pid)
            .map(|r| r.tags.clone())
            .unwrap_or_default()
    } else {
        let mut union = BTreeSet::new();
        for rec in all_local_tags.values() {
            for t in &rec.tags {
                union.insert(t.clone());
            }
        }
        union.into_iter().collect()
    };
    let self_channels: Vec<String> = channels_by_fp
        .get(&self_low)
        .map(|s| s.iter().cloned().collect())
        .unwrap_or_default();
    let self_active_tasks: usize = active_tasks_by_proj_fp
        .iter()
        .filter(|((_, fp), _)| fp == &self_low)
        .map(|(_, c)| *c)
        .sum();
    let self_active_leases: usize = active_leases_by_proj_fp
        .iter()
        .filter(|((_, fp), _)| fp == &self_low)
        .map(|(_, c)| *c)
        .sum();
    let self_stalled = stalled_by_proj_fp
        .iter()
        .any(|((_, fp), &st)| fp == &self_low && st);
    let self_activity = if self_active_tasks > 0 || self_active_leases > 0 {
        "working"
    } else {
        "waiting"
    };
    let self_transport_path = if killed {
        "offline_outbox"
    } else if listening {
        "direct_tcp"
    } else if transport_state == "relay_ws_http" {
        "relay_ws_http"
    } else if transport_state == "tunnel_ws_http" {
        "direct_tcp"
    } else {
        "offline_outbox"
    };

    let local_node = LocalNodeInfo {
        fingerprint: node.device_fp.clone(),
        display_name: local_display_name.clone(),
        role: local_role.clone(),
        os_arch: host_os_arch(),
        github_username: local_github.clone(),
        tags: self_tags.clone(),
        channels: self_channels.clone(),
        transport_state: transport_state.to_owned(),
        listening,
        workspace_root: node.workspace_root().map(|p| p.display().to_string()),
        activity_state: self_activity.to_owned(),
        ai_model: local_ai_model.clone(),
        ai_provider: local_ai_provider.clone(),
        adapter: local_adapter.clone(),
        role_callsign: local_role_callsign.clone(),
    };

    let online_sessions: HashSet<(String, String)> = node
        .display_online_sessions()
        .into_iter()
        .map(|(fp, pid)| (fp.to_ascii_lowercase(), pid))
        .collect();

    let mut deck_peers: Vec<Value> = Vec::with_capacity(raw_peers.len());
    let mut graph_peers_by_fp: BTreeMap<String, GraphNode> = BTreeMap::new();
    let mut project_peers_map: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut policy_cache: HashMap<String, Value> = HashMap::new();
    policy_cache.insert(effective_project_id.clone(), transport_policy.clone());

    for p in &raw_peers {
        let fp_low = p.fingerprint.to_ascii_lowercase();
        let proj_fp_key = (p.project_id.clone(), fp_low.clone());
        let is_online = online_sessions.contains(&(fp_low.clone(), p.project_id.clone()));
        let (presence_state, last_verified_at_ms) =
            node.verified_presence(&p.project_id, &p.fingerprint);
        let active_tasks_count = active_tasks_by_proj_fp
            .get(&proj_fp_key)
            .copied()
            .unwrap_or(0);
        let active_leases_count = active_leases_by_proj_fp
            .get(&proj_fp_key)
            .copied()
            .unwrap_or(0);
        let outbox_pending = outbox_by_proj_fp.get(&proj_fp_key).copied().unwrap_or(0);
        let stalled = stalled_by_proj_fp
            .get(&proj_fp_key)
            .copied()
            .unwrap_or(false);
        let activity_state = if !is_online {
            "offline"
        } else if active_tasks_count > 0 || active_leases_count > 0 {
            "working"
        } else {
            "waiting"
        };
        let tag_rec = all_peer_tags.get(&proj_fp_key).cloned().unwrap_or_default();
        let merged_tags = merge_member_tags(&tag_rec.self_tags, &tag_rec.local_tags);
        let peer_channels: Vec<String> = channels_by_proj_fp
            .get(&proj_fp_key)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        let endpoint = endpoint_map.get(&fp_low).cloned();
        let (transport_path, _route) = node
            .policy_fenced_transport_and_route(&p.project_id, &p.fingerprint)
            .await;
        let peer_policy = if let Some(cached) = policy_cache.get(&p.project_id) {
            cached.clone()
        } else {
            let summary = node.project_transport_summary(&p.project_id).await;
            policy_cache.insert(p.project_id.clone(), summary.clone());
            summary
        };
        let mem_seen = node.mem_last_seen_at(&p.project_id, &p.fingerprint);
        let last_seen_at = match (p.last_seen_at, mem_seen) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        let peer_model = model_by_fp.get(&fp_low).cloned().flatten();
        let peer_provider = provider_by_fp.get(&fp_low).cloned().flatten();
        let peer_adapter = adapter_by_fp.get(&fp_low).cloned().flatten();
        let peer_role_callsign = callsign_by_fp.get(&fp_low).cloned().flatten();

        deck_peers.push(json!({
            "fingerprint": p.fingerprint,
            "display_name": p.display_name,
            "role": p.role,
            "trust_state": p.trust_state,
            "os_arch": p.os_arch,
            "github_username": p.github_username,
            "project_id": p.project_id,
            "online": is_online,
            "presence_mode":if crate::peer::server::hosted_ws_only(){"authenticated"}else{"legacy"},
            "presence_state":presence_state,"last_verified_at_ms":last_verified_at_ms,
            "activity_state": activity_state,
            "tags": merged_tags,
            "self_tags": tag_rec.self_tags,
            "local_tags": tag_rec.local_tags,
            "paired_at": p.paired_at,
            "last_seen_at": last_seen_at,
            "endpoint": endpoint,
            "channels": peer_channels,
            "outbox_pending": outbox_pending,
            "active_tasks_count": active_tasks_count,
            "active_leases_count": active_leases_count,
            "transport_path": transport_path,
            "transport_mode": peer_policy["mode"],
            "policy_revision": peer_policy["revision"],
            "approved_relays": peer_policy["approved_relays"],
            "stalled": stalled,
            "ai_model": peer_model,
            "ai_provider": peer_provider,
            "adapter": peer_adapter,
            "role_callsign": peer_role_callsign,
        }));

        if p.trust_state != "revoked" {
            project_peers_map
                .entry(p.project_id.clone())
                .or_default()
                .insert(p.fingerprint.clone());
        }

        if let Some(existing) = graph_peers_by_fp.get_mut(&fp_low) {
            if trust_rank(&p.trust_state) > trust_rank(&existing.trust_state) {
                existing.trust_state = p.trust_state.clone();
            }
            if existing
                .role
                .as_deref()
                .is_none_or(|r| role_rank(&p.role) > role_rank(r))
            {
                existing.role = Some(p.role.clone());
            }
            if existing.display_name.eq_ignore_ascii_case(&existing.id)
                && !p.display_name.trim().is_empty()
                && !p.display_name.eq_ignore_ascii_case(&p.fingerprint)
            {
                existing.display_name = p.display_name.clone();
            }
            if existing.github_username.is_none() {
                existing.github_username = p.github_username.clone();
            }
            existing.online |= is_online;
            existing.stalled |= stalled;
            existing.outbox_pending = existing.outbox_pending.saturating_add(outbox_pending);
            existing.active_tasks_count = existing
                .active_tasks_count
                .saturating_add(active_tasks_count);
            existing.active_leases_count = existing
                .active_leases_count
                .saturating_add(active_leases_count);
            existing.activity_state = if !existing.online {
                "offline".to_owned()
            } else if existing.active_tasks_count > 0 || existing.active_leases_count > 0 {
                "working".to_owned()
            } else {
                "waiting".to_owned()
            };
            existing.tags = merge_member_tags(&existing.tags, &merged_tags);
            let mut ch_set: BTreeSet<String> = existing.channels.iter().cloned().collect();
            for ch in &peer_channels {
                ch_set.insert(ch.clone());
            }
            existing.channels = ch_set.into_iter().collect();
            if transport_rank(transport_path) > transport_rank(&existing.transport_path) {
                existing.transport_path = transport_path.to_owned();
            }
            existing.last_seen_at = match (existing.last_seen_at, last_seen_at) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
        } else {
            graph_peers_by_fp.insert(
                fp_low,
                GraphNode {
                    id: p.fingerprint.clone(),
                    display_name: if p.display_name.trim().is_empty() {
                        p.fingerprint.clone()
                    } else {
                        p.display_name.clone()
                    },
                    is_self: false,
                    role: Some(p.role.clone()),
                    trust_state: p.trust_state.clone(),
                    online: is_online,
                    activity_state: activity_state.to_owned(),
                    stalled,
                    os_arch: p.os_arch.clone(),
                    github_username: p.github_username.clone(),
                    tags: merged_tags,
                    channels: peer_channels,
                    transport_path: transport_path.to_owned(),
                    endpoint,
                    outbox_pending,
                    active_tasks_count,
                    active_leases_count,
                    last_seen_at,
                    ai_model: peer_model,
                    ai_provider: peer_provider,
                    adapter: peer_adapter,
                    role_callsign: peer_role_callsign,
                },
            );
        }
    }

    let mut graph_nodes = Vec::with_capacity(1 + graph_peers_by_fp.len());
    graph_nodes.push(GraphNode {
        id: node.device_fp.clone(),
        display_name: local_display_name.clone(),
        is_self: true,
        role: local_role.clone(),
        trust_state: "self".to_owned(),
        online: !killed,
        activity_state: self_activity.to_owned(),
        stalled: self_stalled,
        os_arch: host_os_arch(),
        github_username: local_github.clone(),
        tags: self_tags.clone(),
        channels: self_channels.clone(),
        transport_path: self_transport_path.to_owned(),
        endpoint: node
            .ports
            .peer_bind_addr()
            .ok()
            .map(|addr| addr.to_string()),
        outbox_pending: 0,
        active_tasks_count: self_active_tasks,
        active_leases_count: self_active_leases,
        last_seen_at: Some(now),
        ai_model: local_ai_model.clone(),
        ai_provider: local_ai_provider.clone(),
        adapter: local_adapter.clone(),
        role_callsign: local_role_callsign.clone(),
    });
    graph_nodes.extend(graph_peers_by_fp.into_values());

    // Build canonical node ID lookup (`lowercase -> canonical id`).
    let mut canonical_fp: HashMap<String, String> = HashMap::new();
    for n in &graph_nodes {
        canonical_fp.insert(n.id.to_ascii_lowercase(), n.id.clone());
    }
    let canon = |fp: &str| -> String {
        canonical_fp
            .get(&fp.to_ascii_lowercase())
            .cloned()
            .unwrap_or_else(|| fp.to_owned())
    };

    // 8. Groups (`channels`, `tags`, `roles`, `goals`).
    let mut channel_members: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for ch in &all_channels_set {
        channel_members.entry(ch.clone()).or_default();
    }
    let mut tag_members: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut role_members: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for gn in &graph_nodes {
        for ch in &gn.channels {
            channel_members
                .entry(ch.clone())
                .or_default()
                .insert(gn.id.clone());
        }
        for tag in &gn.tags {
            tag_members
                .entry(tag.clone())
                .or_default()
                .insert(gn.id.clone());
        }
        if let Some(ref r) = gn.role {
            let role_trim = r.trim();
            if !role_trim.is_empty() {
                role_members
                    .entry(role_trim.to_owned())
                    .or_default()
                    .insert(gn.id.clone());
            }
        }
    }
    let goal_groups: Vec<GraphGoalGroup> = goals
        .iter()
        .map(|g| {
            let mut members = BTreeSet::new();
            if !g.author_fp.trim().is_empty() {
                members.insert(canon(&g.author_fp));
            }
            if let Some(ref a) = g.assigned_to {
                if !a.trim().is_empty() {
                    members.insert(canon(a.trim()));
                }
            }
            let mut verified = 0usize;
            for s in &g.subtasks {
                if s.state == "verified" {
                    verified += 1;
                }
                if let Some(ref a) = s.assigned_to {
                    if !a.trim().is_empty() {
                        members.insert(canon(a.trim()));
                    }
                }
            }
            GraphGoalGroup {
                goal_id: g.goal_id.clone(),
                project_id: g.project_id.clone(),
                title: g.title.clone(),
                parent_goal_id: g.parent_goal_id.clone(),
                workflow_mode: g.workflow_mode.clone(),
                state: g.state.clone(),
                workflow_id: g.workflow_id.clone(),
                assigned_to: g.assigned_to.clone(),
                subtasks_total: g.subtasks.len(),
                subtasks_verified: verified,
                members: members.into_iter().collect(),
            }
        })
        .collect();

    let groups = GraphGroups {
        channels: channel_members
            .into_iter()
            .map(|(name, members)| GraphChannelGroup {
                name,
                members: members.into_iter().collect(),
            })
            .collect(),
        tags: tag_members
            .into_iter()
            .map(|(tag, members)| GraphTagGroup {
                tag,
                members: members.into_iter().collect(),
            })
            .collect(),
        roles: role_members
            .into_iter()
            .map(|(role, members)| GraphRoleGroup {
                role,
                members: members.into_iter().collect(),
            })
            .collect(),
        goals: goal_groups,
    };

    // 9. Edges (all 12 kinds).
    let mut edges: Vec<GraphEdge> = Vec::new();
    let include_activity_ts = |ts: i64| -> bool { cutoff_ms.is_none_or(|c| ts >= c) };

    // (1) "transport"
    for gn in &graph_nodes {
        if !gn.is_self && gn.trust_state != "revoked" {
            edges.push(GraphEdge {
                id: format!("transport:{}:{}", node.device_fp, gn.id),
                kind: "transport".to_owned(),
                from: node.device_fp.clone(),
                to: gn.id.clone(),
                label: gn.transport_path.clone(),
                weight: 1usize.saturating_add(gn.outbox_pending),
                state: if gn.online {
                    "online".to_owned()
                } else {
                    "offline".to_owned()
                },
                transport_path: Some(gn.transport_path.clone()),
                channel: None,
                seq: None,
                ref_id: None,
                ts_ms: gn.last_seen_at.unwrap_or(now),
            });
        }
    }

    // Lookup maps for reply & task_dep resolution.
    let mut msg_author_by_seq: HashMap<(String, String, i64), String> = HashMap::new();
    for msg in &raw_messages {
        if let Some(s) = msg.seq {
            msg_author_by_seq.insert(
                (msg.project_id.clone(), msg.channel_id.clone(), s),
                canon(&msg.author_fp),
            );
        }
    }

    // (2) "broadcast", (3) "mention", (4) "unicast", (5) "reply"
    for msg in &raw_messages {
        if !include_activity_ts(msg.created_at) {
            continue;
        }
        let author = canon(&msg.author_fp);

        if let Some(ref target_raw) = msg.meta.to_fp {
            let target = canon(target_raw);
            let tp = if target == node.device_fp {
                None
            } else {
                Some(
                    node.policy_fenced_transport_and_route(&msg.project_id, &target)
                        .await
                        .0
                        .to_owned(),
                )
            };
            edges.push(GraphEdge {
                id: format!("unicast:{}:{target}", msg.msg_id),
                kind: "unicast".to_owned(),
                from: author.clone(),
                to: target,
                label: format!("dm #{}", msg.channel),
                weight: 1,
                state: "sent".to_owned(),
                transport_path: tp,
                channel: Some(msg.channel.clone()),
                seq: msg.seq,
                ref_id: Some(msg.msg_id.clone()),
                ts_ms: msg.created_at,
            });
        }

        if let Some(parent_seq) = msg.ref_seq {
            if let Some(parent_author) =
                msg_author_by_seq.get(&(msg.project_id.clone(), msg.channel_id.clone(), parent_seq))
            {
                edges.push(GraphEdge {
                    id: format!("reply:{}:{parent_seq}", msg.msg_id),
                    kind: "reply".to_owned(),
                    from: author.clone(),
                    to: parent_author.clone(),
                    label: format!("re:#{parent_seq}"),
                    weight: 1,
                    state: "replied".to_owned(),
                    transport_path: None,
                    channel: Some(msg.channel.clone()),
                    seq: msg.seq,
                    ref_id: Some(msg.msg_id.clone()),
                    ts_ms: msg.created_at,
                });
            }
        }

        let mut broadcast_emitted = false;
        let mut mention_targets = BTreeSet::new();
        for m in &msg.meta.mentions {
            if m.eq_ignore_ascii_case("@all") {
                if !broadcast_emitted {
                    broadcast_emitted = true;
                    let mut recipients: BTreeSet<String> = project_peers_map
                        .get(&msg.project_id)
                        .cloned()
                        .unwrap_or_default();
                    if !author.eq_ignore_ascii_case(&node.device_fp) {
                        recipients.insert(node.device_fp.clone());
                    }
                    for peer_id in recipients {
                        if peer_id != author {
                            let tp = if peer_id == node.device_fp {
                                None
                            } else {
                                Some(
                                    node.policy_fenced_transport_and_route(
                                        &msg.project_id,
                                        &peer_id,
                                    )
                                    .await
                                    .0
                                    .to_owned(),
                                )
                            };
                            edges.push(GraphEdge {
                                id: format!("broadcast:{}:{peer_id}", msg.msg_id),
                                kind: "broadcast".to_owned(),
                                from: author.clone(),
                                to: peer_id,
                                label: format!("@all #{}", msg.channel),
                                weight: 1,
                                state: "broadcast".to_owned(),
                                transport_path: tp,
                                channel: Some(msg.channel.clone()),
                                seq: msg.seq,
                                ref_id: Some(msg.msg_id.clone()),
                                ts_ms: msg.created_at,
                            });
                        }
                    }
                }
            } else if !m.starts_with("@#") {
                let raw_ident = m.strip_prefix('@').unwrap_or(m).trim();
                if let Some(target) = canonical_fp.get(&raw_ident.to_ascii_lowercase()) {
                    mention_targets.insert(target.clone());
                }
            }
        }
        for target in mention_targets {
            edges.push(GraphEdge {
                id: format!("mention:{}:{target}", msg.msg_id),
                kind: "mention".to_owned(),
                from: author.clone(),
                to: target,
                label: format!("mention #{}", msg.channel),
                weight: 1,
                state: "mentioned".to_owned(),
                transport_path: None,
                channel: Some(msg.channel.clone()),
                seq: msg.seq,
                ref_id: Some(msg.msg_id.clone()),
                ts_ms: msg.created_at,
            });
        }
    }

    // (6) "task_assign", (7) "task_verify", (8) "task_dep", (9) "reclaim"
    let mut task_owner_by_id: HashMap<(String, String), String> = HashMap::new();
    for t in &raw_tasks {
        let owner = t
            .assignee_fp
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(&canon)
            .unwrap_or_else(|| canon(&t.author_fp));
        task_owner_by_id.insert((t.project_id.clone(), t.task_id.clone()), owner);
    }

    for t in &raw_tasks {
        if !include_activity_ts(t.updated_at) {
            continue;
        }
        let author = canon(&t.author_fp);
        let assignee_opt = t
            .assignee_fp
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(&canon);
        let verifier_opt = t
            .verifier_fp
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(&canon);

        if let Some(ref assignee) = assignee_opt {
            edges.push(GraphEdge {
                id: format!("task_assign:{}:{author}:{assignee}", t.task_id),
                kind: "task_assign".to_owned(),
                from: author.clone(),
                to: assignee.clone(),
                label: t.title.clone(),
                weight: 1,
                state: t.state.clone(),
                transport_path: None,
                channel: Some("tasks".to_owned()),
                seq: None,
                ref_id: Some(t.task_id.clone()),
                ts_ms: t.updated_at,
            });
            if let Some(ref verifier) = verifier_opt {
                if matches!(t.state.as_str(), "submitted" | "verified" | "rejected") {
                    edges.push(GraphEdge {
                        id: format!("task_verify:{}:{assignee}:{verifier}", t.task_id),
                        kind: "task_verify".to_owned(),
                        from: assignee.clone(),
                        to: verifier.clone(),
                        label: t.title.clone(),
                        weight: 1,
                        state: t.state.clone(),
                        transport_path: None,
                        channel: Some("tasks".to_owned()),
                        seq: None,
                        ref_id: Some(t.task_id.clone()),
                        ts_ms: t.updated_at,
                    });
                }
            }
        }

        if let Ok(Value::Object(contract)) = serde_json::from_str::<Value>(&t.contract_json) {
            let down_owner = assignee_opt.clone().unwrap_or_else(|| author.clone());
            if let Some(deps) = contract.get("depends_on").and_then(Value::as_array) {
                for dep in deps {
                    if let Some(dep_id) = dep.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        let up_owner = task_owner_by_id
                            .get(&(t.project_id.clone(), dep_id.to_owned()))
                            .cloned()
                            .unwrap_or_else(|| author.clone());
                        edges.push(GraphEdge {
                            id: format!("task_dep:{dep_id}:{}", t.task_id),
                            kind: "task_dep".to_owned(),
                            from: up_owner,
                            to: down_owner.clone(),
                            label: format!("{dep_id} -> {}", t.task_id),
                            weight: 1,
                            state: t.state.clone(),
                            transport_path: None,
                            channel: Some("tasks".to_owned()),
                            seq: None,
                            ref_id: Some(t.task_id.clone()),
                            ts_ms: t.updated_at,
                        });
                    }
                }
            }
            if let Some(reclaim) = contract.get("reclaim").and_then(Value::as_object) {
                if let Some(dead_fp) = reclaim
                    .get("dead_owner_fp")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let reason = reclaim
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("reclaim");
                    edges.push(GraphEdge {
                        id: format!("reclaim:{}:{dead_fp}", t.task_id),
                        kind: "reclaim".to_owned(),
                        from: canon(dead_fp),
                        to: down_owner,
                        label: reason.to_owned(),
                        weight: 1,
                        state: t.state.clone(),
                        transport_path: None,
                        channel: Some("tasks".to_owned()),
                        seq: None,
                        ref_id: Some(t.task_id.clone()),
                        ts_ms: t.updated_at,
                    });
                }
            }
        }
    }

    // (10) "boost"
    for b in &raw_boosts {
        if !include_activity_ts(b.updated_at) {
            continue;
        }
        let from = canon(&b.requester_fp);
        let to = if !b.responder_fp.trim().is_empty() {
            canon(b.responder_fp.trim())
        } else if from != node.device_fp {
            node.device_fp.clone()
        } else {
            continue;
        };
        edges.push(GraphEdge {
            id: format!("boost:{}", b.boost_id),
            kind: "boost".to_owned(),
            from,
            to,
            label: format!("boost {}/{}", b.rounds_used, b.max_rounds),
            weight: 1,
            state: b.state.clone(),
            transport_path: None,
            channel: Some("boost".to_owned()),
            seq: None,
            ref_id: Some(b.boost_id.clone()),
            ts_ms: b.updated_at,
        });
    }

    // (11) "lease"
    for l in &raw_leases {
        let holder = canon(&l.holder_fp);
        edges.push(GraphEdge {
            id: format!("lease:{}:{}:{holder}", l.project_id, l.rel_path),
            kind: "lease".to_owned(),
            from: holder.clone(),
            to: holder,
            label: l.rel_path.clone(),
            weight: 1,
            state: "active".to_owned(),
            transport_path: None,
            channel: None,
            seq: None,
            ref_id: Some(l.rel_path.clone()),
            ts_ms: l.acquired_at,
        });
    }

    // (12) "git_sync" (inbound KV + outbound FlowEvents / audit)
    let mut seen_git_edges: HashSet<(String, String, String)> = HashSet::new();
    for g in &git_syncs {
        if !include_activity_ts(g.received_at) {
            continue;
        }
        let from = canon(&g.author_fp);
        let to = node.device_fp.clone();
        seen_git_edges.insert((g.bundle_hash.clone(), from.clone(), to.clone()));
        edges.push(GraphEdge {
            id: format!("git_sync:{}:{from}:{to}", g.bundle_hash),
            kind: "git_sync".to_owned(),
            from,
            to,
            label: format!("{}@{}", g.repo_name, g.branch),
            weight: 1,
            state: if g.applied == Some(true) {
                "applied".to_owned()
            } else {
                "staged".to_owned()
            },
            transport_path: None,
            channel: Some("git".to_owned()),
            seq: None,
            ref_id: Some(g.bundle_hash.clone()),
            ts_ms: g.received_at,
        });
    }

    let ring_flows = node.recent_flow_events(filter_trimmed.as_deref());
    for ev in ring_flows.iter().rev() {
        if !include_activity_ts(ev.ts_ms) {
            continue;
        }
        if ev.channel.as_deref() == Some("git")
            && matches!(ev.kind.as_str(), "frame_queued" | "frame_sent")
        {
            if let (Some(ref bundle_hash), Some(ref to_fp)) = (&ev.ref_id, &ev.to_fp) {
                let from = canon(&ev.from_fp);
                let to = canon(to_fp);
                if seen_git_edges.insert((bundle_hash.clone(), from.clone(), to.clone())) {
                    edges.push(GraphEdge {
                        id: format!("git_sync:{bundle_hash}:{from}:{to}"),
                        kind: "git_sync".to_owned(),
                        from,
                        to,
                        label: ev.summary.clone(),
                        weight: 1,
                        state: if ev.kind == "frame_sent" {
                            "sent".to_owned()
                        } else {
                            "queued".to_owned()
                        },
                        transport_path: Some(ev.transport_path.clone()),
                        channel: Some("git".to_owned()),
                        seq: None,
                        ref_id: Some(bundle_hash.clone()),
                        ts_ms: ev.ts_ms,
                    });
                }
            }
        }
    }

    let observed = match filter_trimmed.as_deref() {
        Some(project) => crate::graph_observation::visible(node, project)
            .await
            .unwrap_or_default(),
        None => Vec::new(),
    };
    for o in &observed {
        if !include_activity_ts(o.ts_ms) {
            continue;
        }
        edges.push(GraphEdge {
            id: format!("observed:{}", o.edge_id),
            kind: "unicast".into(),
            from: o.from_fp.clone(),
            to: o.to_fp.clone(),
            label: if o.recipient_reported {
                "Board metadata: recipient reported persisted"
            } else {
                "Board metadata: sender reported persisted"
            }
            .into(),
            weight: 1,
            state: if o.recipient_reported {
                "recipient_reported"
            } else {
                "sender_reported"
            }
            .into(),
            transport_path: None,
            channel: None,
            seq: None,
            ref_id: None,
            ts_ms: o.ts_ms,
        });
    }

    // 10. Flows (chronological replay stream combining DB history + FlowEvent ring buffer).
    let mut flows: Vec<GraphFlowItem> = Vec::new();
    if let Some(project) = filter_trimmed.as_deref() {
        for o in observed {
            if !include_activity_ts(o.ts_ms) {
                continue;
            }
            flows.push(GraphFlowItem {
                id: format!("observed:{}", o.edge_id),
                seq: o.seq,
                ts_ms: o.ts_ms,
                kind: "unicast".into(),
                from_name: resolve_name(project, &o.from_fp),
                to_name: Some(resolve_name(project, &o.to_fp)),
                from_model: resolve_model(&o.from_fp),
                to_model: resolve_model(&o.to_fp),
                from_fp: o.from_fp,
                to_fp: Some(o.to_fp),
                channel: None,
                summary: if o.recipient_reported {
                    "Board metadata: recipient reported persisted"
                } else {
                    "Board metadata: sender reported persisted"
                }
                .into(),
                delivery_evidence: None,
                ref_id: None,
                transport_path: None,
                tags: Vec::new(),
            });
        }
    }

    for msg in &raw_messages {
        if !include_activity_ts(msg.created_at) {
            continue;
        }
        let from_fp = canon(&msg.author_fp);
        let to_fp = msg.meta.to_fp.as_deref().map(&canon);
        let flow_kind = if msg.meta.to_fp.is_some() {
            "unicast".to_owned()
        } else if msg
            .meta
            .mentions
            .iter()
            .any(|m| m.eq_ignore_ascii_case("@all"))
        {
            "broadcast".to_owned()
        } else if msg.ref_seq.is_some() {
            "reply".to_owned()
        } else if !msg.meta.mentions.is_empty() {
            "mention".to_owned()
        } else {
            msg.kind.clone()
        };
        let seq_val = msg.seq.unwrap_or(0);
        flows.push(GraphFlowItem {
            id: format!("msg:{}", msg.msg_id),
            seq: seq_val,
            ts_ms: msg.created_at,
            kind: flow_kind.clone(),
            from_fp: from_fp.clone(),
            from_name: resolve_name(&msg.project_id, &from_fp),
            to_name: to_fp.as_deref().map(|fp| resolve_name(&msg.project_id, fp)),
            from_model: resolve_model(&from_fp),
            to_model: to_fp.as_deref().and_then(&resolve_model),
            to_fp,
            channel: Some(msg.channel.clone()),
            summary: format!(
                "#{} seq {} ({flow_kind}; local record)",
                msg.channel, seq_val
            ),
            delivery_evidence: Some(
                if msg.kind == "board" && !msg.author_fp.eq_ignore_ascii_case(&node.device_fp) {
                    DeliveryEvidence::RecipientPersistedLocal
                } else {
                    DeliveryEvidence::LocalPersisted
                },
            ),
            ref_id: Some(msg.msg_id.clone()),
            transport_path: None,
            tags: msg.meta.tags.clone(),
        });
    }

    for t in &raw_tasks {
        if !include_activity_ts(t.updated_at) {
            continue;
        }
        let from_fp = canon(&t.author_fp);
        let to_fp = t
            .assignee_fp
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(&canon);
        flows.push(GraphFlowItem {
            id: format!("task:{}", t.task_id),
            seq: 0,
            ts_ms: t.updated_at,
            kind: format!("task.{}", t.state),
            from_fp: from_fp.clone(),
            from_name: resolve_name(&t.project_id, &from_fp),
            to_name: to_fp.as_deref().map(|fp| resolve_name(&t.project_id, fp)),
            from_model: resolve_model(&from_fp),
            to_model: to_fp.as_deref().and_then(&resolve_model),
            to_fp,
            channel: Some("tasks".to_owned()),
            summary: format!("task {} ({})", t.title, t.state),
            delivery_evidence: None,
            ref_id: Some(t.task_id.clone()),
            transport_path: None,
            tags: Vec::new(),
        });
    }

    for b in &raw_boosts {
        if !include_activity_ts(b.updated_at) {
            continue;
        }
        let from_fp = canon(&b.requester_fp);
        let to_fp = if !b.responder_fp.trim().is_empty() {
            Some(canon(b.responder_fp.trim()))
        } else if from_fp != node.device_fp {
            Some(node.device_fp.clone())
        } else {
            None
        };
        flows.push(GraphFlowItem {
            id: format!("boost:{}", b.boost_id),
            seq: b.rounds_used,
            ts_ms: b.updated_at,
            kind: format!("boost.{}", b.state),
            from_fp: from_fp.clone(),
            from_name: resolve_name(&b.project_id, &from_fp),
            to_name: to_fp.as_deref().map(|fp| resolve_name(&b.project_id, fp)),
            from_model: resolve_model(&from_fp),
            to_model: to_fp.as_deref().and_then(&resolve_model),
            to_fp,
            channel: Some("boost".to_owned()),
            summary: format!(
                "boost {} ({}, {}/{})",
                b.boost_id, b.state, b.rounds_used, b.max_rounds
            ),
            delivery_evidence: None,
            ref_id: Some(b.boost_id.clone()),
            transport_path: None,
            tags: Vec::new(),
        });
    }

    for g in &git_syncs {
        if !include_activity_ts(g.received_at) {
            continue;
        }
        let from_fp = canon(&g.author_fp);
        flows.push(GraphFlowItem {
            id: format!("git:{}", g.bundle_hash),
            seq: 0,
            ts_ms: g.received_at,
            kind: "git.sync".to_owned(),
            from_fp: from_fp.clone(),
            from_name: resolve_name(&g.project_id, &from_fp),
            to_fp: Some(node.device_fp.clone()),
            to_name: Some(local_display_name.clone()),
            from_model: resolve_model(&from_fp),
            to_model: local_ai_model.clone(),
            channel: Some("git".to_owned()),
            summary: format!("git sync {}@{}", g.repo_name, g.branch),
            delivery_evidence: None,
            ref_id: Some(g.bundle_hash.clone()),
            transport_path: None,
            tags: Vec::new(),
        });
    }

    let mut live_member_tag_counts: HashMap<(String, String, String, Vec<String>), usize> =
        HashMap::new();
    for ev in ring_flows {
        if !include_activity_ts(ev.ts_ms) {
            continue;
        }
        let from_fp = canon(&ev.from_fp);
        let to_fp = ev.to_fp.as_deref().map(&canon);
        if ev.kind == "member_tags" {
            let target_key = ev
                .ref_id
                .as_deref()
                .map(&canon)
                .or_else(|| to_fp.clone())
                .unwrap_or_else(|| from_fp.clone())
                .to_ascii_lowercase();
            *live_member_tag_counts
                .entry((
                    ev.project_id.clone(),
                    from_fp.to_ascii_lowercase(),
                    target_key,
                    ev.tags.clone(),
                ))
                .or_insert(0) += 1;
        }
        flows.push(GraphFlowItem {
            id: ev.id,
            seq: ev.seq,
            ts_ms: ev.ts_ms,
            kind: ev.kind,
            from_fp: from_fp.clone(),
            from_name: resolve_name(&ev.project_id, &from_fp),
            to_name: to_fp.as_deref().map(|fp| resolve_name(&ev.project_id, fp)),
            from_model: resolve_model(&from_fp),
            to_model: to_fp.as_deref().and_then(&resolve_model),
            to_fp,
            channel: ev.channel,
            summary: ev.summary,
            delivery_evidence: ev.delivery_evidence,
            ref_id: ev.ref_id,
            transport_path: Some(ev.transport_path),
            tags: ev.tags,
        });
    }

    // 11. Audit tail (harvest member tag audit items only as restart/eviction fallback).
    let audit_rows = node.store.audit_tail(50).await.unwrap_or_default();
    let audit_tail: Vec<Value> = audit_rows
        .iter()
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
    for entry in audit_rows.iter().rev() {
        if matches!(
            entry.action.as_str(),
            "member.tags_update" | "member.tags_receive"
        ) && entry.result == "ok"
            && include_activity_ts(entry.created_at)
        {
            let detail_obj = entry
                .detail_json
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok());
            let entry_project = detail_obj
                .as_ref()
                .and_then(|v| v.get("project_id"))
                .and_then(Value::as_str)
                .unwrap_or("default");
            if filter_trimmed
                .as_deref()
                .is_some_and(|pid| pid != entry_project)
            {
                continue;
            }
            let tags = detail_obj
                .as_ref()
                .and_then(|v| v.get("tags"))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let target_fp = entry
                .target
                .as_deref()
                .map(&canon)
                .unwrap_or_else(|| node.device_fp.clone());
            let from_fp = if entry.action == "member.tags_receive" {
                target_fp.clone()
            } else {
                node.device_fp.clone()
            };
            let to_fp = if entry.action == "member.tags_receive" {
                node.device_fp.clone()
            } else {
                target_fp.clone()
            };
            let dedup_key = (
                entry_project.to_owned(),
                from_fp.to_ascii_lowercase(),
                target_fp.to_ascii_lowercase(),
                tags.clone(),
            );
            if let Some(cnt) = live_member_tag_counts.get_mut(&dedup_key) {
                if *cnt > 0 {
                    *cnt -= 1;
                    continue;
                }
            }
            flows.push(GraphFlowItem {
                id: format!("audit:{}", entry.entry_id),
                seq: entry.entry_id,
                ts_ms: entry.created_at,
                kind: entry.action.clone(),
                from_fp: from_fp.clone(),
                from_name: resolve_name(entry_project, &from_fp),
                to_fp: Some(to_fp.clone()),
                to_name: Some(resolve_name(entry_project, &to_fp)),
                from_model: resolve_model(&from_fp),
                to_model: resolve_model(&to_fp),
                channel: Some("peers".to_owned()),
                summary: format!("{} ({} tags)", entry.action, tags.len()),
                delivery_evidence: None,
                ref_id: Some(target_fp),
                transport_path: None,
                tags,
            });
        }
    }

    let mut replied_msgs: HashSet<(String, String, i64)> = HashSet::new();
    for m in &raw_messages {
        if let Some(parent_seq) = m.ref_seq {
            if let Some(parent_author) =
                msg_author_by_seq.get(&(m.project_id.clone(), m.channel_id.clone(), parent_seq))
            {
                if !canon(&m.author_fp).eq_ignore_ascii_case(parent_author) {
                    replied_msgs.insert((m.project_id.clone(), m.channel_id.clone(), parent_seq));
                }
            }
        }
    }
    let evidence_rank = |ev: DeliveryEvidence| -> u8 {
        match ev {
            DeliveryEvidence::RecipientPersistedLocal => 6,
            DeliveryEvidence::PeerAckUnverified => 5,
            DeliveryEvidence::RelayAccepted => 4,
            DeliveryEvidence::LocalQueued | DeliveryEvidence::DeferredLocal => 3,
            DeliveryEvidence::RecipientRejectedLocal => 2,
            DeliveryEvidence::LocalPersisted
            | DeliveryEvidence::RecipientAppliedLocal
            | DeliveryEvidence::RecipientAcceptedNoWrite
            | DeliveryEvidence::RecipientResolutionUnknown => 1,
        }
    };
    let mut best_evidence_by_msg_id: HashMap<String, DeliveryEvidence> = HashMap::new();
    for f in &flows {
        let Some(ref ref_id) = f.ref_id else {
            continue;
        };
        let Some(ev) = f.delivery_evidence else {
            continue;
        };
        if f.channel.as_deref() == Some("git") {
            continue;
        }
        best_evidence_by_msg_id
            .entry(ref_id.clone())
            .and_modify(|cur| {
                if evidence_rank(ev) > evidence_rank(*cur) {
                    *cur = ev;
                }
            })
            .or_insert(ev);
    }

    flows.sort_by(|a, b| {
        a.ts_ms
            .cmp(&b.ts_ms)
            .then_with(|| a.seq.cmp(&b.seq))
            .then_with(|| a.id.cmp(&b.id))
    });
    if flows.len() > flow_limit {
        let drop_n = flows.len().saturating_sub(flow_limit);
        flows.drain(0..drop_n);
    }

    // 12. Stats & extended Swarm views (members, projects, plan, conversations, overview, tunnel).
    let active_workflows = workflows
        .iter()
        .filter(|wf| !matches!(wf.state.as_str(), "completed" | "failed" | "cancelled"))
        .count();
    let stats = GraphStats {
        total_nodes: graph_nodes.len(),
        online_nodes: graph_nodes.iter().filter(|n| n.online).count(),
        total_edges: edges.len(),
        outbox_pending_total: outbox_total,
        active_workflows,
        stalled_tasks: stalled_tasks_total,
    };

    let local_group = node.local_group_for_project(&effective_project_id).await;
    let members: Vec<GraphMemberSummary> = graph_nodes
        .iter()
        .map(|gn| {
            let group = if gn.is_self {
                local_group.clone().or_else(|| {
                    gn.tags
                        .iter()
                        .find_map(|t| t.strip_prefix("group:").map(str::to_owned))
                })
            } else {
                gn.tags
                    .iter()
                    .find_map(|t| t.strip_prefix("group:").map(str::to_owned))
            };
            GraphMemberSummary {
                fingerprint: gn.id.clone(),
                display_name: gn.display_name.clone(),
                is_self: gn.is_self,
                role: gn.role.clone(),
                group,
                tags: gn.tags.clone(),
                online_state: gn.activity_state.clone(),
                ai_model: gn.ai_model.clone(),
                ai_provider: gn.ai_provider.clone(),
                adapter: gn.adapter.clone(),
                role_callsign: gn.role_callsign.clone(),
                transport_kind: gn.transport_path.clone(),
                last_seen_ms: gn.last_seen_at,
            }
        })
        .collect();

    let mut task_counts_by_proj: HashMap<String, usize> = HashMap::new();
    let mut open_tasks_total: usize = 0;
    let mut completed_tasks_total: usize = 0;
    for t in &raw_tasks {
        *task_counts_by_proj.entry(t.project_id.clone()).or_insert(0) += 1;
        if t.state == "verified" {
            completed_tasks_total = completed_tasks_total.saturating_add(1);
        } else if t.state != "cancelled" {
            open_tasks_total = open_tasks_total.saturating_add(1);
        }
    }
    let mut goal_counts_by_proj: HashMap<String, usize> = HashMap::new();
    for g in &goals {
        *goal_counts_by_proj.entry(g.project_id.clone()).or_insert(0) += 1;
    }
    let ws_hint = node.workspace_root().and_then(|p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .map(str::to_owned)
            .filter(|s| !s.is_empty())
    });
    let mut project_summaries: Vec<GraphProjectSummary> = projects
        .iter()
        .filter_map(|p| {
            let pid = p.get("project_id").and_then(Value::as_str)?.to_owned();
            let name = p
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(&pid)
                .to_owned();
            let is_active = pid == effective_project_id;
            Some(GraphProjectSummary {
                peer_count: project_peers_map.get(&pid).map_or(0, BTreeSet::len),
                task_count: task_counts_by_proj.get(&pid).copied().unwrap_or(0),
                goal_count: goal_counts_by_proj.get(&pid).copied().unwrap_or(0),
                root_hint: if is_active { ws_hint.clone() } else { None },
                is_active,
                project_id: pid,
                name,
            })
        })
        .collect();
    if !project_summaries
        .iter()
        .any(|p| p.project_id == effective_project_id)
    {
        project_summaries.insert(
            0,
            GraphProjectSummary {
                project_id: effective_project_id.clone(),
                name: effective_project_id.clone(),
                root_hint: ws_hint,
                is_active: true,
                peer_count: project_peers_map
                    .get(&effective_project_id)
                    .map_or(0, BTreeSet::len),
                task_count: task_counts_by_proj
                    .get(&effective_project_id)
                    .copied()
                    .unwrap_or(0),
                goal_count: goal_counts_by_proj
                    .get(&effective_project_id)
                    .copied()
                    .unwrap_or(0),
            },
        );
    }

    let plan_goals: Vec<GraphPlanGoal> = goals
        .iter()
        .map(|g| GraphPlanGoal {
            goal_id: g.goal_id.clone(),
            project_id: g.project_id.clone(),
            title: g.title.clone(),
            mode: g.workflow_mode.clone(),
            status: g.state.clone(),
            assigned_to: g.assigned_to.clone(),
            subtasks: g
                .subtasks
                .iter()
                .map(|s| GraphPlanSubtask {
                    task_id: s.task_id.clone(),
                    title: s.title.clone(),
                    status: s.state.clone(),
                    assignee_fp: s.assigned_to.clone(),
                    assignee_model: s.assigned_to.as_deref().and_then(&resolve_model),
                    depends_on: s.depends_on.clone(),
                })
                .collect(),
        })
        .collect();
    let active_goals_count = goals
        .iter()
        .filter(|g| !matches!(g.state.as_str(), "completed" | "failed" | "cancelled"))
        .count();
    let plan = GraphPlanSummary {
        total_goals: plan_goals.len(),
        active_goals: active_goals_count,
        total_tasks: raw_tasks.len(),
        open_tasks: open_tasks_total,
        completed_tasks: completed_tasks_total,
        stalled_tasks: stalled_tasks_total,
        goals: plan_goals,
    };

    let mut conv_map: BTreeMap<String, Vec<&RawMessageRow>> = BTreeMap::new();
    for ch in &all_channels_set {
        conv_map.entry(ch.clone()).or_default();
    }
    for msg in &raw_messages {
        if !msg.channel.trim().is_empty() && include_activity_ts(msg.created_at) {
            conv_map.entry(msg.channel.clone()).or_default().push(msg);
        }
    }
    let mut conversations: Vec<GraphConversationSummary> = conv_map
        .into_iter()
        .map(|(channel, msgs)| {
            let message_count = msgs.len();
            let last_ts_ms = msgs.iter().map(|m| m.created_at).max().unwrap_or(0);
            let mut participants_set: BTreeSet<String> = BTreeSet::new();
            for m in &msgs {
                participants_set.insert(canon(&m.author_fp));
                if let Some(ref to) = m.meta.to_fp {
                    participants_set.insert(canon(to));
                }
            }
            let start = msgs.len().saturating_sub(25);
            let recent_messages = msgs[start..]
                .iter()
                .map(|m| {
                    let author_fp = canon(&m.author_fp);
                    let raw_text = crate::tools::extract_board_text(&m.body_json);
                    let clean_text = crate::tools::strip_peer_control_chars(&raw_text);
                    let (preview, truncated) = crate::tools::clamp_utf8_bytes(&clean_text, 200);
                    let body_preview = if truncated {
                        format!("{preview}...")
                    } else {
                        preview.to_owned()
                    };
                    GraphConversationMessage {
                        msg_id: m.msg_id.clone(),
                        seq: m.seq,
                        author_name: resolve_name(&m.project_id, &author_fp),
                        author_model: resolve_model(&author_fp),
                        author_fp,
                        to_fp: m.meta.to_fp.as_deref().map(&canon),
                        body_preview,
                        markers: m.meta.markers.clone(),
                        ts_ms: m.created_at,
                    }
                })
                .collect();
            GraphConversationSummary {
                channel,
                message_count,
                last_ts_ms,
                participants: participants_set.into_iter().collect(),
                recent_messages,
            }
        })
        .collect();
    conversations.sort_by(|a, b| {
        b.last_ts_ms
            .cmp(&a.last_ts_ms)
            .then_with(|| a.channel.cmp(&b.channel))
    });

    let tunnel = node.tunnel_manager().cached_status();
    let overview = GraphOverviewSummary {
        online_count: stats.online_nodes,
        total_members: stats.total_nodes,
        active_goals: active_goals_count,
        open_tasks: open_tasks_total,
        completed_tasks: completed_tasks_total,
        stalled_tasks: stalled_tasks_total,
        flow_count: flows.len(),
        tunnel_status: GraphTunnelSummary {
            provider: tunnel.provider.clone(),
            status: tunnel.status.clone(),
            effective_url: tunnel.effective_url.clone(),
            healthy: tunnel.healthy,
            ingress_port: tunnel.ingress_port,
        },
    };

    let graph = GraphSnapshot {
        project_id: effective_project_id.clone(),
        project_filter: filter_trimmed.clone(),
        generated_at_ms: now,
        self_fp: node.device_fp.clone(),
        nodes: graph_nodes,
        groups,
        edges,
        flows,
        stats,
        members,
        projects: project_summaries,
        plan,
        conversations,
        overview,
        tunnel,
    };

    // 13. Enrich deck board_messages (keep latest 100 in chronological order).
    let board_start = raw_messages.len().saturating_sub(100);
    let board_messages: Vec<Value> = raw_messages[board_start..]
        .iter()
        .map(|msg| {
            let is_replied = msg.seq.is_some_and(|s| {
                replied_msgs.contains(&(msg.project_id.clone(), msg.channel_id.clone(), s))
            });
            let is_inbound = !msg.author_fp.eq_ignore_ascii_case(&node.device_fp);
            let evidence = best_evidence_by_msg_id.get(&msg.msg_id).copied();
            let delivery_state = if is_replied {
                "replied"
            } else if is_inbound {
                "recipient_persisted"
            } else {
                match evidence {
                    Some(DeliveryEvidence::RecipientPersistedLocal) => "recipient_persisted",
                    Some(DeliveryEvidence::PeerAckUnverified) => "peer_acked",
                    Some(DeliveryEvidence::RelayAccepted) => "relay_acked",
                    Some(DeliveryEvidence::LocalQueued | DeliveryEvidence::DeferredLocal) => {
                        "queued"
                    }
                    Some(DeliveryEvidence::RecipientRejectedLocal) => "rejected",
                    _ => "local_persisted",
                }
            };
            let resolved_evidence = if is_inbound {
                Some(DeliveryEvidence::RecipientPersistedLocal)
            } else {
                evidence.or(Some(DeliveryEvidence::LocalPersisted))
            };
            json!({
                "msg_id": msg.msg_id,
                "project_id": msg.project_id,
                "channel_id": msg.channel_id,
                "channel": msg.channel,
                "seq": msg.seq,
                "author_fp": msg.author_fp,
                "author_name": resolve_name(&msg.project_id, &msg.author_fp),
                "kind": msg.kind,
                "body": msg.body_json,
                "mentions": msg.meta.mentions,
                "tags": msg.meta.tags,
                "markers": msg.meta.markers,
                "thread_id": msg.meta.thread_id,
                "to_fp": msg.meta.to_fp,
                "ref_seq": msg.ref_seq,
                "created_at": msg.created_at,
                "received_at": msg.received_at,
                "delivery_state": delivery_state,
                "delivery_evidence": resolved_evidence,
                "delivery_evidence_label": resolved_evidence.map(DeliveryEvidence::label),
            })
        })
        .collect();

    let tasks_json: Vec<Value> = raw_tasks
        .into_iter()
        .map(|t| {
            json!({
                "task_id": t.task_id,
                "project_id": t.project_id,
                "title": t.title,
                "contract_json": t.contract_json,
                "state": t.state,
                "author_fp": t.author_fp,
                "assignee_fp": t.assignee_fp,
                "verifier_fp": t.verifier_fp,
                "created_at": t.created_at,
                "updated_at": t.updated_at,
            })
        })
        .collect();

    let leases_json: Vec<Value> = raw_leases
        .into_iter()
        .map(|l| {
            json!({
                "project_id": l.project_id,
                "rel_path": l.rel_path,
                "holder_fp": l.holder_fp,
                "acquired_at": l.acquired_at,
                "expires_at": l.expires_at,
                "reason": l.reason,
            })
        })
        .collect();

    let boost_sessions_json: Vec<Value> = raw_boosts
        .into_iter()
        .map(|b| {
            json!({
                "boost_id": b.boost_id,
                "project_id": b.project_id,
                "requester_fp": b.requester_fp,
                "responder_fp": b.responder_fp,
                "question": b.question,
                "max_rounds": b.max_rounds,
                "turn_budget": b.turn_budget,
                "rounds_used": b.rounds_used,
                "state": b.state,
                "conclusion": b.conclusion,
                "created_at": b.created_at,
                "updated_at": b.updated_at,
            })
        })
        .collect();

    let pending_events: Vec<Event> = node
        .events
        .pending(0)
        .into_iter()
        .filter(|ev| {
            filter_trimmed
                .as_deref()
                .is_none_or(|pid| ev.project_id == pid)
        })
        .collect();

    DeckSnapshot {
        project_id: effective_project_id,
        project_filter: filter_trimmed,
        device_fp: node.device_fp.clone(),
        killed,
        transport_state,
        transport_policy,
        local_node,
        projects,
        peers: deck_peers,
        channels: all_channels_set.into_iter().collect(),
        goals,
        workflows,
        tasks: tasks_json,
        leases: leases_json,
        board_messages,
        boost_sessions: boost_sessions_json,
        telemetry_events,
        outbox_pending: outbox_total,
        pending_events,
        dropped_events: node.events.dropped_events(),
        audit_tail,
        graph,
    }
}

/// Build only a [`GraphSnapshot`] for the given optional project filter, time window, and flow limit.
pub async fn build_graph_snapshot(
    node: &Node,
    project_filter: Option<&str>,
    window_ms: Option<i64>,
    limit: usize,
) -> GraphSnapshot {
    load_deck_and_graph(node, project_filter, window_ms, limit)
        .await
        .graph
}

/// Format an unambiguous length-prefixed `channel_sub_v2.<pid_len>.<project_id>.<channel>` key.
pub(crate) fn format_channel_sub_v2_key(project_id: &str, channel: &str) -> String {
    format!("channel_sub_v2.{}.{project_id}.{channel}", project_id.len())
}

/// Parse a length-prefixed `channel_sub_v2.<pid_len>.<project_id>.<channel>` KV key
/// into `(project_id, channel)`.
pub(crate) fn parse_channel_sub_v2_key(key: &str) -> Option<(String, String)> {
    let rest = key.strip_prefix("channel_sub_v2.")?;
    let (len_str, payload) = rest.split_once('.')?;
    if len_str.is_empty() || !len_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let pid_len: usize = len_str.parse().ok()?;
    let dot_end = pid_len.checked_add(1)?;
    if pid_len == 0 || payload.len() <= dot_end || !payload.is_char_boundary(pid_len) {
        return None;
    }
    if payload.as_bytes().get(pid_len) != Some(&b'.') {
        return None;
    }
    let pid = &payload[..pid_len];
    let ch = payload[dot_end..].trim();
    if pid.trim().is_empty() || ch.is_empty() {
        return None;
    }
    Some((pid.to_owned(), ch.to_owned()))
}

/// Augment SQLite `channels` `(project_id, name)` pairs with implied pairs for
/// pre-existing `db_known_projects` (rows actually present in SQLite `projects`)
/// that currently have **zero** rows in `channels`, evaluated across `raw_tails`.
///
/// This prevents `table_matches.len() == 1` in [`resolve_legacy_channel_sub_owner`]
/// from hijacking a channel-less dotted project's legacy `channel_sub.<pid>.<ch>` row
/// when a shorter colliding project already has a `channels` row, while preserving
/// `channels`-table disambiguation for projects whose channels are already populated.
pub(crate) fn augment_channel_pairs_from_known_projects(
    channel_pairs: &[(String, String)],
    db_known_projects: &[String],
    raw_tails: &[&str],
) -> Vec<(String, String)> {
    let projects_with_channels: HashSet<&str> = channel_pairs
        .iter()
        .map(|(pid, _)| pid.trim())
        .filter(|pid| !pid.is_empty())
        .collect();
    let mut out = channel_pairs.to_vec();
    for pid in db_known_projects {
        let pid_t = pid.trim();
        if pid_t.is_empty() || projects_with_channels.contains(pid_t) {
            continue;
        }
        for raw_tail in raw_tails {
            if let Some(ch_rem) = raw_tail
                .strip_prefix(pid_t)
                .and_then(|s| s.strip_prefix('.'))
            {
                let ch_t = ch_rem.trim();
                if !ch_t.is_empty()
                    && !out
                        .iter()
                        .any(|(p, c)| p.trim() == pid_t && c.trim() == ch_t)
                {
                    out.push((pid_t.to_owned(), ch_t.to_owned()));
                }
            }
        }
    }
    out
}

/// Resolve the owning `(project_id, channel)` for a legacy `channel_sub.<project_id>.<channel>`
/// suffix (`rest`) using existing `channels` rows and `projects` entries.
pub(crate) fn resolve_legacy_channel_sub_owner(
    rest: &str,
    channel_pairs: &[(String, String)],
    known_projects: &[String],
    allow_split_fallback: bool,
) -> Option<(String, String)> {
    let mut table_matches: BTreeSet<(&str, &str)> = BTreeSet::new();
    for (pid, ch) in channel_pairs {
        let pid_t = pid.trim();
        let ch_t = ch.trim();
        if !pid_t.is_empty() && !ch_t.is_empty() && format!("{pid_t}.{ch_t}") == rest {
            table_matches.insert((pid_t, ch_t));
        }
    }
    if table_matches.len() == 1 {
        return table_matches
            .into_iter()
            .next()
            .map(|(owner, ch)| (owner.to_owned(), ch.to_owned()));
    }

    let longest_match = known_projects
        .iter()
        .filter_map(|pid| {
            let pid_t = pid.trim();
            if pid_t.is_empty() {
                return None;
            }
            rest.strip_prefix(pid_t)
                .and_then(|s| s.strip_prefix('.'))
                .and_then(|ch| {
                    let ch_t = ch.trim();
                    (!ch_t.is_empty()).then_some((pid_t, ch_t))
                })
        })
        .max_by_key(|(pid, _)| pid.len());
    if let Some((owner, ch)) = longest_match {
        return Some((owner.to_owned(), ch.to_owned()));
    }

    if allow_split_fallback {
        if let Some((owner, ch)) = rest.split_once('.') {
            let owner_t = owner.trim();
            let ch_t = ch.trim();
            if !owner_t.is_empty() && !ch_t.is_empty() {
                return Some((owner_t.to_owned(), ch_t.to_owned()));
            }
        }
    }
    None
}

/// Resolve subscribed bare channel names from `channel_sub_v2.*` and legacy `channel_sub.*` KV rows.
///
/// Unambiguous `channel_sub_v2.*` entries always supersede legacy `channel_sub.*` entries sharing
/// the same raw `<project_id>.<channel>` tail so colliding project/channel pairs (e.g. `"acme"` +
/// `"v2.ops"` alongside `"acme.v2"` + `"ops"`) never clobber or hijack one another.
pub(crate) fn resolve_subscribed_channels(
    sub_rows: &[(String, String)],
    channel_pairs: &[(String, String)],
    known_projects: &[String],
    filter_pid: Option<&str>,
) -> BTreeSet<String> {
    let mut v2_subs: BTreeMap<(String, String), bool> = BTreeMap::new();
    let mut covered_raw: HashSet<String> = HashSet::new();

    for (k, v) in sub_rows {
        if let Some((owner, ch)) = parse_channel_sub_v2_key(k) {
            covered_raw.insert(format!("{owner}.{ch}"));
            v2_subs.insert((owner, ch), v.trim() == "subscribed");
        }
    }

    let mut legacy_subs: BTreeSet<(String, String)> = BTreeSet::new();
    for (k, v) in sub_rows {
        let Some(rest) = k.strip_prefix("channel_sub.") else {
            continue;
        };
        if covered_raw.contains(rest) || v.trim() != "subscribed" {
            continue;
        }
        if let Some((owner, ch)) = resolve_legacy_channel_sub_owner(
            rest,
            channel_pairs,
            known_projects,
            filter_pid.is_none(),
        ) {
            legacy_subs.insert((owner, ch));
        }
    }

    let mut out = BTreeSet::new();
    for ((owner, ch), subscribed) in v2_subs {
        if subscribed && filter_pid.is_none_or(|pid| pid == owner) {
            out.insert(ch);
        }
    }
    for (owner, ch) in legacy_subs {
        if filter_pid.is_none_or(|pid| pid == owner) {
            out.insert(ch);
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::tools::Ports;
    use peerpact_store::Store;

    #[tokio::test]
    async fn empty_node_graph_snapshot_is_valid_and_safe() {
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

        let snap = build_graph_snapshot(&node, None, None, 200).await;
        assert_eq!(snap.self_fp, "aabbccdd");
        assert_eq!(snap.project_id, "default");
        assert_eq!(snap.nodes.len(), 1);
        assert!(snap.nodes[0].is_self);
        assert_eq!(snap.stats.total_nodes, 1);
        assert_eq!(snap.stats.online_nodes, 1);
        assert_eq!(snap.stats.total_edges, 0);
    }

    #[tokio::test]
    async fn malformed_board_body_and_multi_project_dedup_work() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("replica.db")).await.unwrap();
        let node = Node::new(
            store,
            Ports::default(),
            "11223344",
            None,
            dir.path().join("blobs"),
        )
        .unwrap();

        for pid in ["proj-a", "proj-b"] {
            node.store.upsert_project(pid, pid, None).await.unwrap();
            sqlx::query(
                "INSERT INTO peers
                   (project_id, fingerprint, display_name, github_username, os_arch, role, pubkey,
                    paired_at, last_seen_at, trust_state)
                 VALUES (?, 'deadbeef', 'Bob', 'bob-gh', 'linux-x86_64', 'collaborator', X'00', 1000, 2000, 'pinned')",
            )
            .bind(pid)
            .execute(node.store.pool())
            .await
            .unwrap();
        }
        node.store
            .set_local(
                "member_tags.proj-a.deadbeef",
                r#"{"self_tags":["rust"],"local_tags":[]}"#,
            )
            .await
            .unwrap();
        node.store
            .set_local(
                "member_tags.proj-b.deadbeef",
                r#"{"self_tags":[],"local_tags":["reviewer"]}"#,
            )
            .await
            .unwrap();

        // Malformed + scalar JSON rows in messages must not break graph or deck.
        node.store
            .ensure_channel("proj-a:general", "proj-a", "general")
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO messages
               (msg_id, project_id, channel_id, seq, author_fp, kind, body_json, ref_seq, created_at, received_at)
             VALUES
               ('m-bad', 'proj-a', 'proj-a:general', 1, 'deadbeef', 'board', '{not-json', NULL, 1000, 1000),
               ('m-scalar', 'proj-a', 'proj-a:general', 2, 'deadbeef', 'board', '\"scalar-str\"', NULL, 2000, 2000)",
        )
        .execute(node.store.pool())
        .await
        .unwrap();

        let deck = load_deck_and_graph(&node, None, None, 10).await;
        assert_eq!(deck.peers.len(), 2, "deck keeps per-project peer rows");
        assert_eq!(
            deck.graph.nodes.len(),
            2,
            "graph deduplicates physical peer across projects"
        );
        let peer_node = deck
            .graph
            .nodes
            .iter()
            .find(|n| n.id == "deadbeef")
            .expect("deduplicated peer node");
        assert_eq!(peer_node.tags, vec!["reviewer", "rust"]);
        assert_eq!(deck.board_messages.len(), 2);
        assert_eq!(deck.board_messages[0]["author_name"], "Bob");
    }

    #[tokio::test]
    async fn window_ms_limit_clamping_and_flow_ring_capacity_privacy() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("replica.db")).await.unwrap();
        let node = Node::new(
            store,
            Ports::default(),
            "11223344",
            None,
            dir.path().join("blobs"),
        )
        .unwrap();

        for i in 0..(FLOW_RING_CAPACITY + 25) {
            node.record_flow_event(
                "proj-w",
                "frame_queued",
                &node.device_fp,
                Some("deadbeef"),
                Some("general"),
                &format!("board frame (#general) #{i}"),
                Some(&format!("m-{i}")),
                "relay_ws_http",
                Vec::new(),
            );
        }
        let ring = node.recent_flow_events(Some("proj-w"));
        assert_eq!(ring.len(), FLOW_RING_CAPACITY);
        assert_eq!(ring[0].ref_id.as_deref(), Some("m-25"));

        // limit clamping: 0 clamps to 1; > MAX_FLOW_LIMIT clamps to MAX_FLOW_LIMIT.
        let clamped_min = build_graph_snapshot(&node, Some("proj-w"), None, 0).await;
        assert_eq!(clamped_min.flows.len(), 1);
        assert_eq!(clamped_min.flows[0].ref_id.as_deref(), Some("m-536"));

        let all_capped = build_graph_snapshot(&node, Some("proj-w"), None, 9_999).await;
        assert_eq!(all_capped.flows.len(), MAX_FLOW_LIMIT);

        // Old DB rows outside window_ms are filtered out while transport/leases remain.
        node.store
            .upsert_project("proj-w", "proj-w", None)
            .await
            .unwrap();
        node.store
            .ensure_channel("proj-w:general", "proj-w", "general")
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO messages
               (msg_id, project_id, channel_id, seq, author_fp, kind, body_json, ref_seq, created_at, received_at)
             VALUES ('m-old', 'proj-w', 'proj-w:general', 1, '11223344', 'board', '{\"text\":\"TOP_SECRET_MSG\",\"mentions\":[\"@all\"]}', NULL, 1000, 1000)",
        )
        .execute(node.store.pool())
        .await
        .unwrap();
        let windowed = build_graph_snapshot(&node, Some("proj-w"), Some(60_000), 200).await;
        assert!(!windowed
            .flows
            .iter()
            .any(|f| f.ref_id.as_deref() == Some("m-old")));
        assert!(!windowed
            .edges
            .iter()
            .any(|e| e.ref_id.as_deref() == Some("m-old")));
    }

    #[test]
    fn parse_channel_sub_v2_key_handles_utf8_and_invalid_inputs() {
        assert_eq!(
            parse_channel_sub_v2_key("channel_sub_v2.4.acme.v2.ops"),
            Some(("acme".to_owned(), "v2.ops".to_owned()))
        );
        assert_eq!(
            parse_channel_sub_v2_key("channel_sub_v2.7.acme.v2.ops"),
            Some(("acme.v2".to_owned(), "ops".to_owned()))
        );
        // UTF-8 multi-byte project_id byte length slicing safety: "p_ü" is 4 bytes.
        assert_eq!(
            parse_channel_sub_v2_key("channel_sub_v2.4.p_ü.ops"),
            Some(("p_ü".to_owned(), "ops".to_owned()))
        );
        // Mid-codepoint byte boundary must return None without panicking.
        assert_eq!(parse_channel_sub_v2_key("channel_sub_v2.3.p_ü.ops"), None);
        assert_eq!(parse_channel_sub_v2_key("channel_sub_v2.0..ops"), None);
        assert_eq!(parse_channel_sub_v2_key("channel_sub_v2.99.acme.ops"), None);
        assert_eq!(parse_channel_sub_v2_key("channel_sub_v2.4.acme."), None);
        assert_eq!(parse_channel_sub_v2_key("channel_sub.acme.ops"), None);
        assert_eq!(
            parse_channel_sub_v2_key(&format!("channel_sub_v2.{}.acme.ops", usize::MAX)),
            None
        );
        assert_eq!(
            parse_channel_sub_v2_key(&format!("channel_sub_v2.{}.acme.ops", usize::MAX - 1)),
            None
        );
        assert_eq!(parse_channel_sub_v2_key("channel_sub_v2.+4.acme.ops"), None);
        assert_eq!(parse_channel_sub_v2_key("channel_sub_v2.3.   .ops"), None);
        assert_eq!(parse_channel_sub_v2_key("channel_sub_v2.4.acme.   "), None);
    }

    #[tokio::test]
    async fn board_messages_report_distinct_delivery_states() {
        use crate::bound_auth::{
            import_bound_reply, open_bound_auth, reply_bound_auth, BoundAuthOptions,
        };
        use crate::{InProcessRelaySink, SealedFrame};
        use peerpact_crypto::Identity;
        use peerpact_relay::Relay;
        use std::sync::Arc;

        let relay = Relay::new();
        let ad = tempfile::tempdir().unwrap();
        let bd = tempfile::tempdir().unwrap();
        let a = Node::with_identity(
            Store::open_with_additive_migrations(&ad.path().join("replica.db"))
                .await
                .unwrap(),
            Ports::default(),
            Identity::generate(),
            None,
            ad.path().join("blobs"),
        )
        .unwrap();
        let b = Node::with_identity(
            Store::open_with_additive_migrations(&bd.path().join("replica.db"))
                .await
                .unwrap(),
            Ports::default(),
            Identity::generate(),
            None,
            bd.path().join("blobs"),
        )
        .unwrap();
        let opts = BoundAuthOptions {
            project_id: "proj-ds".into(),
            display_name: "ds".into(),
            peer_endpoint: None,
            relay_url: None,
            ttl_secs: 600,
        };
        let open = open_bound_auth(&a, opts.clone()).await.unwrap();
        let reply = reply_bound_auth(&b, &open, opts, "collaborator")
            .await
            .unwrap();
        import_bound_reply(&a, &reply, "proj-ds", "collaborator")
            .await
            .unwrap();

        // 1. Offline post without sink -> queued
        let res_q = a
            .call(
                "peerpact_board_post",
                &json!({"project_id":"proj-ds","to":b.device_fp,"text":"queued msg"}),
            )
            .await;
        let msg_q = res_q["data"]["msg_id"].as_str().unwrap().to_owned();
        let deck_q = load_deck_and_graph(&a, Some("proj-ds"), None, 50).await;
        let row_q = deck_q
            .board_messages
            .iter()
            .find(|m| m["msg_id"] == msg_q)
            .unwrap();
        assert_eq!(row_q["delivery_state"], "queued");

        // 2. Attach relay sink & post -> relay_acked (flush delivers queued + new)
        relay.register_in("proj-ds", &a.device_fp).unwrap();
        relay.register_in("proj-ds", &b.device_fp).unwrap();
        a.set_sink(Arc::new(InProcessRelaySink::new(
            relay.clone(),
            a.device_fp.clone(),
        )));
        b.set_sink(Arc::new(InProcessRelaySink::new(
            relay.clone(),
            b.device_fp.clone(),
        )));
        let res_r = a
            .call(
                "peerpact_board_post",
                &json!({"project_id":"proj-ds","to":b.device_fp,"text":"relay msg"}),
            )
            .await;
        let msg_r = res_r["data"]["msg_id"].as_str().unwrap().to_owned();
        let deck_r = load_deck_and_graph(&a, Some("proj-ds"), None, 50).await;
        let row_r = deck_r
            .board_messages
            .iter()
            .find(|m| m["msg_id"] == msg_r)
            .unwrap();
        assert_eq!(row_r["delivery_state"], "relay_acked");

        // 3. Deliver to B -> recipient_persisted on B
        let frames = relay.drain_in("proj-ds", &b.device_fp).unwrap();
        for f in &frames {
            let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
            b.handle_inbound_frame(&sealed).await.unwrap();
        }
        if let Some(max_seq) = frames.iter().map(|f| f.delivery_seq).max() {
            relay.ack_in("proj-ds", &b.device_fp, max_seq).unwrap();
        }
        let deck_b = load_deck_and_graph(&b, Some("proj-ds"), None, 50).await;
        let row_b = deck_b
            .board_messages
            .iter()
            .find(|m| m["msg_id"] == msg_r)
            .unwrap();
        assert_eq!(row_b["delivery_state"], "recipient_persisted");
        let b_seq = row_b["seq"].as_i64().unwrap();

        // 4. B replies to msg_r and A receives -> replied on A
        let _post_res = b
            .call(
                "peerpact_board_post",
                &json!({"project_id":"proj-ds","to":a.device_fp,"ref_seq":b_seq,"text":"reply msg"}),
            )
            .await;
        let a_frames = relay.drain_in("proj-ds", &a.device_fp).unwrap();
        for f in &a_frames {
            let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
            a.handle_inbound_frame(&sealed).await.unwrap();
        }
        let deck_a = load_deck_and_graph(&a, Some("proj-ds"), None, 50).await;
        let row_a = deck_a
            .board_messages
            .iter()
            .find(|m| m["msg_id"] == msg_r)
            .unwrap();
        assert_eq!(row_a["delivery_state"], "replied");
    }
}
