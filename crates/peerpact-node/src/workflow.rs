//! Autonomous workflow coordination (`teamwork` / `swarm` / `boost`).
//!
//! Coordinates multi-node goals, subtask decomposition, swarm board claims,
//! bounded boost escalations, and background lease/stall maintenance on top of
//! the existing 13-table SQLite schema (`local_device`, `tasks`, `messages`,
//! `boost_sessions`, `file_leases`, `telemetry_events`, and `audit_log`).

use std::collections::HashSet;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use peerpact_proto::ErrorCode;
use peerpact_store::{AuditResult, NewMessage, StoreError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;

use crate::peer::frame::PeerFrame;
use crate::tools::Node;

/// Default lease renewal TTL in seconds during `maintenance_tick`.
pub const MAINTENANCE_LEASE_TTL_S: i64 = 900;

/// Idle duration in milliseconds before an unfinished task is flagged stalled.
pub const STALL_IDLE_MS: i64 = 15 * 60 * 1000;

/// Protocol maximum rounds for a `boost` workflow.
pub const MAX_BOOST_ROUNDS: i64 = 8;

/// Protocol maximum turn budget for a `boost` workflow.
pub const MAX_BOOST_TURN_BUDGET: i64 = 30;

static UNIQUE_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_unique_id(prefix: &str, fp: &str) -> String {
    let seq = UNIQUE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{fp}-{prefix}-{}-{seq}", peerpact_store::now_ms())
}

/// Structured error returned by workflow operations, always carrying one of
/// the twelve closed [`ErrorCode`] variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowError {
    /// Protocol error code.
    pub code: ErrorCode,
    /// Human-readable message.
    pub message: String,
    /// Optional remediation hint.
    pub hint: Option<String>,
}

impl WorkflowError {
    /// Construct a new workflow error.
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
        }
    }

    /// Construct a workflow error with an explicit hint.
    #[must_use]
    pub fn with_hint(code: ErrorCode, message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: Some(hint.into()),
        }
    }
}

impl fmt::Display for WorkflowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for WorkflowError {}

fn store_error_code(err: &StoreError) -> ErrorCode {
    if err.is_busy() {
        ErrorCode::RateLimited
    } else {
        err.code().unwrap_or(ErrorCode::HashMismatch)
    }
}

fn sqlx_to_error_code(err: sqlx::Error) -> ErrorCode {
    store_error_code(&StoreError::from(err))
}

impl From<StoreError> for WorkflowError {
    fn from(err: StoreError) -> Self {
        let code = store_error_code(&err);
        Self::new(code, err.to_string())
    }
}

impl From<WorkflowError> for ErrorCode {
    fn from(err: WorkflowError) -> Self {
        err.code
    }
}

/// One planned or active subtask belonging to a [`GoalRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubtaskPlan {
    /// Linked row id in `tasks`, once created.
    #[serde(default)]
    pub task_id: Option<String>,
    /// Short title of the subtask.
    pub title: String,
    /// Optional detailed description.
    #[serde(default)]
    pub description: String,
    /// Workspace-relative paths owned exclusively by this subtask.
    #[serde(default)]
    pub owned_paths: Vec<String>,
    /// Acceptance checks required before verification.
    #[serde(default)]
    pub acceptance: Vec<String>,
    /// Assigned peer fingerprint (if assigned).
    #[serde(default)]
    pub assigned_to: Option<String>,
    /// Current task lifecycle state (`proposed`, `accepted`, `active`, `submitted`, `verified`, etc.).
    #[serde(default = "default_subtask_state")]
    pub state: String,
    /// Optional verification evidence recorded on submission/verification.
    #[serde(default)]
    pub evidence: Option<String>,
    /// Optional task dependencies (sibling task_id, sibling title, 0-based index, or existing task_id).
    #[serde(default)]
    pub depends_on: Vec<String>,
}

fn default_subtask_state() -> String {
    "proposed".to_owned()
}

/// Persistent goal record stored in `local_device` under `goal.<project_id>.<goal_id>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoalRecord {
    /// Unique goal identifier.
    pub goal_id: String,
    /// Project slug or id.
    pub project_id: String,
    /// Optional parent goal id for hierarchical goals.
    #[serde(default)]
    pub parent_goal_id: Option<String>,
    /// Workflow mode (`teamwork`, `swarm`, or `boost`).
    pub workflow_mode: String,
    /// Short title.
    pub title: String,
    /// Detailed goal description.
    #[serde(default)]
    pub description: String,
    /// Subtasks or sub-goals associated with this goal.
    #[serde(default)]
    pub subtasks: Vec<SubtaskPlan>,
    /// Goal state (`open`, `active`, `blocked`, `completed`, `failed`, `cancelled`).
    pub state: String,
    /// Optional primary assigned peer fingerprint.
    #[serde(default)]
    pub assigned_to: Option<String>,
    /// Author node fingerprint.
    pub author_fp: String,
    /// Linked workflow id, if created via [`workflow_run`].
    #[serde(default)]
    pub workflow_id: Option<String>,
    /// Creation timestamp (ms since Unix epoch).
    #[serde(default)]
    pub created_at: i64,
    /// Last update timestamp (ms since Unix epoch).
    #[serde(default)]
    pub updated_at: i64,
}

/// Parameters for [`goal_create`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoalCreateParams {
    /// Target project id (defaults to `"default"` if empty).
    #[serde(default = "default_project_id")]
    pub project_id: String,
    /// Goal title (required, non-empty).
    pub title: String,
    /// Optional description.
    #[serde(default)]
    pub description: String,
    /// Workflow mode (`teamwork`, `swarm`, or `boost`).
    #[serde(default = "default_workflow_mode")]
    pub workflow_mode: String,
    /// Optional parent goal id.
    #[serde(default)]
    pub parent_goal_id: Option<String>,
    /// Optional explicit subtasks.
    #[serde(default)]
    pub subtasks: Vec<SubtaskPlan>,
    /// Optional peer fingerprint assignment.
    #[serde(default)]
    pub assigned_to: Option<String>,
    /// Whether to broadcast a `PeerFrame::Goal` to paired peers.
    #[serde(default)]
    pub dispatch: bool,
}

fn default_project_id() -> String {
    "default".to_owned()
}

fn default_workflow_mode() -> String {
    "teamwork".to_owned()
}

/// Parameters for [`workflow_run`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowRunParams {
    /// Coordination mode: `"teamwork"`, `"swarm"`, or `"boost"`.
    pub mode: String,
    /// High-level goal or escalation question.
    pub goal: String,
    /// Target project id (defaults to `"default"`).
    #[serde(default = "default_project_id")]
    pub project_id: String,
    /// Candidate peer fingerprints; defaults to `node.established_peers_for(&params.project_id)`.
    #[serde(default)]
    pub peers: Vec<String>,
    /// Workspace-relative paths to partition across subtasks (disjointly).
    #[serde(default)]
    pub owned_paths: Vec<String>,
    /// Optional explicit subtask plans.
    #[serde(default)]
    pub subtasks: Vec<SubtaskPlan>,
    /// Max rounds for `boost` (1..=8, default 4).
    #[serde(default)]
    pub max_rounds: Option<i64>,
    /// Turn budget for `boost` (1..=30, default 12).
    #[serde(default)]
    pub turn_budget: Option<i64>,
    /// Board channel for `swarm` announcements (default `"general"`).
    #[serde(default)]
    pub channel: Option<String>,
}

/// Lease summary surfaced inside [`WorkflowStatus`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseSummary {
    /// Relative workspace path.
    pub rel_path: String,
    /// Fingerprint of the peer holding the lease.
    pub holder_fp: String,
    /// Expiry timestamp (ms since Unix epoch).
    pub expires_at: i64,
}

/// Current lifecycle phase of a workflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowPhase {
    /// Display label (`Queued`, `In Progress`, `Verification / Review`, `Completed`, or `Tripped`).
    pub label: String,
    /// 1-based current phase index.
    pub index: usize,
    /// Total number of phases (`4`).
    pub total: usize,
}

/// Ranked attention item surfaced in [`WorkflowOverview`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowAttentionItem {
    /// Stable identifier for deduplication.
    pub id: String,
    /// Attention category (`decision`, `failure`, `review`, `stuck`, `quota`, `error`, `fyi`).
    pub kind: String,
    /// Severity rank (`high`, `med`, `low`).
    pub severity: String,
    /// Short summary headline.
    pub title: String,
    /// Detailed context or remediation hint.
    pub detail: String,
    /// Linked task identifier, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    /// Structured references (`#seq`, task ids, boost ids).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<Value>,
}

/// Structured diagnostic for a stalled task produced by [`maintenance_tick`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StallDiagnostic {
    /// Stalled task identifier.
    pub task_id: String,
    /// Project identifier.
    pub project_id: String,
    /// Root-cause classification (`idle_active`, `unverified_submission`, `blocked_dependency`, `idle_assigned`).
    pub reason: String,
    /// Responsible peer fingerprint (`assignee_fp` or `verifier_fp`), if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_fp: Option<String>,
    /// Latest board sequence number authored by `owner_fp`, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seq: Option<i64>,
    /// Elapsed idle duration in milliseconds.
    pub idle_ms: i64,
    /// Number of stall alerts emitted for this `updated_at` stamp (`1..=3`).
    pub alert_count: i64,
}

/// Unresolved risk recorded by circuit breakers (`reclaim.pass >= 3`) or budgeted `boost` conclusion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidualRisk {
    /// Linked task identifier, if task-scoped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    /// Linked boost identifier, if boost-scoped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boost_id: Option<String>,
    /// Short risk title.
    pub title: String,
    /// Reason or summary of the residual risk.
    pub reason: String,
    /// Reclaim pass count when triggered by task circuit breaker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pass: Option<i64>,
    /// Previous owner fingerprint when triggered by task reclaim/circuit breaker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dead_owner_fp: Option<String>,
    /// Reference board sequence number, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_seq: Option<i64>,
}

/// Synthesized workflow progress, attention strip, and circuit-breaker status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowOverview {
    /// Concise status headline.
    pub headline: String,
    /// Current workflow phase.
    pub phase: WorkflowPhase,
    /// Completed/terminal subtask or unit count.
    pub progress_done: usize,
    /// Total subtask or unit count.
    pub progress_total: usize,
    /// Task counts keyed by lifecycle state.
    #[serde(default)]
    pub counts: std::collections::BTreeMap<String, usize>,
    /// Ranked attention items (`decision > failure > review > stuck > quota > error > fyi`).
    #[serde(default)]
    pub attention: Vec<WorkflowAttentionItem>,
    /// Residual risks from tripped circuit breakers or concluded/exhausted boosts.
    #[serde(default)]
    pub residual_risks: Vec<ResidualRisk>,
    /// Whether a circuit breaker (`reclaim.pass >= 3` or exhausted boost) has tripped.
    #[serde(default)]
    pub circuit_breaker_tripped: bool,
}

/// Optional per-subtask role/group metadata passed internally by [`crate::tools`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SubtaskMetaOption {
    pub role: Option<String>,
    pub group: Option<String>,
}

/// Crate-internal options for [`workflow_run_with_options`] preserving [`WorkflowRunParams`] stability.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct WorkflowRunOptions {
    pub verify_gate: Option<bool>,
    pub coordinator_role: Option<String>,
    pub sharded_prefix: Option<String>,
    pub subtask_meta: Vec<SubtaskMetaOption>,
}

/// Boost session progress surfaced inside [`WorkflowStatus`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoostProgress {
    /// Boost session id.
    pub boost_id: String,
    /// Rounds consumed so far.
    pub rounds_used: i64,
    /// Maximum allowed rounds (`<= 8`).
    pub max_rounds: i64,
    /// Turn budget (`<= 30`).
    pub turn_budget: i64,
    /// Cumulative turns consumed across the boost session.
    #[serde(default)]
    pub turns_used: i64,
    /// Current state (`open`, `active`, `concluded`, `declined`, `budget_exhausted`).
    pub state: String,
    /// Escalation question for the boost session, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub question: Option<String>,
    /// Conclusion text, if concluded.
    #[serde(default)]
    pub conclusion: Option<String>,
}

/// Full status of an autonomous workflow (`teamwork`, `swarm`, or `boost`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowStatus {
    /// Unique workflow identifier.
    pub workflow_id: String,
    /// Project id.
    pub project_id: String,
    /// Coordination mode (`teamwork`, `swarm`, or `boost`).
    pub mode: String,
    /// Linked goal id.
    pub goal_id: String,
    /// Goal title.
    pub goal_title: String,
    /// Overall workflow state (`open`, `active`, `blocked`, `completed`, `budget_exhausted`, `failed`).
    pub state: String,
    /// Participating peer fingerprints.
    #[serde(default)]
    pub peers: Vec<String>,
    /// Channel used for board coordination.
    #[serde(default)]
    pub channel: String,
    /// Live subtask states.
    #[serde(default)]
    pub subtasks: Vec<SubtaskPlan>,
    /// Active leases related to this project/workflow.
    #[serde(default)]
    pub leases: Vec<LeaseSummary>,
    /// Boost progress when `mode == "boost"`.
    #[serde(default)]
    pub boost: Option<BoostProgress>,
    /// `[done]` marker messages aggregated from the board channel.
    #[serde(default)]
    pub done_markers: Vec<String>,
    /// `[stall]` marker messages aggregated from the board channel.
    #[serde(default)]
    pub stall_markers: Vec<String>,
    /// `[checkpoint]` marker messages aggregated from the board channel.
    #[serde(default)]
    pub checkpoint_markers: Vec<String>,
    /// Synthesized workflow overview (phase, progress, attention, residual risks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overview: Option<WorkflowOverview>,
    /// Residual risks aggregated from circuit-breaker tasks or boost conclusion.
    #[serde(default)]
    pub residual_risks: Vec<ResidualRisk>,
    /// Creation timestamp (ms since Unix epoch).
    pub created_at: i64,
    /// Last update timestamp (ms since Unix epoch).
    pub updated_at: i64,
}

/// Health and maintenance summary returned by [`maintenance_tick`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceReport {
    /// Number of active local leases renewed.
    pub renewed_leases: usize,
    /// Task ids newly flagged as stalled (`>15m` idle).
    pub stalled_tasks: Vec<String>,
    /// Number of outbox frames delivered during this tick.
    pub outbox_flushed: usize,
    /// Workflow ids auto-marked `completed` during reconciliation.
    pub completed_workflows: Vec<String>,
    /// Total currently active tasks on the replica.
    pub active_tasks: usize,
    /// Number of online established peer sessions.
    pub online_peers: usize,
    /// Whether the kill switch is currently engaged.
    pub killed: bool,
    /// Timestamp when the tick completed (ms since Unix epoch).
    pub checked_at: i64,
    /// Task ids reclaimed by expired-lease CAS during this tick.
    #[serde(default)]
    pub reclaimed_tasks: Vec<String>,
    /// Structured stall diagnostics detected during this tick.
    #[serde(default)]
    pub stall_diagnostics: Vec<StallDiagnostic>,
    /// Task ids that tripped the circuit breaker (`state = 'cancelled'`, `reclaim.pass >= 3`).
    #[serde(default)]
    pub circuit_breakers_tripped: Vec<String>,
}

fn validate_mode(mode: &str) -> Result<&str, WorkflowError> {
    let normalized = mode.trim();
    if matches!(normalized, "teamwork" | "swarm" | "boost") {
        Ok(normalized)
    } else {
        Err(WorkflowError::with_hint(
            ErrorCode::VersionUnsupported,
            format!("unsupported workflow mode '{mode}'"),
            "use one of: teamwork, swarm, boost",
        ))
    }
}

fn goal_key(project_id: &str, goal_id: &str) -> String {
    format!("goal.{project_id}.{goal_id}")
}

fn workflow_key(workflow_id: &str) -> String {
    format!("workflow.{workflow_id}")
}

fn workflow_meta_key(workflow_id: &str) -> String {
    format!("workflow_meta.{workflow_id}")
}

pub(crate) fn boost_risks_key(boost_id: &str) -> String {
    format!("boost_risks.{boost_id}")
}

fn stall_alerts_key(task_id: &str) -> String {
    format!("stall_alerts.{task_id}")
}

fn parse_goal_json(raw: &str) -> Option<GoalRecord> {
    let val: Value = serde_json::from_str(raw).ok()?;
    if val.get("subtasks").is_some() {
        if let Ok(goal) = serde_json::from_value::<GoalRecord>(val.clone()) {
            return Some(goal);
        }
    }
    // Support the compact `apply_goal` shape written by `peer/sync.rs`
    // (`subtasks_json` string field, optional `created_at`).
    let goal_id = val.get("goal_id")?.as_str()?.to_owned();
    let project_id = val.get("project_id")?.as_str()?.to_owned();
    let workflow_mode = val
        .get("workflow_mode")
        .and_then(Value::as_str)
        .unwrap_or("teamwork")
        .to_owned();
    let title = val
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let description = val
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let state = val
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("open")
        .to_owned();
    let author_fp = val
        .get("author_fp")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let updated_at = val.get("updated_at").and_then(Value::as_i64).unwrap_or(0);
    let created_at = val
        .get("created_at")
        .and_then(Value::as_i64)
        .unwrap_or(updated_at);
    let subtasks = val
        .get("subtasks")
        .and_then(|s| serde_json::from_value::<Vec<SubtaskPlan>>(s.clone()).ok())
        .or_else(|| {
            val.get("subtasks_json")
                .and_then(Value::as_str)
                .and_then(|s| serde_json::from_str::<Vec<SubtaskPlan>>(s).ok())
        })
        .unwrap_or_default();
    Some(GoalRecord {
        goal_id,
        project_id,
        parent_goal_id: val
            .get("parent_goal_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        workflow_mode,
        title,
        description,
        subtasks,
        state,
        assigned_to: val
            .get("assigned_to")
            .and_then(Value::as_str)
            .map(str::to_owned),
        author_fp,
        workflow_id: val
            .get("workflow_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        created_at,
        updated_at,
    })
}

async fn load_goal(
    node: &Node,
    project_id: &str,
    goal_id: &str,
) -> Result<Option<GoalRecord>, WorkflowError> {
    let raw = node.store.get_local(&goal_key(project_id, goal_id)).await?;
    Ok(raw.and_then(|json| parse_goal_json(&json)))
}

async fn save_goal(node: &Node, goal: &GoalRecord) -> Result<(), WorkflowError> {
    let encoded = serde_json::to_string(goal)
        .map_err(|err| WorkflowError::new(ErrorCode::HashMismatch, err.to_string()))?;
    node.store
        .set_local(&goal_key(&goal.project_id, &goal.goal_id), &encoded)
        .await?;
    Ok(())
}

async fn save_workflow(node: &Node, status: &WorkflowStatus) -> Result<(), WorkflowError> {
    let encoded = serde_json::to_string(status)
        .map_err(|err| WorkflowError::new(ErrorCode::HashMismatch, err.to_string()))?;
    node.store
        .set_local(&workflow_key(&status.workflow_id), &encoded)
        .await?;
    Ok(())
}

/// Reject outbound goal/subtask text that carries a live secret (`FailClosed`).
/// Runs before any DB write or peer send so nothing is persisted or broadcast.
fn guard_workflow_egress<'a>(
    texts: impl IntoIterator<Item = &'a str>,
    what: &str,
) -> Result<(), WorkflowError> {
    for text in texts {
        if let Err(violation) = crate::egress_guard::inspect_and_redact(
            text,
            crate::egress_guard::EgressMode::FailClosed,
        ) {
            return Err(WorkflowError::with_hint(
                ErrorCode::ConsentRequired,
                format!(
                    "{what} contains a live secret ({})",
                    violation.kinds.join(", ")
                ),
                "remove the secret before creating or broadcasting the workflow",
            ));
        }
    }
    Ok(())
}

fn subtask_egress_texts(subtasks: &[SubtaskPlan]) -> Vec<&str> {
    let mut texts = Vec::new();
    for sub in subtasks {
        texts.push(sub.title.as_str());
        texts.push(sub.description.as_str());
        texts.extend(sub.acceptance.iter().map(String::as_str));
        texts.extend(sub.owned_paths.iter().map(String::as_str));
        texts.extend(sub.depends_on.iter().map(String::as_str));
        texts.extend(sub.task_id.as_deref());
        texts.extend(sub.assigned_to.as_deref());
        texts.extend(sub.evidence.as_deref());
        texts.push(sub.state.as_str());
    }
    texts
}

/// Create a persistent goal (and optionally broadcast it to paired peers).
///
/// # Errors
///
/// * [`ErrorCode::Killed`] when the kill switch is engaged.
/// * [`ErrorCode::ConsentRequired`] when `title` is empty.
/// * [`ErrorCode::VersionUnsupported`] when `workflow_mode` is unknown.
/// * Store or path validation errors when persisting or dispatching.
pub async fn goal_create(
    node: &Node,
    params: GoalCreateParams,
) -> Result<GoalRecord, WorkflowError> {
    node.kill_switch
        .guard()
        .map_err(|code| WorkflowError::new(code, "kill switch is engaged"))?;

    let title = params.title.trim().to_owned();
    if title.is_empty() {
        return Err(WorkflowError::new(
            ErrorCode::ConsentRequired,
            "goal title is required",
        ));
    }
    let mode = validate_mode(&params.workflow_mode)?.to_owned();
    let project_id = if params.project_id.trim().is_empty() {
        "default".to_owned()
    } else {
        params.project_id.trim().to_owned()
    };
    {
        let mut texts = vec![
            project_id.as_str(),
            title.as_str(),
            params.description.as_str(),
        ];
        texts.extend(subtask_egress_texts(&params.subtasks));
        guard_workflow_egress(texts, "goal")?;
    }

    let parent_goal_id = match params.parent_goal_id {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(WorkflowError::new(
                    ErrorCode::PathConflict,
                    "parent_goal_id must not be empty",
                ));
            }
            if load_goal(node, &project_id, trimmed).await?.is_none() {
                return Err(WorkflowError::new(
                    ErrorCode::PathConflict,
                    format!("unknown parent_goal_id '{trimmed}' in project '{project_id}'"),
                ));
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };

    let mut resolved_subtasks = params.subtasks;
    for sub in &mut resolved_subtasks {
        if let Some(ref raw) = sub.assigned_to {
            if raw.trim().is_empty() {
                sub.assigned_to = None;
            } else {
                sub.assigned_to = node
                    .resolve_single_peer_target(&project_id, raw)
                    .await
                    .map_err(|code| {
                        WorkflowError::new(
                            code,
                            format!(
                                "could not resolve subtask assigned_to target '{raw}' in project '{project_id}'"
                            ),
                        )
                    })?;
            }
        }
    }
    let resolved_assigned_to = match params.assigned_to {
        Some(ref raw) if !raw.trim().is_empty() => node
            .resolve_single_peer_target(&project_id, raw)
            .await
            .map_err(|code| {
                WorkflowError::new(
                    code,
                    format!(
                        "could not resolve goal assigned_to target '{raw}' in project '{project_id}'"
                    ),
                )
            })?,
        _ => None,
    };

    validate_subtask_paths(node, &resolved_subtasks)?;

    node.store
        .upsert_project(&project_id, &project_id, None)
        .await?;

    let now = peerpact_store::now_ms();
    let goal_id = next_unique_id("goal", &node.device_fp);
    let record = GoalRecord {
        goal_id: goal_id.clone(),
        project_id: project_id.clone(),
        parent_goal_id,
        workflow_mode: mode.clone(),
        title: title.clone(),
        description: params.description.clone(),
        subtasks: resolved_subtasks,
        state: "open".to_owned(),
        assigned_to: resolved_assigned_to,
        author_fp: node.device_fp.clone(),
        workflow_id: None,
        created_at: now,
        updated_at: now,
    };

    save_goal(node, &record).await?;
    let _audit = node
        .store
        .audit(
            "user",
            "goal.create",
            Some(&goal_id),
            AuditResult::Ok,
            Some(
                &json!({"project_id": project_id, "mode": mode, "dispatch": params.dispatch})
                    .to_string(),
            ),
        )
        .await;

    if params.dispatch {
        let subtasks_json = serde_json::to_string(&record.subtasks)
            .map_err(|err| WorkflowError::new(ErrorCode::HashMismatch, err.to_string()))?;
        let frame = PeerFrame::Goal {
            project_id: project_id.clone(),
            goal_id,
            parent_goal_id: record.parent_goal_id.clone(),
            workflow_mode: mode,
            title,
            description: record.description.clone(),
            subtasks_json,
            state: record.state.clone(),
            assigned_to: record.assigned_to.clone(),
        };
        if let Err(code) = node.send_frame(&project_id, &frame).await {
            tracing::debug!(code = code.as_str(), "goal frame stayed in the outbox");
        }
    }

    Ok(record)
}

/// List goals stored in `local_device`, optionally filtered by `project_id` and `state`.
///
/// Read-only: allowed even when the kill switch is engaged.
///
/// # Errors
///
/// Returns store errors if SQLite queries fail.
pub async fn goal_list(
    node: &Node,
    project_id: Option<&str>,
    state_filter: Option<&str>,
) -> Result<Vec<GoalRecord>, WorkflowError> {
    goal_list_inner(node, project_id, state_filter, true).await
}

pub(crate) async fn goal_list_snapshot(
    node: &Node,
    project_id: Option<&str>,
    state_filter: Option<&str>,
) -> Result<Vec<GoalRecord>, WorkflowError> {
    goal_list_inner(node, project_id, state_filter, false).await
}

async fn goal_list_inner(
    node: &Node,
    project_id: Option<&str>,
    state_filter: Option<&str>,
    persist: bool,
) -> Result<Vec<GoalRecord>, WorkflowError> {
    let filter_pid = project_id.map(str::trim).filter(|s| !s.is_empty());
    let rows = sqlx::query("SELECT v FROM local_device WHERE k LIKE 'goal.%' ORDER BY k")
        .fetch_all(node.store.pool())
        .await
        .map_err(StoreError::Sqlx)?;

    let filter = state_filter.map(str::trim).filter(|s| !s.is_empty());
    let mut goals = Vec::new();
    for row in rows {
        let raw: String = row.try_get("v").map_err(StoreError::Sqlx)?;
        let Some(mut goal) = parse_goal_json(&raw) else {
            continue;
        };
        if let Some(pid) = filter_pid {
            if goal.project_id != pid {
                continue;
            }
        }
        let changed = refresh_goal_subtasks_from_db(node, &mut goal).await?;
        if persist && changed {
            save_goal(node, &goal).await?;
        }
        if let Some(expected) = filter {
            if goal.state != expected {
                continue;
            }
        }
        goals.push(goal);
    }
    goals.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then_with(|| a.goal_id.cmp(&b.goal_id))
    });
    Ok(goals)
}

/// Start an autonomous `teamwork`, `swarm`, or `boost` workflow.
///
/// Egress operation: checks `node.kill_switch.guard()` at entry before any DB,
/// outbox, or audit write.
///
/// # Errors
///
/// * [`ErrorCode::Killed`] when the kill switch is engaged.
/// * [`ErrorCode::ConsentRequired`] when `goal` is empty.
/// * [`ErrorCode::VersionUnsupported`] when `mode` is invalid.
/// * [`ErrorCode::PathConflict`] when subtasks claim overlapping `owned_paths`.
/// * [`ErrorCode::PathEscape`] when an `owned_path` escapes the bound workspace.
/// * [`ErrorCode::BudgetExhausted`] when `boost` `max_rounds > 8` or `turn_budget > 30`.
pub async fn workflow_run(
    node: &Node,
    params: WorkflowRunParams,
) -> Result<WorkflowStatus, WorkflowError> {
    workflow_run_with_options(node, params, WorkflowRunOptions::default()).await
}

pub(crate) async fn workflow_run_with_options(
    node: &Node,
    params: WorkflowRunParams,
    options: WorkflowRunOptions,
) -> Result<WorkflowStatus, WorkflowError> {
    node.kill_switch
        .guard()
        .map_err(|code| WorkflowError::new(code, "kill switch is engaged"))?;

    let mode = validate_mode(&params.mode)?.to_owned();
    let goal_title = params.goal.trim().to_owned();
    if goal_title.is_empty() {
        return Err(WorkflowError::new(
            ErrorCode::ConsentRequired,
            "goal is required",
        ));
    }
    let project_id = if params.project_id.trim().is_empty() {
        "default".to_owned()
    } else {
        params.project_id.trim().to_owned()
    };
    let channel = params
        .channel
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("general")
        .to_owned();
    guard_workflow_egress([project_id.as_str(), channel.as_str()], "workflow metadata")?;

    let peers = if params.peers.is_empty() {
        node.established_peers_for(&project_id)
    } else {
        node.resolve_peer_targets(&project_id, &params.peers)
            .await
            .map_err(|code| {
                WorkflowError::new(
                    code,
                    format!("could not resolve workflow peers in project '{project_id}'"),
                )
            })?
    };

    let mut explicit_subtasks = params.subtasks;
    for sub in &mut explicit_subtasks {
        if let Some(ref raw) = sub.assigned_to {
            if raw.trim().is_empty() {
                sub.assigned_to = None;
            } else {
                sub.assigned_to = node
                    .resolve_single_peer_target(&project_id, raw)
                    .await
                    .map_err(|code| {
                        WorkflowError::new(
                            code,
                            format!(
                                "could not resolve subtask assigned_to target '{raw}' in project '{project_id}'"
                            ),
                        )
                    })?;
            }
        }
    }

    // Validate boost budgets upfront before writing anything so invalid
    // budgets fail cleanly with zero writes.
    let (max_rounds, turn_budget) = if mode == "boost" {
        let mr = params.max_rounds.unwrap_or(4);
        let tb = params.turn_budget.unwrap_or(12);
        if !(1..=MAX_BOOST_ROUNDS).contains(&mr) {
            return Err(WorkflowError::with_hint(
                ErrorCode::BudgetExhausted,
                format!("max_rounds {mr} exceeds protocol ceiling 1..={MAX_BOOST_ROUNDS}"),
                "set max_rounds between 1 and 8",
            ));
        }
        if !(1..=MAX_BOOST_TURN_BUDGET).contains(&tb) {
            return Err(WorkflowError::with_hint(
                ErrorCode::BudgetExhausted,
                format!("turn_budget {tb} exceeds protocol ceiling 1..={MAX_BOOST_TURN_BUDGET}"),
                "set turn_budget between 1 and 30",
            ));
        }
        (mr, tb)
    } else {
        (0, 0)
    };

    let verify_gate = options.verify_gate.unwrap_or(true);
    let coordinator_role = options
        .coordinator_role
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let sharded_prefix = options
        .sharded_prefix
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let mut subtasks = build_subtasks(
        node,
        &mode,
        &goal_title,
        &peers,
        &params.owned_paths,
        explicit_subtasks,
    )?;
    validate_subtask_paths(node, &subtasks)?;

    {
        let mut texts = vec![goal_title.as_str()];
        texts.extend(subtask_egress_texts(&subtasks));
        guard_workflow_egress(texts, "workflow goal or subtask")?;
    }

    let workflow_id = next_unique_id("wf", &node.device_fp);
    let goal_id = next_unique_id("goal", &node.device_fp);
    resolve_and_validate_subtask_dag(node, &project_id, &mode, &mut subtasks).await?;

    let mut subtask_roles_meta = Vec::with_capacity(subtasks.len());
    for (idx, _sub) in subtasks.iter().enumerate() {
        let meta = options.subtask_meta.get(idx);
        let role = meta
            .and_then(|m| m.role.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let group = meta
            .and_then(|m| m.group.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| sharded_prefix.as_ref().map(|p| format!("{p}-{}", idx + 1)));
        subtask_roles_meta.push((role, group));
    }

    // Roles and groups also enter task contracts in teamwork mode (without a brief).
    let mut metadata_texts = Vec::new();
    metadata_texts.extend(coordinator_role.as_deref());
    metadata_texts.extend(sharded_prefix.as_deref());
    for (role, group) in &subtask_roles_meta {
        metadata_texts.extend(role.as_deref());
        metadata_texts.extend(group.as_deref());
    }
    guard_workflow_egress(metadata_texts, "workflow metadata")?;

    // Format and inspect the complete brief before any task/project write or send;
    // metadata such as roles and handles can carry secrets too.
    let swarm_brief = if mode == "swarm" {
        let peer_handles = resolve_swarm_peer_handles(node, &project_id, &peers).await;
        let brief = format_swarm_brief(
            &goal_id,
            &goal_title,
            &peer_handles,
            &subtasks,
            sharded_prefix.as_deref(),
            verify_gate,
            &subtask_roles_meta,
        );
        guard_workflow_egress([brief.as_str()], "swarm brief")?;
        brief
    } else {
        String::new()
    };

    node.store
        .upsert_project(&project_id, &project_id, None)
        .await?;
    let channel_id = format!("{project_id}:{channel}");
    node.store
        .ensure_channel(&channel_id, &project_id, &channel)
        .await?;

    let now = peerpact_store::now_ms();
    let mut boost_progress: Option<BoostProgress> = None;

    if mode == "teamwork" {
        for (idx, subtask) in subtasks.iter_mut().enumerate() {
            let task_id = subtask
                .task_id
                .clone()
                .unwrap_or_else(|| next_unique_id("task", &node.device_fp));
            subtask.task_id = Some(task_id.clone());
            subtask.state = "proposed".to_owned();
            let (ref role_opt, ref group_opt) = subtask_roles_meta[idx];
            let mut contract_map = serde_json::Map::new();
            contract_map.insert("task_id".to_owned(), json!(task_id));
            contract_map.insert("goal_id".to_owned(), json!(goal_id));
            contract_map.insert("workflow_id".to_owned(), json!(workflow_id));
            contract_map.insert("title".to_owned(), json!(subtask.title));
            contract_map.insert("description".to_owned(), json!(subtask.description));
            contract_map.insert("owned_paths".to_owned(), json!(subtask.owned_paths));
            contract_map.insert("acceptance".to_owned(), json!(subtask.acceptance));
            contract_map.insert("depends_on".to_owned(), json!(subtask.depends_on));
            contract_map.insert("assigned_to".to_owned(), json!(subtask.assigned_to));
            contract_map.insert("author_fp".to_owned(), json!(node.device_fp));
            contract_map.insert("verify_gate".to_owned(), json!(verify_gate));
            if let Some(ref role) = role_opt {
                contract_map.insert("role".to_owned(), json!(role));
            }
            if let Some(ref group) = group_opt {
                contract_map.insert("group".to_owned(), json!(group));
            }
            let contract_json = Value::Object(contract_map).to_string();
            let verifier_fp = subtask
                .assigned_to
                .as_deref()
                .map(str::trim)
                .filter(|fp| !fp.is_empty() && *fp != node.device_fp.as_str())
                .map(|_| node.device_fp.as_str());
            sqlx::query(
                "INSERT INTO tasks
                   (task_id, project_id, title, contract_json, state, author_fp, assignee_fp,
                    verifier_fp, created_at, updated_at)
                 VALUES (?, ?, ?, ?, 'proposed', ?, ?, ?, ?, ?)",
            )
            .bind(&task_id)
            .bind(&project_id)
            .bind(&subtask.title)
            .bind(&contract_json)
            .bind(&node.device_fp)
            .bind(subtask.assigned_to.as_deref())
            .bind(verifier_fp)
            .bind(now)
            .bind(now)
            .execute(node.store.pool())
            .await
            .map_err(StoreError::Sqlx)?;

            let frame = PeerFrame::Task {
                project_id: project_id.clone(),
                task_id,
                title: subtask.title.clone(),
                state: "proposed".to_owned(),
                contract_json,
            };
            if let Err(code) = node.send_frame(&project_id, &frame).await {
                tracing::debug!(code = code.as_str(), "task frame stayed in the outbox");
            }
        }
    } else if mode == "swarm" {
        for (idx, subtask) in subtasks.iter_mut().enumerate() {
            let task_id = subtask
                .task_id
                .clone()
                .unwrap_or_else(|| next_unique_id("swarm", &node.device_fp));
            subtask.task_id = Some(task_id.clone());
            subtask.state = "proposed".to_owned();
            let (ref role_opt, ref group_opt) = subtask_roles_meta[idx];
            let mut contract_map = serde_json::Map::new();
            contract_map.insert("task_id".to_owned(), json!(task_id));
            contract_map.insert("goal_id".to_owned(), json!(goal_id));
            contract_map.insert("workflow_id".to_owned(), json!(workflow_id));
            contract_map.insert("mode".to_owned(), json!("swarm"));
            contract_map.insert("title".to_owned(), json!(subtask.title));
            contract_map.insert("owned_paths".to_owned(), json!(subtask.owned_paths));
            contract_map.insert("acceptance".to_owned(), json!(subtask.acceptance));
            contract_map.insert("depends_on".to_owned(), json!(subtask.depends_on));
            contract_map.insert("assigned_to".to_owned(), json!(subtask.assigned_to));
            contract_map.insert("author_fp".to_owned(), json!(node.device_fp));
            contract_map.insert("verify_gate".to_owned(), json!(verify_gate));
            if let Some(ref role) = role_opt {
                contract_map.insert("role".to_owned(), json!(role));
            }
            if let Some(ref group) = group_opt {
                contract_map.insert("group".to_owned(), json!(group));
            }
            let contract_json = Value::Object(contract_map).to_string();
            let verifier_fp = subtask
                .assigned_to
                .as_deref()
                .map(str::trim)
                .filter(|fp| !fp.is_empty() && *fp != node.device_fp.as_str())
                .map(|_| node.device_fp.as_str());
            sqlx::query(
                "INSERT INTO tasks
                   (task_id, project_id, title, contract_json, state, author_fp, assignee_fp,
                    verifier_fp, created_at, updated_at)
                 VALUES (?, ?, ?, ?, 'proposed', ?, ?, ?, ?, ?)",
            )
            .bind(&task_id)
            .bind(&project_id)
            .bind(&subtask.title)
            .bind(&contract_json)
            .bind(&node.device_fp)
            .bind(subtask.assigned_to.as_deref())
            .bind(verifier_fp)
            .bind(now)
            .bind(now)
            .execute(node.store.pool())
            .await
            .map_err(StoreError::Sqlx)?;

            let frame = PeerFrame::Task {
                project_id: project_id.clone(),
                task_id,
                title: subtask.title.clone(),
                state: "proposed".to_owned(),
                contract_json,
            };
            if let Err(code) = node.send_frame(&project_id, &frame).await {
                tracing::debug!(
                    code = code.as_str(),
                    "swarm task frame stayed in the outbox"
                );
            }
        }

        let brief = swarm_brief;
        let brief_mentions = if peers.is_empty() {
            vec!["@all".to_owned()]
        } else {
            peers.iter().map(|fp| format!("@{fp}")).collect()
        };
        let brief_markers = vec![crate::peer::frame::BoardMarker {
            kind: "swarm_brief".to_owned(),
            goal_id: Some(goal_id.clone()),
            task_id: None,
        }];
        let seq = node.store.next_seq(&project_id, &channel_id).await?;
        let seq_i64 = i64::try_from(seq).unwrap_or(i64::MAX);
        let msg_id = next_unique_id("msg", &node.device_fp);
        let body_json = json!({
            "type": "board",
            "workflow_id": workflow_id,
            "goal_id": goal_id,
            "text": brief,
            "mentions": brief_mentions,
            "markers": brief_markers,
        })
        .to_string();
        node.store
            .insert_message(&NewMessage {
                msg_id: &msg_id,
                project_id: &project_id,
                channel_id: &channel_id,
                seq: Some(seq_i64),
                author_fp: &node.device_fp,
                kind: "board",
                body_json: &body_json,
                ref_seq: None,
                created_at: now,
            })
            .await?;
        let board_frame = PeerFrame::Board {
            project_id: project_id.clone(),
            channel: channel.clone(),
            msg_id,
            text: brief,
            seq: Some(seq_i64),
            mentions: brief_mentions,
            tags: Vec::new(),
            markers: brief_markers,
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        };
        if let Err(code) = node.send_frame(&project_id, &board_frame).await {
            tracing::debug!(code = code.as_str(), "swarm brief stayed in the outbox");
        }
    } else if mode == "boost" {
        let boost_id = next_unique_id("boost", &node.device_fp);
        let responder_fp = peers.first().cloned().unwrap_or_default();
        sqlx::query(
            "INSERT INTO boost_sessions
               (boost_id, project_id, requester_fp, responder_fp, question, max_rounds,
                turn_budget, rounds_used, state, conclusion, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, 0, 'open', NULL, ?, ?)",
        )
        .bind(&boost_id)
        .bind(&project_id)
        .bind(&node.device_fp)
        .bind(&responder_fp)
        .bind(&goal_title)
        .bind(max_rounds)
        .bind(turn_budget)
        .bind(now)
        .bind(now)
        .execute(node.store.pool())
        .await
        .map_err(StoreError::Sqlx)?;

        let boost_frame = PeerFrame::Boost {
            project_id: project_id.clone(),
            boost_id: boost_id.clone(),
            text: goal_title.clone(),
            state: "open".to_owned(),
            round_index: None,
            max_rounds: Some(max_rounds),
            turn_budget: Some(turn_budget),
            turns_used: Some(0),
            conclusion: None,
        };
        if let Err(code) = node.send_frame(&project_id, &boost_frame).await {
            tracing::debug!(code = code.as_str(), "boost frame stayed in the outbox");
        }
        boost_progress = Some(BoostProgress {
            boost_id,
            rounds_used: 0,
            max_rounds,
            turn_budget,
            turns_used: 0,
            state: "open".to_owned(),
            question: Some(goal_title.clone()),
            conclusion: None,
        });
    }

    let subtask_roles_json: Vec<Value> = subtasks
        .iter()
        .enumerate()
        .map(|(idx, sub)| {
            let (ref role, ref group) = subtask_roles_meta[idx];
            json!({
                "index": idx,
                "task_id": sub.task_id,
                "role": role,
                "group": group,
            })
        })
        .collect();
    let wf_meta_json = json!({
        "verify_gate": verify_gate,
        "coordinator_role": coordinator_role,
        "sharded_prefix": sharded_prefix,
        "subtask_roles": subtask_roles_json,
    })
    .to_string();
    node.store
        .set_local(&workflow_meta_key(&workflow_id), &wf_meta_json)
        .await?;

    let goal_state = "open".to_owned();
    let goal_record = GoalRecord {
        goal_id: goal_id.clone(),
        project_id: project_id.clone(),
        parent_goal_id: None,
        workflow_mode: mode.clone(),
        title: goal_title.clone(),
        description: String::new(),
        subtasks: subtasks.clone(),
        state: goal_state.clone(),
        assigned_to: peers.first().cloned(),
        author_fp: node.device_fp.clone(),
        workflow_id: Some(workflow_id.clone()),
        created_at: now,
        updated_at: now,
    };
    save_goal(node, &goal_record).await?;

    let subtasks_json = serde_json::to_string(&subtasks)
        .map_err(|err| WorkflowError::new(ErrorCode::HashMismatch, err.to_string()))?;
    let goal_frame = PeerFrame::Goal {
        project_id: project_id.clone(),
        goal_id: goal_id.clone(),
        parent_goal_id: None,
        workflow_mode: mode.clone(),
        title: goal_title.clone(),
        description: String::new(),
        subtasks_json,
        state: goal_state.clone(),
        assigned_to: peers.first().cloned(),
    };
    if let Err(code) = node.send_frame(&project_id, &goal_frame).await {
        tracing::debug!(code = code.as_str(), "goal frame stayed in the outbox");
    }

    let mut status = WorkflowStatus {
        workflow_id: workflow_id.clone(),
        project_id: project_id.clone(),
        mode: mode.clone(),
        goal_id: goal_id.clone(),
        goal_title,
        state: goal_state,
        peers,
        channel,
        subtasks,
        leases: load_project_leases(node, &project_id).await?,
        boost: boost_progress,
        done_markers: Vec::new(),
        stall_markers: Vec::new(),
        checkpoint_markers: Vec::new(),
        overview: None,
        residual_risks: Vec::new(),
        created_at: now,
        updated_at: now,
    };
    let overview = build_workflow_overview(node, &status, verify_gate, &[]).await;
    status.overview = Some(overview);
    save_workflow(node, &status).await?;

    let _audit = node
        .store
        .audit(
            "user",
            "workflow.run",
            Some(&workflow_id),
            AuditResult::Ok,
            Some(&json!({"mode": mode, "project_id": project_id, "goal_id": goal_id}).to_string()),
        )
        .await;

    Ok(status)
}

/// Read live status for a workflow, reconciling subtasks, leases, boost
/// progress, and swarm `[done]`/`[stall]` board markers.
///
/// Read-only: allowed even when the kill switch is engaged.
///
/// # Errors
///
/// * [`ErrorCode::NotPaired`] when `workflow_id` does not exist.
/// * Store errors on database read failure.
pub async fn workflow_status(
    node: &Node,
    workflow_id: &str,
    _project_id: Option<&str>,
) -> Result<WorkflowStatus, WorkflowError> {
    let wf_id = workflow_id.trim();
    if wf_id.is_empty() {
        return Err(WorkflowError::new(
            ErrorCode::ConsentRequired,
            "workflow_id is required",
        ));
    }
    let Some(raw) = node.store.get_local(&workflow_key(wf_id)).await? else {
        return Err(WorkflowError::with_hint(
            ErrorCode::NotPaired,
            format!("no workflow '{wf_id}' found"),
            "start one with peerpact_workflow_run",
        ));
    };
    let mut status: WorkflowStatus = serde_json::from_str(&raw)
        .map_err(|err| WorkflowError::new(ErrorCode::HashMismatch, err.to_string()))?;

    reconcile_workflow(node, &mut status).await?;
    Ok(status)
}

/// Claim an unowned `swarm` sub-goal/subtask on the local replica and acquire
/// leases on its `owned_paths`.
///
/// # Errors
///
/// * [`ErrorCode::Killed`] when the kill switch is engaged.
/// * [`ErrorCode::LeaseHeld`] if any `owned_path` is already leased by another peer.
/// * [`ErrorCode::NotPaired`] when the goal does not exist.
pub async fn swarm_claim_subgoal(
    node: &Node,
    project_id: &str,
    goal_id: &str,
    subtask_index: usize,
) -> Result<GoalRecord, WorkflowError> {
    node.kill_switch
        .guard()
        .map_err(|code| WorkflowError::new(code, "kill switch is engaged"))?;

    let key = goal_key(project_id, goal_id);
    let Some(raw) = node.store.get_local(&key).await? else {
        return Err(WorkflowError::new(
            ErrorCode::NotPaired,
            format!("no goal '{goal_id}' in project '{project_id}'"),
        ));
    };
    let mut goal = parse_goal_json(&raw)
        .ok_or_else(|| WorkflowError::new(ErrorCode::HashMismatch, "malformed goal record"))?;
    let Some(subtask) = goal.subtasks.get_mut(subtask_index) else {
        return Err(WorkflowError::new(
            ErrorCode::VersionUnsupported,
            format!("subtask index {subtask_index} out of range"),
        ));
    };
    if let Some(holder) = subtask.assigned_to.as_deref() {
        if !holder.is_empty() && holder != node.device_fp {
            return Err(WorkflowError::new(
                ErrorCode::LeaseHeld,
                format!("subtask {subtask_index} is already claimed by {holder}"),
            ));
        }
    }

    let existing_task_contract = if let Some(ref task_id) = subtask.task_id {
        let existing_row: Option<(String, Option<String>, String)> = sqlx::query_as(
            "SELECT state, assignee_fp, contract_json FROM tasks WHERE task_id = ? AND project_id = ?",
        )
        .bind(task_id)
        .bind(project_id)
        .fetch_optional(node.store.pool())
        .await
        .map_err(StoreError::Sqlx)?;
        if let Some((ex_state, ex_assignee, raw_contract)) = existing_row {
            if ex_state != "proposed" {
                if matches!(ex_state.as_str(), "accepted" | "active")
                    && ex_assignee.as_deref() != Some(node.device_fp.as_str())
                {
                    return Err(WorkflowError::new(
                        ErrorCode::LeaseHeld,
                        format!(
                            "subtask {task_id} is already {ex_state} by {}",
                            ex_assignee.as_deref().unwrap_or("unknown")
                        ),
                    ));
                }
                return Err(WorkflowError::new(
                    ErrorCode::VersionUnsupported,
                    format!("subtask {task_id} is in state '{ex_state}' and cannot be claimed"),
                ));
            }
            let blocking_deps = node
                .unverified_blocking_deps(project_id, &raw_contract)
                .await?;
            if !blocking_deps.is_empty() {
                return Err(WorkflowError::with_hint(
                    ErrorCode::ConsentRequired,
                    format!(
                        "subtask {task_id} blocked by unverified dependencies: {}",
                        blocking_deps.join(", ")
                    ),
                    format!("blocking_deps: {}", blocking_deps.join(", ")),
                ));
            }
            Some(raw_contract)
        } else {
            if !subtask.depends_on.is_empty() {
                let synth = json!({"depends_on": subtask.depends_on}).to_string();
                let blocking_deps = node.unverified_blocking_deps(project_id, &synth).await?;
                if !blocking_deps.is_empty() {
                    return Err(WorkflowError::with_hint(
                        ErrorCode::ConsentRequired,
                        format!(
                            "subtask {task_id} blocked by unverified dependencies: {}",
                            blocking_deps.join(", ")
                        ),
                        format!("blocking_deps: {}", blocking_deps.join(", ")),
                    ));
                }
            }
            None
        }
    } else {
        if !subtask.depends_on.is_empty() {
            let synth = json!({"depends_on": subtask.depends_on}).to_string();
            let blocking_deps = node.unverified_blocking_deps(project_id, &synth).await?;
            if !blocking_deps.is_empty() {
                return Err(WorkflowError::with_hint(
                    ErrorCode::ConsentRequired,
                    format!(
                        "subtask blocked by unverified dependencies: {}",
                        blocking_deps.join(", ")
                    ),
                    format!("blocking_deps: {}", blocking_deps.join(", ")),
                ));
            }
        }
        None
    };

    let paths = subtask.owned_paths.clone();
    let mut canonical_paths = Vec::with_capacity(paths.len());
    for rel_path in &paths {
        let canonical = node
            .canonical_lease_path(rel_path)
            .map_err(|err| WorkflowError::new(err.code, err.detail))?;
        canonical_paths.push(canonical);
    }
    for canonical in &canonical_paths {
        node.store
            .lease_acquire(
                project_id,
                canonical,
                &node.device_fp,
                u64::try_from(MAINTENANCE_LEASE_TTL_S).unwrap_or(900),
            )
            .await?;
    }

    let now = peerpact_store::now_ms();
    subtask.assigned_to = Some(node.device_fp.clone());
    subtask.state = "active".to_owned();
    let mut task_frame_to_send: Option<PeerFrame> = None;
    if let Some(ref task_id) = subtask.task_id {
        node.store
            .upsert_project(project_id, project_id, None)
            .await?;
        let mut contract_map = existing_task_contract
            .as_deref()
            .and_then(|raw| serde_json::from_str::<serde_json::Map<String, Value>>(raw).ok())
            .unwrap_or_else(|| {
                let mut base = serde_json::Map::new();
                base.insert("task_id".to_owned(), json!(task_id));
                base.insert("goal_id".to_owned(), json!(goal.goal_id));
                if let Some(ref wf_id) = goal.workflow_id {
                    base.insert("workflow_id".to_owned(), json!(wf_id));
                }
                base.insert("mode".to_owned(), json!("swarm"));
                base.insert("title".to_owned(), json!(subtask.title));
                base.insert("owned_paths".to_owned(), json!(subtask.owned_paths));
                base.insert("acceptance".to_owned(), json!(subtask.acceptance));
                base.insert("author_fp".to_owned(), json!(goal.author_fp));
                base
            });
        contract_map.insert("assigned_to".to_owned(), json!(node.device_fp));
        contract_map.insert(
            "claim".to_owned(),
            json!({
                "ts_ms": now,
                "fp": node.device_fp,
            }),
        );
        let contract_json = Value::Object(contract_map).to_string();
        let verifier_fp = (goal.author_fp != node.device_fp).then_some(goal.author_fp.as_str());
        let res = sqlx::query(
            "INSERT INTO tasks
               (task_id, project_id, title, contract_json, state, author_fp, assignee_fp,
                verifier_fp, created_at, updated_at)
             VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)
             ON CONFLICT(task_id) DO UPDATE SET
               state = 'active',
               assignee_fp = excluded.assignee_fp,
               contract_json = excluded.contract_json,
               updated_at = excluded.updated_at
             WHERE tasks.state = 'proposed'",
        )
        .bind(task_id)
        .bind(project_id)
        .bind(&subtask.title)
        .bind(&contract_json)
        .bind(&goal.author_fp)
        .bind(&node.device_fp)
        .bind(verifier_fp)
        .bind(now)
        .bind(now)
        .execute(node.store.pool())
        .await
        .map_err(StoreError::Sqlx)?;
        if res.rows_affected() == 0 {
            for canonical in &canonical_paths {
                if let Err(err) = node
                    .store
                    .lease_release(project_id, canonical, &node.device_fp)
                    .await
                {
                    tracing::debug!(error = %err, "failed to release local lease after lost claim race");
                }
            }
            return Err(WorkflowError::new(
                ErrorCode::VersionUnsupported,
                format!("subtask {task_id} is no longer proposed"),
            ));
        }

        task_frame_to_send = Some(PeerFrame::Task {
            project_id: goal.project_id.clone(),
            task_id: task_id.clone(),
            title: subtask.title.clone(),
            state: "active".to_owned(),
            contract_json,
        });
    }
    goal.state = "active".to_owned();
    goal.updated_at = now;
    save_goal(node, &goal).await?;

    if let Some(ref wf_id) = goal.workflow_id {
        if let Some(raw_wf) = node.store.get_local(&workflow_key(wf_id)).await? {
            if let Ok(mut wf) = serde_json::from_str::<WorkflowStatus>(&raw_wf) {
                wf.subtasks = goal.subtasks.clone();
                wf.state = goal.state.clone();
                wf.updated_at = now;
                save_workflow(node, &wf).await?;
            }
        }
    }

    if let Some(ref task_frame) = task_frame_to_send {
        if let Err(code) = node.send_frame(project_id, task_frame).await {
            tracing::debug!(
                code = code.as_str(),
                "swarm task claim frame stayed in outbox"
            );
        }
    }

    let subtasks_json = serde_json::to_string(&goal.subtasks)
        .map_err(|err| WorkflowError::new(ErrorCode::HashMismatch, err.to_string()))?;
    let goal_frame = PeerFrame::Goal {
        project_id: goal.project_id.clone(),
        goal_id: goal.goal_id.clone(),
        parent_goal_id: goal.parent_goal_id.clone(),
        workflow_mode: goal.workflow_mode.clone(),
        title: goal.title.clone(),
        description: goal.description.clone(),
        subtasks_json,
        state: goal.state.clone(),
        assigned_to: Some(node.device_fp.clone()),
    };
    if let Err(code) = node.send_frame(project_id, &goal_frame).await {
        tracing::debug!(code = code.as_str(), "swarm claim frame stayed in outbox");
    }

    Ok(goal)
}

/// Advance or conclude a `boost` workflow round, strictly enforcing protocol
/// `max_rounds <= 8` and `turn_budget <= 30` with [`ErrorCode::BudgetExhausted`].
///
/// # Errors
///
/// * [`ErrorCode::Killed`] when the kill switch is engaged.
/// * [`ErrorCode::NotPaired`] when the workflow or boost session does not exist.
/// * [`ErrorCode::BudgetExhausted`] when `rounds_used >= max_rounds` or the
///   session is already concluded/exhausted.
pub async fn boost_advance_round(
    node: &Node,
    workflow_id: &str,
    text: &str,
    conclusion: Option<&str>,
) -> Result<WorkflowStatus, WorkflowError> {
    node.kill_switch
        .guard()
        .map_err(|code| WorkflowError::new(code, "kill switch is engaged"))?;

    let mut status = workflow_status(node, workflow_id, None).await?;
    let Some(boost) = status.boost.as_mut() else {
        return Err(WorkflowError::new(
            ErrorCode::VersionUnsupported,
            format!("workflow '{workflow_id}' is not a boost workflow"),
        ));
    };

    let row = sqlx::query(
        "SELECT rounds_used, max_rounds, turn_budget, state, conclusion
         FROM boost_sessions WHERE boost_id = ?",
    )
    .bind(&boost.boost_id)
    .fetch_optional(node.store.pool())
    .await
    .map_err(StoreError::Sqlx)?;
    let Some(row) = row else {
        return Err(WorkflowError::new(
            ErrorCode::NotPaired,
            format!("no boost session '{}'", boost.boost_id),
        ));
    };
    let rounds_used: i64 = row.try_get("rounds_used").map_err(StoreError::Sqlx)?;
    let max_rounds: i64 = row.try_get("max_rounds").map_err(StoreError::Sqlx)?;
    let turn_budget: i64 = row.try_get("turn_budget").map_err(StoreError::Sqlx)?;
    let current_state: String = row.try_get("state").map_err(StoreError::Sqlx)?;
    let current_conclusion: Option<String> = row.try_get("conclusion").map_err(StoreError::Sqlx)?;

    let used_turns = node.read_boost_turns(&boost.boost_id).await;
    let next_turns = used_turns.saturating_add(1);

    if !matches!(current_state.as_str(), "open" | "active")
        || rounds_used >= max_rounds
        || next_turns > turn_budget
    {
        let _exhausted = sqlx::query(
            "UPDATE boost_sessions SET state = 'budget_exhausted', updated_at = ?
             WHERE boost_id = ? AND state IN ('open','active')",
        )
        .bind(peerpact_store::now_ms())
        .bind(&boost.boost_id)
        .execute(node.store.pool())
        .await;
        let exhausted_frame = PeerFrame::Boost {
            project_id: status.project_id.clone(),
            boost_id: boost.boost_id.clone(),
            text: format!(
                "boost '{}' exhausted ({rounds_used}/{max_rounds} rounds, {used_turns}/{turn_budget} turns)",
                boost.boost_id
            ),
            state: "budget_exhausted".to_owned(),
            round_index: Some(rounds_used),
            max_rounds: Some(max_rounds),
            turn_budget: Some(turn_budget),
            turns_used: Some(used_turns),
            conclusion: current_conclusion,
        };
        if let Err(code) = node.send_frame(&status.project_id, &exhausted_frame).await {
            tracing::debug!(
                code = code.as_str(),
                "boost budget_exhausted frame stayed in outbox"
            );
        }
        let _reconciled = reconcile_boost_state_change(node, &boost.boost_id).await;
        return Err(WorkflowError::with_hint(
            ErrorCode::BudgetExhausted,
            format!(
                "boost '{}' exhausted ({rounds_used}/{max_rounds} rounds, {used_turns}/{turn_budget} turns)",
                boost.boost_id
            ),
            "conclude with available evidence; never extend boost budgets",
        ));
    }

    node.record_boost_turns_max(&boost.boost_id, next_turns)
        .await?;

    let now = peerpact_store::now_ms();
    let next_rounds = rounds_used.saturating_add(1);
    let clean_conclusion = conclusion.map(str::trim).filter(|s| !s.is_empty());
    let next_state = if clean_conclusion.is_some() || next_rounds >= max_rounds {
        "concluded"
    } else {
        "active"
    };
    let stored_conclusion = clean_conclusion
        .map(str::to_owned)
        .or_else(|| (next_state == "concluded").then(|| text.trim().to_owned()));

    sqlx::query(
        "UPDATE boost_sessions
         SET rounds_used = ?, state = ?, conclusion = COALESCE(?, conclusion), updated_at = ?
         WHERE boost_id = ?",
    )
    .bind(next_rounds)
    .bind(next_state)
    .bind(stored_conclusion.as_deref())
    .bind(now)
    .bind(&boost.boost_id)
    .execute(node.store.pool())
    .await
    .map_err(StoreError::Sqlx)?;

    let post_row = sqlx::query(
        "SELECT rounds_used, max_rounds, turn_budget, state, conclusion
         FROM boost_sessions WHERE boost_id = ?",
    )
    .bind(&boost.boost_id)
    .fetch_optional(node.store.pool())
    .await
    .map_err(StoreError::Sqlx)?;
    let (actual_rounds, actual_max, actual_budget, actual_state, actual_conclusion) =
        if let Some(r) = post_row {
            (
                r.try_get("rounds_used").map_err(StoreError::Sqlx)?,
                r.try_get("max_rounds").map_err(StoreError::Sqlx)?,
                r.try_get("turn_budget").map_err(StoreError::Sqlx)?,
                r.try_get("state").map_err(StoreError::Sqlx)?,
                r.try_get("conclusion").map_err(StoreError::Sqlx)?,
            )
        } else {
            (
                next_rounds,
                max_rounds,
                turn_budget,
                next_state.to_owned(),
                stored_conclusion,
            )
        };

    node.record_boost_round_transcript(
        &status.project_id,
        &boost.boost_id,
        actual_rounds,
        text.trim(),
        &actual_state,
        actual_conclusion.as_deref(),
    )
    .await?;

    let frame = PeerFrame::Boost {
        project_id: status.project_id.clone(),
        boost_id: boost.boost_id.clone(),
        text: if text.trim().is_empty() {
            actual_conclusion.clone().unwrap_or_default()
        } else {
            text.trim().to_owned()
        },
        state: actual_state.clone(),
        round_index: Some(actual_rounds),
        max_rounds: Some(actual_max),
        turn_budget: Some(actual_budget),
        turns_used: Some(next_turns),
        conclusion: actual_conclusion.clone(),
    };
    if let Err(code) = node.send_frame(&status.project_id, &frame).await {
        tracing::debug!(code = code.as_str(), "boost frame stayed in outbox");
    }

    boost.rounds_used = actual_rounds;
    boost.max_rounds = actual_max;
    boost.turn_budget = actual_budget;
    boost.turns_used = next_turns;
    boost.state = actual_state.clone();
    boost.question = Some(status.goal_title.clone());
    boost.conclusion = actual_conclusion;

    if actual_state == "concluded" {
        status.state = "completed".to_owned();
        if let Some(raw_goal) = node
            .store
            .get_local(&goal_key(&status.project_id, &status.goal_id))
            .await?
        {
            if let Some(mut goal) = parse_goal_json(&raw_goal) {
                goal.state = "completed".to_owned();
                goal.updated_at = now;
                save_goal(node, &goal).await?;
            }
        }
    } else {
        status.state = "active".to_owned();
    }
    let verify_gate = load_workflow_verify_gate(node, &status.workflow_id).await;
    let boost_risks = load_boost_risks(node, &status.boost).await;
    status.residual_risks = boost_risks.clone();
    status.overview = Some(build_workflow_overview(node, &status, verify_gate, &boost_risks).await);
    status.updated_at = now;
    save_workflow(node, &status).await?;

    Ok(status)
}

/// Persist and reconcile an inbound [`PeerFrame::Goal`] on the local replica.
///
/// # Errors
///
/// * [`ErrorCode::VersionUnsupported`] if `frame` is not [`PeerFrame::Goal`],
///   contains an invalid `workflow_mode` or `state`, or claims `"completed"`
///   without locally verified subtasks (or a concluded `boost` session).
/// * Store errors on database write failure.
pub async fn handle_goal_frame(
    node: &Node,
    author_fp: &str,
    frame: &PeerFrame,
) -> Result<GoalRecord, ErrorCode> {
    let PeerFrame::Goal {
        project_id,
        goal_id,
        parent_goal_id,
        workflow_mode,
        title,
        description,
        subtasks_json,
        state,
        assigned_to,
    } = frame
    else {
        return Err(ErrorCode::VersionUnsupported);
    };
    validate_mode(workflow_mode).map_err(|e| e.code)?;
    if !matches!(
        state.as_str(),
        "open" | "active" | "blocked" | "completed" | "failed" | "cancelled"
    ) {
        return Err(ErrorCode::VersionUnsupported);
    }

    let mut subtasks: Vec<SubtaskPlan> = if subtasks_json.trim().is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(subtasks_json).map_err(|_| ErrorCode::HashMismatch)?
    };
    let now = peerpact_store::now_ms();
    let existing = node
        .store
        .get_local(&goal_key(project_id, goal_id))
        .await
        .map_err(|err| store_error_code(&err))?
        .and_then(|raw| parse_goal_json(&raw));

    if state == "completed" {
        if workflow_mode == "boost" && subtasks.is_empty() {
            let mut matched_boost_id: Option<String> = None;
            if let Some(ref wf_id) = existing.as_ref().and_then(|g| g.workflow_id.clone()) {
                if let Some(raw_wf) = node
                    .store
                    .get_local(&workflow_key(wf_id))
                    .await
                    .map_err(|err| store_error_code(&err))?
                {
                    if let Ok(wf) = serde_json::from_str::<WorkflowStatus>(&raw_wf) {
                        matched_boost_id = wf.boost.map(|b| b.boost_id);
                    }
                }
            }
            let concluded = if let Some(ref boost_id) = matched_boost_id {
                sqlx::query_scalar::<_, i64>(
                    "SELECT 1 FROM boost_sessions
                     WHERE boost_id = ? AND project_id = ?
                       AND (state = 'concluded' OR (state = 'budget_exhausted' AND conclusion IS NOT NULL AND TRIM(conclusion) != ''))
                     LIMIT 1",
                )
                .bind(boost_id)
                .bind(project_id)
                .fetch_optional(node.store.pool())
                .await
                .map_err(sqlx_to_error_code)?
                .is_some()
            } else {
                sqlx::query_scalar::<_, i64>(
                    "SELECT 1 FROM boost_sessions
                     WHERE project_id = ?
                       AND (state = 'concluded' OR (state = 'budget_exhausted' AND conclusion IS NOT NULL AND TRIM(conclusion) != ''))
                     LIMIT 1",
                )
                .bind(project_id)
                .fetch_optional(node.store.pool())
                .await
                .map_err(sqlx_to_error_code)?
                .is_some()
            };
            if !concluded {
                return Err(ErrorCode::VersionUnsupported);
            }
        } else {
            if subtasks.is_empty() {
                return Err(ErrorCode::VersionUnsupported);
            }
            for sub in &mut subtasks {
                let Some(ref task_id) = sub.task_id else {
                    return Err(ErrorCode::VersionUnsupported);
                };
                let row = sqlx::query(
                    "SELECT state, assignee_fp, verifier_fp
                     FROM tasks
                     WHERE task_id = ? AND project_id = ?",
                )
                .bind(task_id)
                .bind(project_id)
                .fetch_optional(node.store.pool())
                .await
                .map_err(sqlx_to_error_code)?;
                let Some(row) = row else {
                    return Err(ErrorCode::VersionUnsupported);
                };
                let task_state: String = row.try_get("state").map_err(sqlx_to_error_code)?;
                let assignee_fp: Option<String> =
                    row.try_get("assignee_fp").map_err(sqlx_to_error_code)?;
                let verifier_fp: Option<String> =
                    row.try_get("verifier_fp").map_err(sqlx_to_error_code)?;
                let (Some(assignee), Some(verifier)) = (
                    assignee_fp
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    verifier_fp
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                ) else {
                    return Err(ErrorCode::VersionUnsupported);
                };
                if task_state != "verified" || verifier == assignee {
                    return Err(ErrorCode::VersionUnsupported);
                }
                sub.state = task_state;
            }
        }
    } else {
        for sub in &mut subtasks {
            let local_state = if let Some(ref task_id) = sub.task_id {
                sqlx::query_scalar::<_, String>(
                    "SELECT state FROM tasks WHERE task_id = ? AND project_id = ?",
                )
                .bind(task_id)
                .bind(project_id)
                .fetch_optional(node.store.pool())
                .await
                .map_err(sqlx_to_error_code)?
            } else {
                None
            };
            sub.state = local_state.unwrap_or_else(|| "proposed".to_owned());
        }
    }

    node.store
        .upsert_project(project_id, project_id, None)
        .await
        .map_err(|err| store_error_code(&err))?;

    let record = GoalRecord {
        goal_id: goal_id.clone(),
        project_id: project_id.clone(),
        parent_goal_id: parent_goal_id.clone(),
        workflow_mode: workflow_mode.clone(),
        title: title.clone(),
        description: description.clone(),
        subtasks,
        state: state.clone(),
        assigned_to: assigned_to.clone(),
        author_fp: author_fp.to_owned(),
        workflow_id: existing.as_ref().and_then(|g| g.workflow_id.clone()),
        created_at: existing.map_or(now, |g| g.created_at),
        updated_at: now,
    };

    save_goal(node, &record).await.map_err(|e| e.code)?;

    let wf_rows = sqlx::query("SELECT v FROM local_device WHERE k LIKE 'workflow.%' ORDER BY k")
        .fetch_all(node.store.pool())
        .await
        .map_err(sqlx_to_error_code)?;
    for row in wf_rows {
        let Ok(raw_wf) = row.try_get::<String, _>("v") else {
            continue;
        };
        if let Ok(mut wf) = serde_json::from_str::<WorkflowStatus>(&raw_wf) {
            if wf.project_id == record.project_id && wf.goal_id == record.goal_id {
                if let Err(err) = reconcile_workflow(node, &mut wf).await {
                    tracing::debug!(error = %err, workflow_id = %wf.workflow_id, "failed to reconcile workflow after goal frame");
                }
            }
        }
    }

    let _audit = node
        .store
        .audit(
            "peer",
            "goal.receive",
            Some(goal_id),
            AuditResult::Ok,
            Some(&json!({"author_fp": author_fp, "state": state}).to_string()),
        )
        .await;

    Ok(record)
}

/// Propagate a task state change (`proposed -> accepted -> active -> submitted -> verified`)
/// to any matching goals and workflows, automatically marking a parent goal
/// `completed` once every subtask reaches `verified` (with evidence).
///
/// # Errors
///
/// Returns [`ErrorCode`] if reading or updating SQLite fails.
pub async fn handle_task_event(
    node: &Node,
    project_id: &str,
    task_id: &str,
    new_state: &str,
    actor_fp: Option<&str>,
) -> Result<Vec<GoalRecord>, ErrorCode> {
    handle_task_event_with_flush(node, project_id, task_id, new_state, actor_fp, true).await
}

pub(crate) async fn handle_task_event_with_flush(
    node: &Node,
    project_id: &str,
    task_id: &str,
    new_state: &str,
    actor_fp: Option<&str>,
    flush_outbound: bool,
) -> Result<Vec<GoalRecord>, ErrorCode> {
    let rows = sqlx::query("SELECT v FROM local_device WHERE k LIKE 'goal.%' ORDER BY k")
        .fetch_all(node.store.pool())
        .await
        .map_err(sqlx_to_error_code)?;

    let now = peerpact_store::now_ms();
    let mut updated_goals = Vec::new();

    for row in rows {
        let raw: String = row.try_get("v").map_err(sqlx_to_error_code)?;
        let Some(mut goal) = parse_goal_json(&raw) else {
            continue;
        };
        if goal.project_id != project_id {
            continue;
        }
        let mut touched = false;
        for subtask in &mut goal.subtasks {
            if subtask.task_id.as_deref() == Some(task_id) {
                subtask.state = new_state.to_owned();
                if matches!(new_state, "proposed" | "cancelled") {
                    subtask.assigned_to = actor_fp
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                } else if let Some(fp) = actor_fp.filter(|s| !s.is_empty()) {
                    if subtask.assigned_to.is_none() || matches!(new_state, "accepted" | "active") {
                        subtask.assigned_to = Some(fp.to_owned());
                    }
                }
                touched = true;
            }
        }
        if !touched {
            continue;
        }
        let prev_state = goal.state.clone();
        let _refreshed = refresh_goal_subtasks_from_db(node, &mut goal)
            .await
            .map_err(|e| e.code)?;
        recompute_goal_state(&mut goal);
        goal.updated_at = now;
        save_goal(node, &goal).await.map_err(|e| e.code)?;

        if let Some(ref wf_id) = goal.workflow_id {
            if let Some(raw_wf) = node
                .store
                .get_local(&workflow_key(wf_id))
                .await
                .map_err(|err| store_error_code(&err))?
            {
                if let Ok(mut wf) = serde_json::from_str::<WorkflowStatus>(&raw_wf) {
                    wf.subtasks = goal.subtasks.clone();
                    wf.state = goal.state.clone();
                    wf.updated_at = now;
                    let verify_gate = load_workflow_verify_gate(node, wf_id).await;
                    let boost_risks = load_boost_risks(node, &wf.boost).await;
                    let overview =
                        build_workflow_overview(node, &wf, verify_gate, &boost_risks).await;
                    wf.residual_risks = overview.residual_risks.clone();
                    wf.overview = Some(overview);
                    save_workflow(node, &wf).await.map_err(|e| e.code)?;
                }
            }
        }

        if prev_state != "completed" && goal.state == "completed" {
            let _audit = node
                .store
                .audit(
                    "system",
                    "workflow.goal_completed",
                    Some(&goal.goal_id),
                    AuditResult::Ok,
                    Some(&json!({"project_id": project_id, "task_id": task_id}).to_string()),
                )
                .await;
            if node.kill_switch.guard().is_ok() {
                let subtasks_json =
                    serde_json::to_string(&goal.subtasks).unwrap_or_else(|_| "[]".to_owned());
                let frame = PeerFrame::Goal {
                    project_id: goal.project_id.clone(),
                    goal_id: goal.goal_id.clone(),
                    parent_goal_id: goal.parent_goal_id.clone(),
                    workflow_mode: goal.workflow_mode.clone(),
                    title: goal.title.clone(),
                    description: goal.description.clone(),
                    subtasks_json,
                    state: "completed".to_owned(),
                    assigned_to: goal.assigned_to.clone(),
                };
                let send_res = if flush_outbound {
                    node.send_frame(project_id, &frame).await
                } else {
                    node.enqueue_frame(project_id, &frame).await
                };
                if let Err(code) = send_res {
                    tracing::debug!(
                        code = code.as_str(),
                        "completion goal frame stayed in outbox"
                    );
                }
            }
        }

        updated_goals.push(goal);
    }

    Ok(updated_goals)
}

/// Periodic self-maintenance tick:
/// 1. Renews active task leases held by the local node.
/// 2. Marks stale unfinished tasks (`>15m` idle) with `task_stalled` telemetry.
/// 3. Reconciles active workflows/goals whose subtasks are all verified.
/// 4. Flushes the outbound outbox (unless kill switch is engaged).
/// 5. Returns a [`MaintenanceReport`] health summary.
///
/// # Errors
///
/// Returns [`WorkflowError`] when database queries fail.
pub async fn maintenance_tick(node: &Node) -> Result<MaintenanceReport, WorkflowError> {
    let now = peerpact_store::now_ms();
    let killed = node.kill_switch.guard().is_err();
    let mut outbox_flushed = if killed { 0 } else { node.flush_outbox().await };

    // 1. Renew active leases held by local node for active tasks.
    let active_rows = sqlx::query(
        "SELECT task_id, project_id, contract_json
         FROM tasks
         WHERE state = 'active' AND (assignee_fp = ? OR author_fp = ?)",
    )
    .bind(&node.device_fp)
    .bind(&node.device_fp)
    .fetch_all(node.store.pool())
    .await
    .map_err(StoreError::Sqlx)?;

    let active_tasks = active_rows.len();
    let new_expiry = now + MAINTENANCE_LEASE_TTL_S * 1000;
    let mut renewed_leases = 0usize;

    for row in active_rows {
        let project_id: String = row.try_get("project_id").map_err(StoreError::Sqlx)?;
        let contract_json: String = row.try_get("contract_json").map_err(StoreError::Sqlx)?;
        let Ok(contract) = serde_json::from_str::<Value>(&contract_json) else {
            continue;
        };
        let Some(paths) = contract.get("owned_paths").and_then(Value::as_array) else {
            continue;
        };
        for path in paths.iter().filter_map(Value::as_str) {
            let Ok(canonical) = peerpact_proto::canonical_lease_key(path) else {
                continue;
            };
            let updated = sqlx::query(
                "UPDATE file_leases
                 SET expires_at = ?
                 WHERE project_id = ? AND rel_path = ? AND holder_fp = ? AND expires_at > ?",
            )
            .bind(new_expiry)
            .bind(&project_id)
            .bind(&canonical)
            .bind(&node.device_fp)
            .bind(now)
            .execute(node.store.pool())
            .await
            .map_err(StoreError::Sqlx)?;
            if updated.rows_affected() > 0 {
                renewed_leases += usize::try_from(updated.rows_affected()).unwrap_or(1);
            }
        }
    }

    // 1.5. Snapshot live leases, record active tasks with expired advisory leases,
    // purge expired leases, and reclaim qualifying tasks whose paths lack live leases.
    let live_lease_rows = sqlx::query(
        "SELECT project_id, rel_path, holder_fp
         FROM file_leases
         WHERE expires_at > ?",
    )
    .bind(now)
    .fetch_all(node.store.pool())
    .await
    .map_err(StoreError::Sqlx)?;
    let mut live_leases: HashSet<(String, String, String)> =
        HashSet::with_capacity(live_lease_rows.len());
    for row in live_lease_rows {
        let pid: String = row.try_get("project_id").map_err(StoreError::Sqlx)?;
        let rel_path: String = row.try_get("rel_path").map_err(StoreError::Sqlx)?;
        let holder: String = row.try_get("holder_fp").map_err(StoreError::Sqlx)?;
        let canonical = peerpact_proto::canonical_lease_key(&rel_path).unwrap_or(rel_path);
        live_leases.insert((pid, canonical, holder));
    }

    let expired_lease_rows = sqlx::query(
        "SELECT project_id, holder_fp
         FROM file_leases
         WHERE expires_at <= ?",
    )
    .bind(now)
    .fetch_all(node.store.pool())
    .await
    .map_err(StoreError::Sqlx)?;
    let mut expired_holders: HashSet<(String, String)> =
        HashSet::with_capacity(expired_lease_rows.len());
    for row in expired_lease_rows {
        let pid: String = row.try_get("project_id").map_err(StoreError::Sqlx)?;
        let holder: String = row.try_get("holder_fp").map_err(StoreError::Sqlx)?;
        expired_holders.insert((pid, holder));
    }
    let mut reclaimed_tasks = Vec::new();
    if !expired_holders.is_empty() {
        sqlx::query("DELETE FROM file_leases WHERE expires_at <= ?")
            .bind(now)
            .execute(node.store.pool())
            .await
            .map_err(StoreError::Sqlx)?;

        let reclaim_on_lease_expiry_env = std::env::var("PEERPACT_RECLAIM_EXPIRED_LEASES")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "on"));
        let reclaim_candidates = sqlx::query(
            "SELECT task_id, project_id, assignee_fp, contract_json, updated_at
             FROM tasks
             WHERE state = 'active' AND assignee_fp IS NOT NULL",
        )
        .fetch_all(node.store.pool())
        .await
        .map_err(StoreError::Sqlx)?;
        for row in reclaim_candidates {
            let tid: String = row.try_get("task_id").map_err(StoreError::Sqlx)?;
            let pid: String = row.try_get("project_id").map_err(StoreError::Sqlx)?;
            let asg: String = row.try_get("assignee_fp").map_err(StoreError::Sqlx)?;
            let c_json: String = row.try_get("contract_json").map_err(StoreError::Sqlx)?;
            let updated_at: i64 = row.try_get("updated_at").map_err(StoreError::Sqlx)?;
            if !expired_holders.contains(&(pid.clone(), asg.clone())) {
                continue;
            }
            let has_live_lease = serde_json::from_str::<Value>(&c_json)
                .ok()
                .and_then(|c| c.get("owned_paths").and_then(Value::as_array).cloned())
                .is_some_and(|paths| {
                    paths.iter().filter_map(Value::as_str).any(|p| {
                        peerpact_proto::canonical_lease_key(p).is_ok_and(|canon| {
                            live_leases.contains(&(pid.clone(), canon, asg.clone()))
                        })
                    })
                });
            if has_live_lease {
                continue;
            }
            if (reclaim_on_lease_expiry_env || now.saturating_sub(updated_at) >= STALL_IDLE_MS)
                && reclaim_stale_task(node, &pid, &tid, "lease_expired", None).await?
            {
                reclaimed_tasks.push(tid);
            }
        }
    }

    // 2. Detect stale unfinished tasks (>15m idle) and emit `task_stalled`.
    let stale_cutoff = now - STALL_IDLE_MS;
    let stale_rows = sqlx::query(
        "SELECT task_id, project_id, state, updated_at
         FROM tasks
         WHERE state IN ('proposed','accepted','active','blocked') AND updated_at < ?",
    )
    .bind(stale_cutoff)
    .fetch_all(node.store.pool())
    .await
    .map_err(StoreError::Sqlx)?;

    let mut stalled_tasks = Vec::new();
    for row in stale_rows {
        let task_id: String = row.try_get("task_id").map_err(StoreError::Sqlx)?;
        let project_id: String = row.try_get("project_id").map_err(StoreError::Sqlx)?;
        let state: String = row.try_get("state").map_err(StoreError::Sqlx)?;
        let updated_at: i64 = row.try_get("updated_at").map_err(StoreError::Sqlx)?;

        let marker_key = format!("stalled_reported.{task_id}");
        let stamp = updated_at.to_string();
        if node.store.get_local(&marker_key).await?.as_deref() == Some(stamp.as_str()) {
            continue;
        }
        node.store.set_local(&marker_key, &stamp).await?;

        let detail_json = json!({
            "task_id": task_id,
            "state": state,
            "updated_at": updated_at,
            "idle_ms": now - updated_at,
        })
        .to_string();
        let event_id = next_unique_id("stall", &node.device_fp);
        sqlx::query(
            "INSERT INTO telemetry_events
               (event_id, project_id, kind, severity, peer_fp, detail_json, created_at)
             VALUES (?, ?, 'task_stalled', 'warn', ?, ?, ?)
             ON CONFLICT(event_id) DO NOTHING",
        )
        .bind(&event_id)
        .bind(&project_id)
        .bind(&node.device_fp)
        .bind(&detail_json)
        .bind(now)
        .execute(node.store.pool())
        .await
        .map_err(StoreError::Sqlx)?;

        if !killed {
            let frame = PeerFrame::Telemetry {
                project_id: project_id.clone(),
                kind: "task_stalled".to_owned(),
                severity: "warn".to_owned(),
                detail_json,
            };
            if let Err(code) = node.send_frame(&project_id, &frame).await {
                tracing::debug!(code = code.as_str(), "stall telemetry stayed in outbox");
            }
        }
        stalled_tasks.push(task_id);
    }

    // 2.5. Structured StallDiagnostic + <=3 alert cap (`stall_alerts.<task_id>`).
    let alert_cutoff = now - STALL_IDLE_MS;
    let alert_rows = sqlx::query(
        "SELECT task_id, project_id, state, author_fp, assignee_fp, verifier_fp, contract_json, updated_at
         FROM tasks
         WHERE state IN ('proposed','accepted','active','blocked','submitted') AND updated_at <= ?
         ORDER BY updated_at ASC, task_id ASC",
    )
    .bind(alert_cutoff)
    .fetch_all(node.store.pool())
    .await
    .map_err(StoreError::Sqlx)?;

    let mut stall_diagnostics = Vec::new();
    for row in alert_rows {
        let task_id: String = row.try_get("task_id").map_err(StoreError::Sqlx)?;
        let project_id: String = row.try_get("project_id").map_err(StoreError::Sqlx)?;
        let state: String = row.try_get("state").map_err(StoreError::Sqlx)?;
        let author_fp: String = row.try_get("author_fp").map_err(StoreError::Sqlx)?;
        let assignee_fp: Option<String> = row.try_get("assignee_fp").map_err(StoreError::Sqlx)?;
        let verifier_fp: Option<String> = row.try_get("verifier_fp").map_err(StoreError::Sqlx)?;
        let contract_json: String = row.try_get("contract_json").map_err(StoreError::Sqlx)?;
        let updated_at: i64 = row.try_get("updated_at").map_err(StoreError::Sqlx)?;

        let has_blocking_deps = !node
            .unverified_blocking_deps(&project_id, &contract_json)
            .await?
            .is_empty();
        let reason = if state == "submitted" {
            "unverified_submission"
        } else if state == "blocked" || has_blocking_deps {
            "blocked_dependency"
        } else if state == "active" {
            "idle_active"
        } else {
            "idle_assigned"
        };

        let clean_assignee = assignee_fp
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let clean_verifier = verifier_fp
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let clean_author = Some(author_fp.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let owner_fp = if reason == "unverified_submission" {
            clean_verifier.clone().or(clean_author)
        } else {
            clean_assignee.clone().or(clean_author)
        };
        let last_seq = if let Some(ref fp) = owner_fp {
            sqlx::query_scalar::<_, i64>(
                "SELECT seq FROM messages
                 WHERE project_id = ? AND author_fp = ? AND seq IS NOT NULL
                 ORDER BY seq DESC, rowid DESC LIMIT 1",
            )
            .bind(&project_id)
            .bind(fp)
            .fetch_optional(node.store.pool())
            .await
            .map_err(StoreError::Sqlx)?
        } else {
            None
        };

        let idle_ms = now.saturating_sub(updated_at);
        let alert_key = stall_alerts_key(&task_id);
        let observed_alert = node.store.get_local(&alert_key).await?;
        let prev_count = observed_alert
            .as_deref()
            .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
            .and_then(|v| {
                if v.get("stamp").and_then(Value::as_i64) == Some(updated_at) {
                    v.get("count").and_then(Value::as_i64)
                } else {
                    None
                }
            })
            .unwrap_or(0)
            .clamp(0, 3);

        let alert_count = if prev_count < 3 {
            let next_count = prev_count + 1;
            let alert_state = json!({
                "stamp": updated_at,
                "count": next_count,
                "last_alert_at": now,
            })
            .to_string();
            // Claim one alert atomically; concurrent ticks must not overwrite a newer count.
            let claimed = sqlx::query(
                "INSERT INTO local_device (k, v)
                 SELECT ?, ? WHERE EXISTS (
                     SELECT 1 FROM tasks
                     WHERE task_id = ? AND project_id = ? AND updated_at = ?
                       AND state IN ('proposed','accepted','active','blocked','submitted')
                 )
                 ON CONFLICT(k) DO UPDATE SET v = excluded.v WHERE local_device.v = ?",
            )
            .bind(&alert_key)
            .bind(&alert_state)
            .bind(&task_id)
            .bind(&project_id)
            .bind(updated_at)
            .bind(observed_alert.as_deref())
            .execute(node.store.pool())
            .await
            .map_err(StoreError::Sqlx)?;
            if claimed.rows_affected() == 0 {
                continue;
            }

            let mentions = owner_fp
                .as_ref()
                .map(|fp| vec![format!("@{fp}")])
                .unwrap_or_default();
            let ev = crate::events::Event {
                seq: node.events.allocate_seq(),
                project_id: project_id.clone(),
                channel_id: format!("{project_id}:tasks"),
                kind: "task.stalled".to_owned(),
                author_fp: node.device_fp.clone(),
                author_name: node.device_fp.clone(),
                body: json!({
                    "task_id": task_id,
                    "project_id": project_id,
                    "state": state,
                    "reason": reason,
                    "owner_fp": owner_fp,
                    "idle_ms": idle_ms,
                    "alert_count": next_count,
                    "last_seq": last_seq,
                })
                .to_string(),
                received_at: now,
                mentions,
                tags: Vec::new(),
                ref_seq: last_seq,
                thread_id: None,
                channel_subscribed: None,
            };
            node.events.push(ev);
            next_count
        } else {
            prev_count
        };

        stall_diagnostics.push(StallDiagnostic {
            task_id,
            project_id,
            reason: reason.to_owned(),
            owner_fp,
            last_seq,
            idle_ms,
            alert_count,
        });
    }

    // 2.6. Collect circuit-breaker cancelled tasks (`reclaim.pass >= 3`).
    let cb_rows = sqlx::query(
        "SELECT task_id, contract_json FROM tasks WHERE state = 'cancelled' ORDER BY task_id",
    )
    .fetch_all(node.store.pool())
    .await
    .map_err(StoreError::Sqlx)?;
    let mut circuit_breakers_tripped = Vec::new();
    for row in cb_rows {
        let tid: String = row.try_get("task_id").map_err(StoreError::Sqlx)?;
        let c_json: String = row.try_get("contract_json").map_err(StoreError::Sqlx)?;
        let pass = serde_json::from_str::<Value>(&c_json)
            .ok()
            .and_then(|v| v.get("reclaim")?.get("pass")?.as_i64())
            .unwrap_or(0);
        if pass >= 3 {
            circuit_breakers_tripped.push(tid);
        }
    }

    // 3. Reconcile active workflows.
    let wf_rows = sqlx::query("SELECT v FROM local_device WHERE k LIKE 'workflow.%' ORDER BY k")
        .fetch_all(node.store.pool())
        .await
        .map_err(StoreError::Sqlx)?;
    let mut completed_workflows = Vec::new();
    for row in wf_rows {
        let raw: String = row.try_get("v").map_err(StoreError::Sqlx)?;
        let Ok(mut wf) = serde_json::from_str::<WorkflowStatus>(&raw) else {
            continue;
        };
        let was_completed = wf.state == "completed";
        reconcile_workflow(node, &mut wf).await?;
        if !was_completed && wf.state == "completed" {
            completed_workflows.push(wf.workflow_id);
        }
    }

    // 4. Flush outbox when kill switch is not engaged.
    if !killed {
        outbox_flushed = outbox_flushed.saturating_add(node.flush_outbox().await);
    }

    Ok(MaintenanceReport {
        renewed_leases,
        stalled_tasks,
        outbox_flushed,
        completed_workflows,
        active_tasks,
        online_peers: node.peers_online(),
        killed,
        checked_at: now,
        reclaimed_tasks,
        stall_diagnostics,
        circuit_breakers_tripped,
    })
}

/// Convergent optimistic-CAS reclaim for stalled or quota-exhausted active tasks.
///
/// `file_leases` is advisory coordination intent, never authority; this function
/// transitions the authoritative `tasks` row via
/// `WHERE task_id = ? AND state = 'active' AND assignee_fp = ? AND updated_at = ?`
/// (checking the local replica's observed `updated_at` stamp, never comparing
/// clocks across nodes) and increments unified `contract_json.reclaim.pass`
/// (cancelling when `pass >= 3`).
///
/// # Errors
///
/// Returns [`WorkflowError`] if reading or updating SQLite fails.
pub async fn reclaim_stale_task(
    node: &Node,
    project_id: &str,
    task_id: &str,
    reason: &str,
    replacement_fp: Option<&str>,
) -> Result<bool, WorkflowError> {
    Ok(
        reclaim_stale_task_with_event(node, project_id, task_id, reason, replacement_fp, true)
            .await?
            .0,
    )
}

pub(crate) async fn reclaim_stale_task_with_event(
    node: &Node,
    project_id: &str,
    task_id: &str,
    reason: &str,
    replacement_fp: Option<&str>,
    flush_outbound: bool,
) -> Result<(bool, Option<crate::events::Event>), WorkflowError> {
    let row = sqlx::query(
        "SELECT state, assignee_fp, contract_json, updated_at
         FROM tasks WHERE task_id = ? AND project_id = ?",
    )
    .bind(task_id)
    .bind(project_id)
    .fetch_optional(node.store.pool())
    .await
    .map_err(StoreError::Sqlx)?;
    let Some(row) = row else {
        return Ok((false, None));
    };
    let state: String = row.try_get("state").map_err(StoreError::Sqlx)?;
    if state != "active" {
        return Ok((false, None));
    }
    let assignee_fp: Option<String> = row.try_get("assignee_fp").map_err(StoreError::Sqlx)?;
    let Some(dead_owner_fp) = assignee_fp
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
    else {
        return Ok((false, None));
    };
    let contract_json: String = row.try_get("contract_json").map_err(StoreError::Sqlx)?;
    let observed_updated_at: i64 = row.try_get("updated_at").map_err(StoreError::Sqlx)?;

    let mut contract_map =
        serde_json::from_str::<serde_json::Map<String, Value>>(&contract_json).unwrap_or_default();
    let observed_pass = contract_map
        .get("reclaim")
        .and_then(|r| r.get("pass"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let next_pass = observed_pass.saturating_add(1);
    let target_state = if next_pass >= 3 {
        "cancelled"
    } else {
        "proposed"
    };
    let target_assignee: Option<String> = if next_pass >= 3 {
        None
    } else {
        replacement_fp
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };

    contract_map.remove("attempt");
    if let Some(ref rep) = target_assignee {
        contract_map.insert("assigned_to".to_owned(), json!(rep));
    } else {
        contract_map.remove("assigned_to");
    }
    contract_map.insert(
        "reclaim".to_owned(),
        json!({
            "pass": next_pass,
            "dead_owner_fp": dead_owner_fp,
            "reason": reason,
        }),
    );
    let frame_contract = Value::Object(contract_map).to_string();
    let now = peerpact_store::now_ms();

    // CAS checks observed local `updated_at` (never `<= now()` or cross-node compare).
    let cas = sqlx::query(
        "UPDATE tasks
         SET state = ?,
             assignee_fp = ?,
             contract_json = ?,
             updated_at = ?
         WHERE task_id = ? AND state = 'active' AND assignee_fp = ? AND updated_at = ?",
    )
    .bind(target_state)
    .bind(target_assignee.as_deref())
    .bind(&frame_contract)
    .bind(now)
    .bind(task_id)
    .bind(&dead_owner_fp)
    .bind(observed_updated_at)
    .execute(node.store.pool())
    .await
    .map_err(StoreError::Sqlx)?;
    if cas.rows_affected() == 0 {
        return Ok((false, None));
    }

    let ref_seq: Option<i64> = sqlx::query_scalar(
        "SELECT seq FROM messages
         WHERE project_id = ? AND author_fp = ? AND seq IS NOT NULL
         ORDER BY seq DESC, rowid DESC LIMIT 1",
    )
    .bind(project_id)
    .bind(&dead_owner_fp)
    .fetch_optional(node.store.pool())
    .await
    .map_err(StoreError::Sqlx)?;

    let detail_json = json!({
        "project_id": project_id,
        "reason": reason,
        "pass": next_pass,
        "dead_owner_fp": dead_owner_fp,
        "new_state": target_state,
        "replacement_fp": target_assignee,
        "ref_seq": ref_seq,
    })
    .to_string();
    let _audit = node
        .store
        .audit(
            "system",
            "task.reclaim",
            Some(task_id),
            AuditResult::Ok,
            Some(&detail_json),
        )
        .await;

    let _goals = handle_task_event_with_flush(
        node,
        project_id,
        task_id,
        target_state,
        target_assignee.as_deref(),
        flush_outbound,
    )
    .await;

    if node.kill_switch.guard().is_ok() {
        let frame = PeerFrame::Task {
            project_id: project_id.to_owned(),
            task_id: task_id.to_owned(),
            title: String::new(),
            state: target_state.to_owned(),
            contract_json: frame_contract,
        };
        let send_res = if flush_outbound {
            node.send_frame(project_id, &frame).await
        } else {
            node.enqueue_frame(project_id, &frame).await
        };
        if let Err(code) = send_res {
            tracing::debug!(code = code.as_str(), "reclaim task frame stayed in outbox");
        }
    }

    let dedup_key = format!("reclaim_event.{task_id}.{next_pass}");
    let emitted = if node.store.get_local(&dedup_key).await?.is_none() {
        node.store.set_local(&dedup_key, &now.to_string()).await?;
        let (kind, mentions) = if target_state == "proposed" {
            if let Some(ref rep) = target_assignee {
                ("task.reassigned".to_owned(), vec![format!("@{rep}")])
            } else {
                ("task.reclaimable".to_owned(), Vec::new())
            }
        } else {
            ("task.reclaimable".to_owned(), Vec::new())
        };
        let author_name = node
            .local_display_name()
            .await
            .unwrap_or_else(|| node.device_fp.clone());
        let ev = crate::events::Event {
            seq: node.events.allocate_seq(),
            project_id: project_id.to_owned(),
            channel_id: format!("{project_id}:tasks"),
            kind,
            author_fp: node.device_fp.clone(),
            author_name,
            body: json!({
                "task_id": task_id,
                "project_id": project_id,
                "state": target_state,
                "reason": reason,
                "reclaim_pass": next_pass,
                "dead_owner_fp": dead_owner_fp,
                "replacement_fp": target_assignee,
            })
            .to_string(),
            received_at: now,
            mentions,
            tags: Vec::new(),
            ref_seq: None,
            thread_id: None,
            channel_subscribed: None,
        };
        node.events.push(ev.clone());
        Some(ev)
    } else {
        None
    };

    Ok((true, emitted))
}

async fn resolve_and_validate_subtask_dag(
    node: &Node,
    project_id: &str,
    mode: &str,
    subtasks: &mut [SubtaskPlan],
) -> Result<(), WorkflowError> {
    if subtasks.is_empty() {
        return Ok(());
    }
    let prefix = if mode == "swarm" { "swarm" } else { "task" };
    for sub in subtasks.iter_mut() {
        if sub.task_id.is_none() {
            sub.task_id = Some(next_unique_id(prefix, &node.device_fp));
        }
    }
    let task_ids: Vec<String> = subtasks
        .iter()
        .map(|s| s.task_id.clone().unwrap_or_default())
        .collect();
    let titles: Vec<String> = subtasks.iter().map(|s| s.title.trim().to_owned()).collect();

    let mut edges: Vec<Vec<usize>> = vec![Vec::new(); subtasks.len()];
    for idx in 0..subtasks.len() {
        let mut resolved = Vec::new();
        let mut seen = HashSet::new();
        for raw in &subtasks[idx].depends_on {
            let dep = raw.trim();
            if dep.is_empty() {
                return Err(WorkflowError::new(
                    ErrorCode::PathConflict,
                    "dependency entry cannot be empty",
                ));
            }
            let sibling_match = task_ids
                .iter()
                .position(|tid| tid == dep)
                .or_else(|| titles.iter().position(|t| t == dep))
                .or_else(|| dep.parse::<usize>().ok().filter(|&n| n < subtasks.len()));
            if let Some(target_idx) = sibling_match {
                if target_idx == idx {
                    return Err(WorkflowError::new(
                        ErrorCode::PathConflict,
                        format!("subtask '{}' cannot depend on itself", subtasks[idx].title),
                    ));
                }
                edges[idx].push(target_idx);
                let tid = task_ids[target_idx].clone();
                if seen.insert(tid.clone()) {
                    resolved.push(tid);
                }
            } else {
                let exists: Option<i64> = sqlx::query_scalar(
                    "SELECT 1 FROM tasks WHERE project_id = ? AND task_id = ? LIMIT 1",
                )
                .bind(project_id)
                .bind(dep)
                .fetch_optional(node.store.pool())
                .await
                .map_err(StoreError::Sqlx)?;
                if exists.is_none() {
                    return Err(WorkflowError::new(
                        ErrorCode::PathConflict,
                        format!("missing dependency '{dep}' in project '{project_id}'"),
                    ));
                }
                if seen.insert(dep.to_owned()) {
                    resolved.push(dep.to_owned());
                }
            }
        }
        subtasks[idx].depends_on = resolved;
    }

    // 3-color DFS cycle detection (0 = unvisited, 1 = visiting, 2 = visited).
    fn has_cycle(u: usize, edges: &[Vec<usize>], color: &mut [u8]) -> bool {
        color[u] = 1;
        for &v in &edges[u] {
            if color[v] == 1 || (color[v] == 0 && has_cycle(v, edges, color)) {
                return true;
            }
        }
        color[u] = 2;
        false
    }

    let mut color = vec![0u8; subtasks.len()];
    for i in 0..subtasks.len() {
        if color[i] == 0 && has_cycle(i, &edges, &mut color) {
            return Err(WorkflowError::with_hint(
                ErrorCode::PathConflict,
                "dependency cycle detected in subtask depends_on",
                "break the dependency cycle so tasks form a DAG",
            ));
        }
    }
    Ok(())
}

fn validate_subtask_paths(node: &Node, subtasks: &[SubtaskPlan]) -> Result<(), WorkflowError> {
    let mut claimed = HashSet::new();
    let root = node.workspace_root();
    for subtask in subtasks {
        for raw_path in &subtask.owned_paths {
            let rel = raw_path.trim();
            if rel.is_empty() {
                return Err(WorkflowError::new(
                    ErrorCode::PathEscape,
                    "owned_path cannot be empty",
                ));
            }
            if let Some(ref ws) = root {
                peerpact_sync::validate_rel_path(ws, rel)
                    .map_err(|err| WorkflowError::new(err.code, err.detail))?;
            }
            if !claimed.insert(rel.to_owned()) {
                return Err(WorkflowError::with_hint(
                    ErrorCode::PathConflict,
                    format!("owned_path '{rel}' is claimed by more than one subtask"),
                    "partition owned_paths disjointly across subtasks",
                ));
            }
        }
    }
    Ok(())
}

fn build_subtasks(
    node: &Node,
    mode: &str,
    goal_title: &str,
    peers: &[String],
    owned_paths: &[String],
    explicit: Vec<SubtaskPlan>,
) -> Result<Vec<SubtaskPlan>, WorkflowError> {
    if !explicit.is_empty() {
        let mut out = explicit;
        for (idx, sub) in out.iter_mut().enumerate() {
            if sub.title.trim().is_empty() {
                sub.title = format!("{goal_title} (#{})", idx + 1);
            }
            if sub.assigned_to.is_none() && !peers.is_empty() && mode == "teamwork" {
                sub.assigned_to = Some(peers[idx % peers.len()].clone());
            }
        }
        return Ok(out);
    }

    if mode == "boost" {
        return Ok(Vec::new());
    }

    // Validate caller-provided `owned_paths` against workspace and uniqueness.
    let mut cleaned_paths = Vec::new();
    let mut seen = HashSet::new();
    let root = node.workspace_root();
    for raw in owned_paths {
        let rel = raw.trim();
        if rel.is_empty() {
            continue;
        }
        if let Some(ref ws) = root {
            peerpact_sync::validate_rel_path(ws, rel)
                .map_err(|err| WorkflowError::new(err.code, err.detail))?;
        }
        if !seen.insert(rel.to_owned()) {
            return Err(WorkflowError::new(
                ErrorCode::PathConflict,
                format!("duplicate owned_path '{rel}'"),
            ));
        }
        cleaned_paths.push(rel.to_owned());
    }

    if cleaned_paths.is_empty() {
        let worker_count = if mode == "teamwork" && !peers.is_empty() {
            peers.len()
        } else {
            1
        };
        let mut subtasks = Vec::with_capacity(worker_count);
        for idx in 0..worker_count {
            let assigned_to = if mode == "teamwork" {
                peers.get(idx).cloned()
            } else {
                None
            };
            subtasks.push(SubtaskPlan {
                task_id: None,
                title: if worker_count == 1 {
                    goal_title.to_owned()
                } else {
                    format!("{goal_title} (part {})", idx + 1)
                },
                description: String::new(),
                owned_paths: Vec::new(),
                acceptance: vec!["tests pass with verification evidence".to_owned()],
                assigned_to,
                state: "proposed".to_owned(),
                evidence: None,
                depends_on: Vec::new(),
            });
        }
        return Ok(subtasks);
    }

    let bucket_count = if mode == "swarm" || peers.is_empty() {
        cleaned_paths.len()
    } else {
        peers.len().min(cleaned_paths.len())
    };
    let mut buckets: Vec<Vec<String>> = vec![Vec::new(); bucket_count];
    for (idx, path) in cleaned_paths.into_iter().enumerate() {
        buckets[idx % bucket_count].push(path);
    }

    let mut subtasks = Vec::with_capacity(bucket_count);
    for (idx, paths) in buckets.into_iter().enumerate() {
        let assigned_to = if mode == "teamwork" {
            peers.get(idx).cloned()
        } else {
            None
        };
        subtasks.push(SubtaskPlan {
            task_id: None,
            title: format!("{goal_title} [{}]", paths.join(", ")),
            description: String::new(),
            owned_paths: paths,
            acceptance: vec!["tests pass with verification evidence".to_owned()],
            assigned_to,
            state: "proposed".to_owned(),
            evidence: None,
            depends_on: Vec::new(),
        });
    }
    Ok(subtasks)
}

async fn resolve_swarm_peer_handles(
    node: &Node,
    project_id: &str,
    peers: &[String],
) -> Vec<String> {
    let mut display_by_fp = std::collections::HashMap::<String, String>::new();
    if let Ok(rows) = sqlx::query(
        "SELECT fingerprint, display_name FROM peers WHERE project_id = ? AND trust_state != 'revoked'",
    )
    .bind(project_id)
    .fetch_all(node.store.pool())
    .await
    {
        for row in rows {
            if let (Ok(fp), Ok(name)) = (
                row.try_get::<String, _>("fingerprint"),
                row.try_get::<String, _>("display_name"),
            ) {
                let trimmed = name.trim();
                if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case(&fp) {
                    display_by_fp.insert(fp.to_ascii_lowercase(), trimmed.to_owned());
                }
            }
        }
    }
    peers
        .iter()
        .map(|fp| {
            display_by_fp
                .get(&fp.to_ascii_lowercase())
                .cloned()
                .unwrap_or_else(|| fp.clone())
        })
        .collect()
}

fn format_swarm_brief(
    goal_id: &str,
    goal_title: &str,
    peer_handles: &[String],
    subtasks: &[SubtaskPlan],
    sharded_prefix: Option<&str>,
    verify_gate: bool,
    subtask_roles_meta: &[(Option<String>, Option<String>)],
) -> String {
    let mut mention_tokens = Vec::new();
    if let Some(prefix) = sharded_prefix {
        mention_tokens.push(format!("@{prefix}"));
    }
    for handle in peer_handles {
        let tok = format!("@{handle}");
        if !mention_tokens.contains(&tok) {
            mention_tokens.push(tok);
        }
    }
    let mentions = if mention_tokens.is_empty() {
        "@all".to_owned()
    } else {
        mention_tokens.join(" ")
    };
    let gate_hint = if verify_gate {
        "independent verification required (verifier_fp != assignee_fp)"
    } else {
        "advisory verify_gate=false (self-checked overview mode)"
    };
    let mut lines = vec![format!(
        "[swarm:{goal_id}] {mentions} Goal: {goal_title} (claim unowned slice, acquire lease, post [checkpoint]/[done]/[stall] citing #seq; {gate_hint})"
    )];
    if let Some(prefix) = sharded_prefix {
        if !subtasks.is_empty() {
            lines.push(format!(
                "  pool: @{prefix} ({prefix}-1..{n})",
                n = subtasks.len()
            ));
        }
    }
    for (idx, sub) in subtasks.iter().enumerate() {
        let paths = if sub.owned_paths.is_empty() {
            "unscoped".to_owned()
        } else {
            sub.owned_paths.join(", ")
        };
        let meta_hint = match subtask_roles_meta.get(idx) {
            Some((Some(role), Some(group))) => format!(" (role: {role}, group: {group})"),
            Some((Some(role), None)) => format!(" (role: {role})"),
            Some((None, Some(group))) => format!(" (group: {group})"),
            _ => String::new(),
        };
        lines.push(format!(
            "  {}. {} [{}]{}",
            idx + 1,
            sub.title,
            paths,
            meta_hint
        ));
    }
    lines.join("\n")
}

async fn refresh_goal_subtasks_from_db(
    node: &Node,
    goal: &mut GoalRecord,
) -> Result<bool, WorkflowError> {
    let mut changed = false;
    for sub in &mut goal.subtasks {
        let Some(ref task_id) = sub.task_id else {
            continue;
        };
        let row =
            sqlx::query("SELECT state, assignee_fp, contract_json FROM tasks WHERE task_id = ?")
                .bind(task_id)
                .fetch_optional(node.store.pool())
                .await
                .map_err(StoreError::Sqlx)?;
        let Some(row) = row else {
            continue;
        };
        let state: String = row.try_get("state").map_err(StoreError::Sqlx)?;
        let assignee: Option<String> = row.try_get("assignee_fp").map_err(StoreError::Sqlx)?;
        let contract_json: String = row.try_get("contract_json").map_err(StoreError::Sqlx)?;
        if sub.state != state {
            sub.state = state;
            changed = true;
        }
        if sub.assigned_to.is_none() && assignee.is_some() {
            sub.assigned_to = assignee;
            changed = true;
        }
        if let Ok(val) = serde_json::from_str::<Value>(&contract_json) {
            if let Some(ev) = val.get("evidence").and_then(Value::as_str) {
                if sub.evidence.as_deref() != Some(ev) {
                    sub.evidence = Some(ev.to_owned());
                    changed = true;
                }
            }
        }
    }
    let prev = goal.state.clone();
    recompute_goal_state(goal);
    if goal.state != prev {
        changed = true;
    }
    Ok(changed)
}

fn recompute_goal_state(goal: &mut GoalRecord) {
    if goal.subtasks.is_empty()
        || matches!(goal.state.as_str(), "completed" | "cancelled" | "failed")
    {
        return;
    }
    let all_terminal = goal
        .subtasks
        .iter()
        .all(|s| matches!(s.state.as_str(), "verified" | "cancelled"));
    let any_cancelled = goal.subtasks.iter().any(|s| s.state == "cancelled");
    if all_terminal && any_cancelled {
        if goal.subtasks.iter().all(|s| s.state == "cancelled") {
            goal.state = "cancelled".to_owned();
        } else {
            goal.state = "failed".to_owned();
        }
    } else if goal.subtasks.iter().all(|s| s.state == "verified") {
        goal.state = "completed".to_owned();
    } else if goal
        .subtasks
        .iter()
        .any(|s| matches!(s.state.as_str(), "rejected" | "declined" | "blocked"))
    {
        goal.state = "blocked".to_owned();
    } else if goal.subtasks.iter().any(|s| {
        matches!(
            s.state.as_str(),
            "accepted" | "active" | "submitted" | "verified"
        )
    }) {
        goal.state = "active".to_owned();
    } else {
        goal.state = "open".to_owned();
    }
}

async fn load_workflow_verify_gate(node: &Node, workflow_id: &str) -> bool {
    node.store
        .get_local(&workflow_meta_key(workflow_id))
        .await
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.get("verify_gate").and_then(Value::as_bool))
        .unwrap_or(true)
}

async fn load_boost_risks(node: &Node, boost: &Option<BoostProgress>) -> Vec<ResidualRisk> {
    let Some(ref b) = boost else {
        return Vec::new();
    };
    node.store
        .get_local(&boost_risks_key(&b.boost_id))
        .await
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<Vec<ResidualRisk>>(&raw).ok())
        .unwrap_or_default()
}

pub(crate) fn attention_kind_rank(kind: &str) -> usize {
    match kind {
        "decision" => 0,
        "failure" => 1,
        "review" => 2,
        "stuck" => 3,
        "quota" => 4,
        "error" => 5,
        _ => 6,
    }
}

pub(crate) fn attention_severity_rank(severity: &str) -> usize {
    match severity {
        "high" => 0,
        "med" => 1,
        _ => 2,
    }
}

pub(crate) fn sort_and_cap_attention(items: &mut Vec<WorkflowAttentionItem>, max_items: usize) {
    let mut seen = HashSet::new();
    items.retain(|item| seen.insert(item.id.clone()));
    items.sort_by(|a, b| {
        attention_kind_rank(&a.kind)
            .cmp(&attention_kind_rank(&b.kind))
            .then_with(|| {
                attention_severity_rank(&a.severity).cmp(&attention_severity_rank(&b.severity))
            })
            .then_with(|| a.id.cmp(&b.id))
    });
    if items.len() > max_items {
        items.truncate(max_items);
    }
}

async fn build_workflow_overview(
    node: &Node,
    status: &WorkflowStatus,
    verify_gate: bool,
    boost_risks: &[ResidualRisk],
) -> WorkflowOverview {
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for key in [
        "proposed",
        "accepted",
        "active",
        "blocked",
        "submitted",
        "verified",
        "rejected",
        "declined",
        "cancelled",
    ] {
        counts.insert(key.to_owned(), 0);
    }

    let mut attention: Vec<WorkflowAttentionItem> = Vec::new();
    let mut residual_risks: Vec<ResidualRisk> = boost_risks.to_vec();
    let mut circuit_breaker_tripped = false;

    for sub in &status.subtasks {
        *counts.entry(sub.state.clone()).or_insert(0) += 1;
        let Some(ref task_id) = sub.task_id else {
            continue;
        };
        let row = sqlx::query(
            "SELECT contract_json, assignee_fp, verifier_fp, updated_at
             FROM tasks WHERE task_id = ? AND project_id = ?",
        )
        .bind(task_id)
        .bind(&status.project_id)
        .fetch_optional(node.store.pool())
        .await
        .ok()
        .flatten();
        let (contract_val, assignee_fp, verifier_fp) = if let Some(r) = row {
            let c_str: String = r.try_get("contract_json").unwrap_or_default();
            let c_val = serde_json::from_str::<Value>(&c_str).unwrap_or(Value::Null);
            let asg: Option<String> = r.try_get("assignee_fp").ok().flatten();
            let ver: Option<String> = r.try_get("verifier_fp").ok().flatten();
            (c_val, asg, ver)
        } else {
            (Value::Null, sub.assigned_to.clone(), None)
        };

        let reclaim_pass = contract_val
            .get("reclaim")
            .and_then(|r| r.get("pass"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        if sub.state == "cancelled" && reclaim_pass >= 3 {
            circuit_breaker_tripped = true;
            let dead_owner_fp = contract_val
                .get("reclaim")
                .and_then(|r| r.get("dead_owner_fp"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let reason = contract_val
                .get("reclaim")
                .and_then(|r| r.get("reason"))
                .and_then(Value::as_str)
                .unwrap_or("circuit_breaker")
                .to_owned();
            let ref_seq = if let Some(ref owner) = dead_owner_fp {
                sqlx::query_scalar::<_, i64>(
                    "SELECT seq FROM messages
                     WHERE project_id = ? AND author_fp = ? AND seq IS NOT NULL
                     ORDER BY seq DESC, rowid DESC LIMIT 1",
                )
                .bind(&status.project_id)
                .bind(owner)
                .fetch_optional(node.store.pool())
                .await
                .ok()
                .flatten()
            } else {
                None
            };
            residual_risks.push(ResidualRisk {
                task_id: Some(task_id.clone()),
                boost_id: None,
                title: sub.title.clone(),
                reason: reason.clone(),
                pass: Some(reclaim_pass),
                dead_owner_fp,
                ref_seq,
            });
            attention.push(WorkflowAttentionItem {
                id: format!("cb:{task_id}"),
                kind: "failure".to_owned(),
                severity: "high".to_owned(),
                title: format!("Circuit breaker tripped: {}", sub.title),
                detail: format!(
                    "Task {task_id} cancelled after reclaim pass {reclaim_pass} ({reason})"
                ),
                task_id: Some(task_id.clone()),
                refs: ref_seq
                    .map(|s| vec![json!(format!("#{s}"))])
                    .unwrap_or_default(),
            });
        } else if matches!(sub.state.as_str(), "blocked" | "rejected" | "declined") {
            let detail = contract_val
                .get("decline_reason")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| {
                    contract_val
                        .get("findings")
                        .and_then(Value::as_array)
                        .filter(|arr| !arr.is_empty())
                        .map(|arr| format!("{} finding(s) reported", arr.len()))
                })
                .unwrap_or_else(|| format!("Task {task_id} is {}", sub.state));
            attention.push(WorkflowAttentionItem {
                id: format!("fail:{task_id}"),
                kind: "failure".to_owned(),
                severity: "high".to_owned(),
                title: format!("Task {}: {}", sub.state, sub.title),
                detail,
                task_id: Some(task_id.clone()),
                refs: Vec::new(),
            });
        } else if sub.state == "submitted" && verify_gate {
            let missing_independent_verifier = verifier_fp
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
                || verifier_fp.as_deref() == assignee_fp.as_deref();
            let detail = if missing_independent_verifier {
                format!("Task {task_id} submitted without a distinct verifier_fp assigned")
            } else {
                format!("Task {task_id} awaiting independent verification")
            };
            attention.push(WorkflowAttentionItem {
                id: format!("review:{task_id}"),
                kind: "review".to_owned(),
                severity: "high".to_owned(),
                title: format!("Awaiting verification: {}", sub.title),
                detail,
                task_id: Some(task_id.clone()),
                refs: Vec::new(),
            });
        }
    }

    if let Some(ref boost) = status.boost {
        if boost.state == "budget_exhausted" {
            attention.push(WorkflowAttentionItem {
                id: format!("quota:{}", boost.boost_id),
                kind: "quota".to_owned(),
                severity: "high".to_owned(),
                title: format!("Boost budget exhausted ({}/{})", boost.rounds_used, boost.max_rounds),
                detail: format!(
                    "Boost {} reached budget ({}/{} rounds, {}/{} turns); conclude with residual risks",
                    boost.boost_id, boost.rounds_used, boost.max_rounds, boost.turns_used, boost.turn_budget
                ),
                task_id: None,
                refs: vec![json!(boost.boost_id)],
            });
        }
    }

    for (idx, stall_msg) in status.stall_markers.iter().enumerate() {
        attention.push(WorkflowAttentionItem {
            id: format!("stall:{}:{}", status.workflow_id, idx),
            kind: "stuck".to_owned(),
            severity: "med".to_owned(),
            title: "Board [stall] reported".to_owned(),
            detail: stall_msg.clone(),
            task_id: None,
            refs: Vec::new(),
        });
    }

    sort_and_cap_attention(&mut attention, 20);

    let (progress_done, progress_total) = if status.subtasks.is_empty() {
        let done = usize::from(status.state == "completed");
        (done, 1)
    } else {
        let done = status
            .subtasks
            .iter()
            .filter(|s| matches!(s.state.as_str(), "verified" | "cancelled"))
            .count();
        (done, status.subtasks.len())
    };

    let boost_exhausted = status
        .boost
        .as_ref()
        .is_some_and(|b| b.state == "budget_exhausted" && status.state != "completed");

    let phase = if circuit_breaker_tripped
        || status.state == "failed"
        || status.state == "budget_exhausted"
        || boost_exhausted
    {
        WorkflowPhase {
            label: "Tripped".to_owned(),
            index: 4,
            total: 4,
        }
    } else if matches!(status.state.as_str(), "completed" | "cancelled") {
        WorkflowPhase {
            label: "Completed".to_owned(),
            index: 4,
            total: 4,
        }
    } else if status
        .subtasks
        .iter()
        .any(|s| matches!(s.state.as_str(), "submitted" | "rejected" | "declined"))
        || status.state == "blocked"
    {
        WorkflowPhase {
            label: "Verification / Review".to_owned(),
            index: 3,
            total: 4,
        }
    } else if status.state == "active"
        || status
            .subtasks
            .iter()
            .any(|s| matches!(s.state.as_str(), "accepted" | "active" | "verified"))
        || status.boost.as_ref().is_some_and(|b| b.rounds_used > 0)
    {
        WorkflowPhase {
            label: "In Progress".to_owned(),
            index: 2,
            total: 4,
        }
    } else {
        WorkflowPhase {
            label: "Queued".to_owned(),
            index: 1,
            total: 4,
        }
    };

    let headline = format!(
        "[{}] {} — {} ({}/{})",
        status.mode, status.goal_title, phase.label, progress_done, progress_total
    );

    WorkflowOverview {
        headline,
        phase,
        progress_done,
        progress_total,
        counts,
        attention,
        residual_risks,
        circuit_breaker_tripped,
    }
}

pub(crate) async fn reconcile_workflow_snapshot(
    node: &Node,
    status: &WorkflowStatus,
) -> Result<WorkflowStatus, WorkflowError> {
    let mut snapshot = status.clone();
    reconcile_workflow_inner(node, &mut snapshot, false).await?;
    Ok(snapshot)
}

async fn reconcile_workflow(node: &Node, status: &mut WorkflowStatus) -> Result<(), WorkflowError> {
    reconcile_workflow_inner(node, status, true).await
}

async fn reconcile_workflow_inner(
    node: &Node,
    status: &mut WorkflowStatus,
    persist: bool,
) -> Result<(), WorkflowError> {
    let now = peerpact_store::now_ms();
    let mut dirty = false;

    if let Some(ref mut boost) = status.boost {
        let row = sqlx::query(
            "SELECT rounds_used, max_rounds, turn_budget, state, question, conclusion
             FROM boost_sessions WHERE boost_id = ?",
        )
        .bind(&boost.boost_id)
        .fetch_optional(node.store.pool())
        .await
        .map_err(StoreError::Sqlx)?;
        let turns_used = node.read_boost_turns(&boost.boost_id).await;
        if let Some(row) = row {
            let rounds_used: i64 = row.try_get("rounds_used").map_err(StoreError::Sqlx)?;
            let max_rounds: i64 = row.try_get("max_rounds").map_err(StoreError::Sqlx)?;
            let turn_budget: i64 = row.try_get("turn_budget").map_err(StoreError::Sqlx)?;
            let state: String = row.try_get("state").map_err(StoreError::Sqlx)?;
            let question: Option<String> = row.try_get("question").ok();
            let conclusion: Option<String> = row.try_get("conclusion").map_err(StoreError::Sqlx)?;
            if boost.rounds_used != rounds_used
                || boost.max_rounds != max_rounds
                || boost.turn_budget != turn_budget
                || boost.turns_used != turns_used
                || boost.state != state
                || boost.conclusion != conclusion
                || boost.question != question
            {
                boost.rounds_used = rounds_used;
                boost.max_rounds = max_rounds;
                boost.turn_budget = turn_budget;
                boost.turns_used = turns_used;
                boost.state = state.clone();
                boost.question = question;
                boost.conclusion = conclusion.clone();
                dirty = true;
            }
            if state == "concluded" && status.state != "completed" {
                status.state = "completed".to_owned();
                dirty = true;
            } else if state == "budget_exhausted" {
                if conclusion.is_some() && status.state == "completed" {
                    // Concluded after exhaustion: preserve workflow completed state.
                } else if conclusion.is_none() && status.state != "budget_exhausted" {
                    status.state = "budget_exhausted".to_owned();
                    dirty = true;
                }
            } else if state == "active" && status.state == "open" {
                status.state = "active".to_owned();
                dirty = true;
            }
        }
    }

    let boost_is_finished = status.mode == "boost"
        && status.boost.as_ref().is_some_and(|b| {
            b.state == "concluded" || (b.state == "budget_exhausted" && b.conclusion.is_some())
        });

    if let Some(raw_goal) = node
        .store
        .get_local(&goal_key(&status.project_id, &status.goal_id))
        .await?
    {
        if let Some(mut goal) = parse_goal_json(&raw_goal) {
            let goal_changed = refresh_goal_subtasks_from_db(node, &mut goal).await?;
            if persist && goal_changed {
                goal.updated_at = now;
                save_goal(node, &goal).await?;
            }
            if status.subtasks != goal.subtasks {
                status.subtasks = goal.subtasks.clone();
                dirty = true;
            }
            let subtasks_verified =
                !goal.subtasks.is_empty() && goal.subtasks.iter().all(|s| s.state == "verified");
            if goal.state == "completed"
                && (boost_is_finished || subtasks_verified)
                && status.state != "completed"
            {
                status.state = "completed".to_owned();
                dirty = true;
            } else if goal.state == "failed" && status.state != "failed" {
                status.state = "failed".to_owned();
                dirty = true;
            } else if goal.state == "cancelled" && status.state != "cancelled" {
                status.state = "cancelled".to_owned();
                dirty = true;
            } else if goal.state == "blocked" && status.state != "blocked" {
                status.state = "blocked".to_owned();
                dirty = true;
            } else if goal.state == "active" && status.state == "open" {
                status.state = "active".to_owned();
                dirty = true;
            }
        }
    }

    if matches!(status.mode.as_str(), "swarm" | "teamwork") {
        let (done, stall, checkpoints) = collect_board_markers_with_checkpoints(
            node,
            &status.project_id,
            &status.channel,
            &status.goal_id,
        )
        .await?;
        if status.done_markers != done
            || status.stall_markers != stall
            || status.checkpoint_markers != checkpoints
        {
            status.done_markers = done;
            status.stall_markers = stall;
            status.checkpoint_markers = checkpoints;
            dirty = true;
        }
    }

    let leases = load_project_leases(node, &status.project_id).await?;
    if status.leases != leases {
        status.leases = leases;
        dirty = true;
    }

    let verify_gate = load_workflow_verify_gate(node, &status.workflow_id).await;
    let boost_risks = load_boost_risks(node, &status.boost).await;
    let overview = build_workflow_overview(node, status, verify_gate, &boost_risks).await;
    if status.residual_risks != overview.residual_risks
        || status.overview.as_ref() != Some(&overview)
    {
        status.residual_risks = overview.residual_risks.clone();
        status.overview = Some(overview);
        dirty = true;
    }

    if persist && dirty {
        status.updated_at = now;
        save_workflow(node, status).await?;
    }
    Ok(())
}

pub(crate) async fn reconcile_boost_state_change(
    node: &Node,
    boost_id: &str,
) -> Result<(), WorkflowError> {
    let wf_rows = sqlx::query("SELECT v FROM local_device WHERE k LIKE 'workflow.%' ORDER BY k")
        .fetch_all(node.store.pool())
        .await
        .map_err(StoreError::Sqlx)?;
    let now = peerpact_store::now_ms();

    let boost_row = sqlx::query(
        "SELECT rounds_used, max_rounds, turn_budget, state, question, conclusion
         FROM boost_sessions WHERE boost_id = ?",
    )
    .bind(boost_id)
    .fetch_optional(node.store.pool())
    .await
    .map_err(StoreError::Sqlx)?;
    let Some(brow) = boost_row else {
        return Ok(());
    };
    let b_rounds: i64 = brow.try_get("rounds_used").map_err(StoreError::Sqlx)?;
    let b_max: i64 = brow.try_get("max_rounds").map_err(StoreError::Sqlx)?;
    let b_budget: i64 = brow.try_get("turn_budget").map_err(StoreError::Sqlx)?;
    let b_state: String = brow.try_get("state").map_err(StoreError::Sqlx)?;
    let b_question: Option<String> = brow.try_get("question").ok();
    let b_conclusion: Option<String> = brow.try_get("conclusion").map_err(StoreError::Sqlx)?;
    let b_turns = node.read_boost_turns(boost_id).await;
    let concluded_or_finished =
        b_state == "concluded" || (b_state == "budget_exhausted" && b_conclusion.is_some());

    for row in wf_rows {
        let raw: String = row.try_get("v").map_err(StoreError::Sqlx)?;
        let Ok(mut wf) = serde_json::from_str::<WorkflowStatus>(&raw) else {
            continue;
        };
        if wf.boost.as_ref().map(|b| b.boost_id.as_str()) != Some(boost_id) {
            continue;
        }
        if let Some(ref mut boost) = wf.boost {
            boost.rounds_used = b_rounds;
            boost.max_rounds = b_max;
            boost.turn_budget = b_budget;
            boost.turns_used = b_turns;
            boost.state = b_state.clone();
            boost.question = b_question.clone();
            boost.conclusion = b_conclusion.clone();
        }
        let target_state = if concluded_or_finished {
            "completed".to_owned()
        } else if b_state == "budget_exhausted" {
            "budget_exhausted".to_owned()
        } else if b_state == "declined" {
            "cancelled".to_owned()
        } else {
            wf.state.clone()
        };
        wf.state = target_state.clone();

        if let Some(raw_goal) = node
            .store
            .get_local(&goal_key(&wf.project_id, &wf.goal_id))
            .await?
        {
            if let Some(mut goal) = parse_goal_json(&raw_goal) {
                goal.state = match target_state.as_str() {
                    "completed" => "completed".to_owned(),
                    "budget_exhausted" => "blocked".to_owned(),
                    "cancelled" => "cancelled".to_owned(),
                    _ => goal.state,
                };
                goal.updated_at = now;
                save_goal(node, &goal).await?;
            }
        }

        let verify_gate = load_workflow_verify_gate(node, &wf.workflow_id).await;
        let boost_risks = load_boost_risks(node, &wf.boost).await;
        let overview = build_workflow_overview(node, &wf, verify_gate, &boost_risks).await;
        wf.residual_risks = overview.residual_risks.clone();
        wf.overview = Some(overview);
        wf.updated_at = now;
        save_workflow(node, &wf).await?;
    }
    Ok(())
}

async fn load_project_leases(
    node: &Node,
    project_id: &str,
) -> Result<Vec<LeaseSummary>, WorkflowError> {
    let now = peerpact_store::now_ms();
    let rows = sqlx::query(
        "SELECT rel_path, holder_fp, expires_at
         FROM file_leases
         WHERE project_id = ? AND expires_at > ?
         ORDER BY rel_path",
    )
    .bind(project_id)
    .bind(now)
    .fetch_all(node.store.pool())
    .await
    .map_err(StoreError::Sqlx)?;

    let mut leases = Vec::with_capacity(rows.len());
    for row in rows {
        leases.push(LeaseSummary {
            rel_path: row.try_get("rel_path").map_err(StoreError::Sqlx)?,
            holder_fp: row.try_get("holder_fp").map_err(StoreError::Sqlx)?,
            expires_at: row.try_get("expires_at").map_err(StoreError::Sqlx)?,
        });
    }
    Ok(leases)
}

async fn has_concurrent_swarm_goals(
    node: &Node,
    project_id: &str,
    channel: &str,
    goal_id: &str,
) -> Result<bool, WorkflowError> {
    let rows = sqlx::query("SELECT v FROM local_device WHERE k LIKE 'workflow.%'")
        .fetch_all(node.store.pool())
        .await
        .map_err(StoreError::Sqlx)?;
    for row in rows {
        let raw: String = row.try_get("v").map_err(StoreError::Sqlx)?;
        if let Ok(wf) = serde_json::from_str::<WorkflowStatus>(&raw) {
            if wf.mode == "swarm"
                && wf.project_id == project_id
                && wf.channel == channel
                && wf.goal_id != goal_id
                && !matches!(wf.state.as_str(), "completed" | "cancelled" | "failed")
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn extract_swarm_tag_goals(text: &str) -> Vec<&str> {
    let mut goals = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("[swarm:") {
        let after = &rest[start + "[swarm:".len()..];
        let Some(end) = after.find(']') else {
            break;
        };
        let gid = after[..end].trim();
        if !gid.is_empty() {
            goals.push(gid);
        }
        rest = &after[end + 1..];
    }
    goals
}

fn line_starts_with_marker(line: &str, marker: &str) -> bool {
    let mut rest = line.trim_start();
    if rest.to_lowercase().starts_with(marker) {
        return true;
    }
    while rest.starts_with("[swarm:") {
        let Some(close) = rest.find(']') else {
            break;
        };
        rest = rest[close + 1..].trim_start();
        if rest.to_lowercase().starts_with(marker) {
            return true;
        }
    }
    false
}

fn text_has_non_negated_marker(text: &str, marker: &str) -> bool {
    text.lines()
        .any(|line| line_starts_with_marker(line, marker))
}

async fn collect_board_markers_with_checkpoints(
    node: &Node,
    project_id: &str,
    channel: &str,
    goal_id: &str,
) -> Result<(Vec<String>, Vec<String>, Vec<String>), WorkflowError> {
    let channel_id = format!("{project_id}:{channel}");
    let messages = node
        .store
        .messages_since(project_id, &channel_id, 0, 500)
        .await?;
    let concurrent_goals = has_concurrent_swarm_goals(node, project_id, channel, goal_id).await?;
    let mut done = Vec::new();
    let mut stall = Vec::new();
    let mut checkpoints = Vec::new();
    for msg in messages {
        let parsed = serde_json::from_str::<Value>(&msg.body_json).ok();
        if parsed.as_ref().and_then(|v| v.get("workflow_id")).is_some() {
            continue;
        }
        let markers_arr = parsed
            .as_ref()
            .and_then(|v| v.get("markers"))
            .and_then(Value::as_array);
        if markers_arr.is_some_and(|ms| {
            ms.iter()
                .any(|m| m.get("kind").and_then(Value::as_str) == Some("swarm_brief"))
        }) {
            continue;
        }
        let body_goal_id = parsed
            .as_ref()
            .and_then(|v| v.get("goal_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let text = parsed
            .as_ref()
            .and_then(|v| v.get("text").and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_else(|| msg.body_json.clone());
        if text.starts_with("[swarm:") && text.contains("Goal:") {
            continue;
        }

        // Prefer structured `body_json.markers` matching `goal_id`.
        if let Some(ms) = markers_arr {
            let mut had_structured_signal = false;
            let mut matched_done = false;
            let mut matched_stall = false;
            let mut matched_checkpoint = false;
            for m in ms {
                let kind = m.get("kind").and_then(Value::as_str).unwrap_or("");
                if !matches!(kind, "done" | "stall" | "checkpoint") {
                    continue;
                }
                had_structured_signal = true;
                let marker_goal = m
                    .get("goal_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or(body_goal_id);
                let belongs = match marker_goal {
                    Some(mg) => mg == goal_id,
                    None => !concurrent_goals,
                };
                if belongs {
                    if kind == "done" {
                        matched_done = true;
                    } else if kind == "stall" {
                        matched_stall = true;
                    } else if kind == "checkpoint" {
                        matched_checkpoint = true;
                    }
                }
            }
            if had_structured_signal {
                if matched_done {
                    done.push(format!("{}: {text}", msg.author_fp));
                }
                if matched_stall {
                    stall.push(format!("{}: {text}", msg.author_fp));
                }
                if matched_checkpoint {
                    checkpoints.push(format!("{}: {text}", msg.author_fp));
                }
                continue;
            }
        }

        if body_goal_id.is_some_and(|gid| gid != goal_id) {
            continue;
        }
        let swarm_tags = extract_swarm_tag_goals(&text);
        if swarm_tags.iter().any(|&tag_gid| tag_gid != goal_id) {
            continue;
        }
        let has_matching_tag = swarm_tags.contains(&goal_id) || body_goal_id == Some(goal_id);
        if concurrent_goals && !has_matching_tag {
            continue;
        }

        if text_has_non_negated_marker(&text, "[done]") {
            done.push(format!("{}: {text}", msg.author_fp));
        }
        if text_has_non_negated_marker(&text, "[stall]") {
            stall.push(format!("{}: {text}", msg.author_fp));
        }
        if text_has_non_negated_marker(&text, "[checkpoint]") {
            checkpoints.push(format!("{}: {text}", msg.author_fp));
        }
    }
    Ok((done, stall, checkpoints))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::tools::Ports;
    use peerpact_store::Store;

    async fn review_test_node() -> (Node, tempfile::TempDir) {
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
        (node, dir)
    }

    #[derive(Debug, PartialEq, Eq)]
    struct ReviewDbSnapshot {
        counts: std::collections::BTreeMap<&'static str, i64>,
        local_device: Vec<(String, String)>,
    }

    async fn review_snapshot_db(node: &Node) -> ReviewDbSnapshot {
        let mut counts = std::collections::BTreeMap::new();
        for table in [
            "projects",
            "channels",
            "tasks",
            "messages",
            "outbox",
            "boost_sessions",
            "peers",
        ] {
            let count: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table}"))
                .fetch_one(node.store.pool())
                .await
                .unwrap();
            counts.insert(table, count);
        }
        let local_device = sqlx::query_as("SELECT k, v FROM local_device ORDER BY k, v")
            .fetch_all(node.store.pool())
            .await
            .unwrap();
        ReviewDbSnapshot {
            counts,
            local_device,
        }
    }

    async fn review_assert_db_unchanged(node: &Node, before: &ReviewDbSnapshot) {
        assert_eq!(&review_snapshot_db(node).await, before);
    }

    #[tokio::test]
    async fn review_goal_text_egress_fails_closed_before_writes() {
        for field in [
            "project_id",
            "title",
            "description",
            "subtask_title",
            "subtask_description",
            "subtask_evidence",
        ] {
            let (node, _dir) = review_test_node().await;
            let mut value = json!({"project_id":"review", "title":"safe goal", "description":"safe description", "workflow_mode":"teamwork", "dispatch":true, "subtasks":[{"title":"safe subtask", "description":"safe detail"}]});
            let secret = "GITHUB_TOKEN=secret_value";
            match field {
                "project_id" => value["project_id"] = json!(secret),
                "title" => value["title"] = json!(secret),
                "description" => value["description"] = json!(secret),
                "subtask_title" => value["subtasks"][0]["title"] = json!(secret),
                "subtask_description" => value["subtasks"][0]["description"] = json!(secret),
                _ => value["subtasks"][0]["evidence"] = json!(secret),
            }
            let before = review_snapshot_db(&node).await;
            let err = goal_create(&node, serde_json::from_value(value).unwrap())
                .await
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::ConsentRequired, "{field}");
            review_assert_db_unchanged(&node, &before).await;
        }
    }

    #[tokio::test]
    async fn review_workflow_text_egress_fails_closed_before_writes() {
        for mode in ["teamwork", "swarm", "boost"] {
            for field in [
                "goal",
                "subtask_title",
                "subtask_description",
                "subtask_evidence",
            ] {
                let (node, _dir) = review_test_node().await;
                let mut value = json!({"mode":mode, "goal":"safe goal", "project_id":"review", "subtasks":[{"title":"safe subtask", "description":"safe detail"}]});
                let secret = "GITHUB_TOKEN=secret_value";
                match field {
                    "goal" => value["goal"] = json!(secret),
                    "subtask_title" => value["subtasks"][0]["title"] = json!(secret),
                    "subtask_description" => value["subtasks"][0]["description"] = json!(secret),
                    _ => value["subtasks"][0]["evidence"] = json!(secret),
                }
                let before = review_snapshot_db(&node).await;
                let err = workflow_run(&node, serde_json::from_value(value).unwrap())
                    .await
                    .unwrap_err();
                assert_eq!(err.code, ErrorCode::ConsentRequired, "{mode}/{field}");
                review_assert_db_unchanged(&node, &before).await;
            }
        }
    }

    #[tokio::test]
    async fn review_workflow_metadata_egress_fails_closed_before_writes() {
        for mode in ["teamwork", "swarm", "boost"] {
            for field in [
                "project_id",
                "channel",
                "coordinator_role",
                "sharded_prefix",
                "subtask_role",
                "subtask_group",
            ] {
                let (node, _dir) = review_test_node().await;
                let mut value = json!({"mode":mode, "goal":"safe goal", "project_id":"review", "channel":"workflow", "subtasks":[{"title":"safe subtask"}]});
                let secret = "GITHUB_TOKEN=secret_value".to_owned();
                let mut options = WorkflowRunOptions::default();
                match field {
                    "project_id" => value["project_id"] = json!(secret),
                    "channel" => value["channel"] = json!(secret),
                    "coordinator_role" => options.coordinator_role = Some(secret),
                    "sharded_prefix" => options.sharded_prefix = Some(secret),
                    "subtask_role" => options.subtask_meta.push(SubtaskMetaOption {
                        role: Some(secret),
                        group: None,
                    }),
                    _ => options.subtask_meta.push(SubtaskMetaOption {
                        role: None,
                        group: Some(secret),
                    }),
                }
                let params = serde_json::from_value(value).unwrap();
                let before = review_snapshot_db(&node).await;
                let err = workflow_run_with_options(&node, params, options)
                    .await
                    .unwrap_err();
                assert_eq!(err.code, ErrorCode::ConsentRequired, "{mode}/{field}");
                assert!(err.message.contains("workflow metadata"), "{err:?}");
                review_assert_db_unchanged(&node, &before).await;
            }
        }
    }

    #[tokio::test]
    async fn review_workflow_channel_egress_fails_closed_in_paired_project() {
        let (node, _dir) = review_test_node().await;
        node.store
            .upsert_project("review", "review", None)
            .await
            .unwrap();
        sqlx::query("INSERT INTO peers (project_id, fingerprint, display_name, github_username, os_arch, role, pubkey, paired_at, last_seen_at, trust_state) VALUES ('review', '11223344', 'peer-1', NULL, 'linux-x86_64', 'collaborator', X'00', 1000, 1000, 'pinned')")
            .execute(node.store.pool()).await.unwrap();
        let params = serde_json::from_value(json!({"mode":"swarm", "goal":"safe goal", "project_id":"review", "channel":"GITHUB_TOKEN=supersecret123", "peers":["11223344"], "subtasks":[{"title":"safe subtask"}]})).unwrap();
        let before = review_snapshot_db(&node).await;
        for table in ["tasks", "messages", "outbox", "channels"] {
            assert_eq!(before.counts[table], 0, "{table}");
        }
        let err = workflow_run_with_options(&node, params, WorkflowRunOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ConsentRequired);
        assert!(err.message.contains("workflow metadata"), "{err:?}");
        review_assert_db_unchanged(&node, &before).await;
    }

    #[tokio::test]
    async fn review_formatted_swarm_brief_egress_precedes_task_writes() {
        let (node, _dir) = review_test_node().await;
        node.store
            .upsert_project("review", "review", None)
            .await
            .unwrap();
        sqlx::query("INSERT INTO peers (project_id, fingerprint, display_name, github_username, os_arch, role, pubkey, paired_at, last_seen_at, trust_state) VALUES ('review', '11223344', 'GITHUB_TOKEN=secret_value', NULL, 'linux-x86_64', 'collaborator', X'00', 1000, 1000, 'pinned')")
            .execute(node.store.pool()).await.unwrap();
        let params = serde_json::from_value(json!({"mode":"swarm", "goal":"safe goal", "project_id":"review", "peers":["11223344"], "subtasks":[{"title":"safe subtask"}]})).unwrap();
        let before = review_snapshot_db(&node).await;
        for table in ["tasks", "messages", "outbox", "channels"] {
            assert_eq!(before.counts[table], 0, "{table}");
        }
        let err = workflow_run_with_options(&node, params, WorkflowRunOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ConsentRequired);
        assert!(err.message.contains("swarm brief"), "{err:?}");
        review_assert_db_unchanged(&node, &before).await;
    }

    #[tokio::test]
    async fn concurrent_stall_alerts_remain_capped_for_unchanged_task_stamp() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("replica.db")).await.unwrap();
        let node = std::sync::Arc::new(
            Node::new(
                store,
                Ports::default(),
                "aabbccdd",
                None,
                dir.path().join("blobs"),
            )
            .unwrap(),
        );
        node.store.upsert_project("p1", "p1", None).await.unwrap();
        let stamp = peerpact_store::now_ms() - STALL_IDLE_MS - 1;
        sqlx::query(
            "INSERT INTO tasks
               (task_id, project_id, title, contract_json, state, author_fp,
                assignee_fp, verifier_fp, created_at, updated_at)
             VALUES ('stale-task', 'p1', 'Stale submission', '{}', 'submitted', ?, 'worker', ?, ?, ?)",
        )
        .bind(&node.device_fp)
        .bind(&node.device_fp)
        .bind(stamp)
        .bind(stamp)
        .execute(node.store.pool())
        .await
        .unwrap();

        let mut ticks = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let node = node.clone();
            ticks.spawn(async move { maintenance_tick(&node).await });
        }
        while let Some(result) = ticks.join_next().await {
            result.unwrap().unwrap();
        }
        let alerts = node
            .events
            .pending(0)
            .into_iter()
            .filter(|event| event.kind == "task.stalled")
            .count();
        assert!((1..=3).contains(&alerts), "emitted {alerts} stall alerts");

        let new_stamp = stamp - 1;
        sqlx::query("UPDATE tasks SET updated_at = ? WHERE task_id = 'stale-task'")
            .bind(new_stamp)
            .execute(node.store.pool())
            .await
            .unwrap();
        let report = maintenance_tick(&node).await.unwrap();
        assert_eq!(report.stall_diagnostics[0].alert_count, 1);
    }

    #[tokio::test]
    async fn goal_create_validates_parent_goal_id_within_project() {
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

        // Empty parent_goal_id -> PathConflict
        let err = goal_create(
            &node,
            GoalCreateParams {
                project_id: "p1".into(),
                title: "child".into(),
                description: String::new(),
                workflow_mode: "teamwork".into(),
                parent_goal_id: Some("   ".into()),
                subtasks: Vec::new(),
                assigned_to: None,
                dispatch: false,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::PathConflict);

        // Missing parent_goal_id -> PathConflict
        let err = goal_create(
            &node,
            GoalCreateParams {
                project_id: "p1".into(),
                title: "child".into(),
                description: String::new(),
                workflow_mode: "teamwork".into(),
                parent_goal_id: Some("goal-missing".into()),
                subtasks: Vec::new(),
                assigned_to: None,
                dispatch: false,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::PathConflict);

        // Create parent in p1
        let parent = goal_create(
            &node,
            GoalCreateParams {
                project_id: "p1".into(),
                title: "parent".into(),
                description: String::new(),
                workflow_mode: "teamwork".into(),
                parent_goal_id: None,
                subtasks: Vec::new(),
                assigned_to: None,
                dispatch: false,
            },
        )
        .await
        .unwrap();

        // Cross-project parent_goal_id -> PathConflict
        let err = goal_create(
            &node,
            GoalCreateParams {
                project_id: "p2".into(),
                title: "cross-project-child".into(),
                description: String::new(),
                workflow_mode: "teamwork".into(),
                parent_goal_id: Some(parent.goal_id.clone()),
                subtasks: Vec::new(),
                assigned_to: None,
                dispatch: false,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::PathConflict);

        // Same-project valid parent_goal_id succeeds
        let child = goal_create(
            &node,
            GoalCreateParams {
                project_id: "p1".into(),
                title: "valid-child".into(),
                description: String::new(),
                workflow_mode: "teamwork".into(),
                parent_goal_id: Some(format!(" {} ", parent.goal_id)),
                subtasks: Vec::new(),
                assigned_to: None,
                dispatch: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            child.parent_goal_id.as_deref(),
            Some(parent.goal_id.as_str())
        );
    }
}
