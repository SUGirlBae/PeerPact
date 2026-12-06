//! Autonomous workflow coordination (`teamwork` / `swarm` / `boost`).
//!
//! Coordinates multi-node goals, subtask decomposition, swarm board claims,
//! bounded boost escalations, and background lease/stall maintenance on top of
//! the existing 13-table SQLite schema (`local_device`, `tasks`, `messages`,
//! `boost_sessions`, `file_leases`, `telemetry_events`, and `audit_log`).

use std::collections::HashSet;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use aicomm_proto::ErrorCode;
use aicomm_store::{AuditResult, NewMessage, StoreError};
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
    format!("{fp}-{prefix}-{}-{seq}", aicomm_store::now_ms())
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
    /// Candidate peer fingerprints; defaults to `node.established_peers()`.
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
    /// Current state (`open`, `active`, `concluded`, `declined`, `budget_exhausted`).
    pub state: String,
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

    validate_subtask_paths(node, &params.subtasks)?;

    node.store
        .upsert_project(&project_id, &project_id, None)
        .await?;

    let now = aicomm_store::now_ms();
    let goal_id = next_unique_id("goal", &node.device_fp);
    let record = GoalRecord {
        goal_id: goal_id.clone(),
        project_id: project_id.clone(),
        parent_goal_id: params.parent_goal_id,
        workflow_mode: mode.clone(),
        title: title.clone(),
        description: params.description.clone(),
        subtasks: params.subtasks.clone(),
        state: "open".to_owned(),
        assigned_to: params.assigned_to.clone(),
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
    let pattern = match project_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pid) => format!("goal.{pid}.%"),
        None => "goal.%".to_owned(),
    };
    let rows = sqlx::query("SELECT v FROM local_device WHERE k LIKE ? ORDER BY k")
        .bind(pattern)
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
        let changed = refresh_goal_subtasks_from_db(node, &mut goal).await?;
        if changed {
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

    let peers = if params.peers.is_empty() {
        node.established_peers()
    } else {
        params
            .peers
            .iter()
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty())
            .collect()
    };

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

    let mut subtasks = build_subtasks(
        node,
        &mode,
        &goal_title,
        &peers,
        &params.owned_paths,
        params.subtasks,
    )?;
    validate_subtask_paths(node, &subtasks)?;

    node.store
        .upsert_project(&project_id, &project_id, None)
        .await?;
    let channel_id = format!("{project_id}:{channel}");
    node.store
        .ensure_channel(&channel_id, &project_id, &channel)
        .await?;

    let now = aicomm_store::now_ms();
    let workflow_id = next_unique_id("wf", &node.device_fp);
    let goal_id = next_unique_id("goal", &node.device_fp);
    let mut boost_progress: Option<BoostProgress> = None;

    if mode == "teamwork" {
        for subtask in &mut subtasks {
            let task_id = next_unique_id("task", &node.device_fp);
            subtask.task_id = Some(task_id.clone());
            subtask.state = "proposed".to_owned();
            let contract_json = json!({
                "task_id": task_id,
                "goal_id": goal_id,
                "workflow_id": workflow_id,
                "title": subtask.title,
                "description": subtask.description,
                "owned_paths": subtask.owned_paths,
                "acceptance": subtask.acceptance,
                "assigned_to": subtask.assigned_to,
                "author_fp": node.device_fp,
            })
            .to_string();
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
        for subtask in &mut subtasks {
            if subtask.task_id.is_none() {
                let task_id = next_unique_id("swarm", &node.device_fp);
                subtask.task_id = Some(task_id.clone());
                subtask.state = "proposed".to_owned();
                let contract_json = json!({
                    "task_id": task_id,
                    "goal_id": goal_id,
                    "workflow_id": workflow_id,
                    "mode": "swarm",
                    "title": subtask.title,
                    "owned_paths": subtask.owned_paths,
                    "acceptance": subtask.acceptance,
                    "assigned_to": subtask.assigned_to,
                    "author_fp": node.device_fp,
                })
                .to_string();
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
            }
        }

        let brief = format_swarm_brief(&goal_id, &goal_title, &peers, &subtasks);
        let seq = node.store.next_seq(&project_id, &channel_id).await?;
        let seq_i64 = i64::try_from(seq).unwrap_or(i64::MAX);
        let msg_id = next_unique_id("msg", &node.device_fp);
        let body_json = json!({
            "type": "board",
            "workflow_id": workflow_id,
            "goal_id": goal_id,
            "text": brief,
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
        };
        if let Err(code) = node.send_frame(&project_id, &boost_frame).await {
            tracing::debug!(code = code.as_str(), "boost frame stayed in the outbox");
        }
        boost_progress = Some(BoostProgress {
            boost_id,
            rounds_used: 0,
            max_rounds,
            turn_budget,
            state: "open".to_owned(),
            conclusion: None,
        });
    }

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

    let status = WorkflowStatus {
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
        created_at: now,
        updated_at: now,
    };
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
            "start one with ai_comm_workflow_run",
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

    let paths = subtask.owned_paths.clone();
    for rel_path in &paths {
        if let Some(root) = node.workspace_root() {
            aicomm_sync::validate_rel_path(&root, rel_path)
                .map_err(|err| WorkflowError::new(err.code, err.detail))?;
        }
        node.store
            .lease_acquire(
                project_id,
                rel_path,
                &node.device_fp,
                u64::try_from(MAINTENANCE_LEASE_TTL_S).unwrap_or(900),
            )
            .await?;
    }

    let now = aicomm_store::now_ms();
    subtask.assigned_to = Some(node.device_fp.clone());
    subtask.state = "active".to_owned();
    if let Some(ref task_id) = subtask.task_id {
        let _updated = sqlx::query(
            "UPDATE tasks SET state = 'active', assignee_fp = ?, updated_at = ? WHERE task_id = ?",
        )
        .bind(&node.device_fp)
        .bind(now)
        .bind(task_id)
        .execute(node.store.pool())
        .await;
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

    if !matches!(current_state.as_str(), "open" | "active") || rounds_used >= max_rounds {
        let _exhausted = sqlx::query(
            "UPDATE boost_sessions SET state = 'budget_exhausted', updated_at = ?
             WHERE boost_id = ? AND state IN ('open','active')",
        )
        .bind(aicomm_store::now_ms())
        .bind(&boost.boost_id)
        .execute(node.store.pool())
        .await;
        return Err(WorkflowError::with_hint(
            ErrorCode::BudgetExhausted,
            format!(
                "boost '{}' exhausted ({rounds_used}/{max_rounds} rounds)",
                boost.boost_id
            ),
            "conclude with available evidence; never extend boost budgets",
        ));
    }

    let now = aicomm_store::now_ms();
    let next_rounds = rounds_used + 1;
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

    let frame = PeerFrame::Boost {
        project_id: status.project_id.clone(),
        boost_id: boost.boost_id.clone(),
        text: stored_conclusion
            .clone()
            .unwrap_or_else(|| text.trim().to_owned()),
        state: next_state.to_owned(),
    };
    if let Err(code) = node.send_frame(&status.project_id, &frame).await {
        tracing::debug!(code = code.as_str(), "boost frame stayed in outbox");
    }

    boost.rounds_used = next_rounds;
    boost.max_rounds = max_rounds;
    boost.turn_budget = turn_budget;
    boost.state = next_state.to_owned();
    boost.conclusion = stored_conclusion;

    if next_state == "concluded" {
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
    let now = aicomm_store::now_ms();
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
                     WHERE boost_id = ? AND project_id = ? AND state = 'concluded' LIMIT 1",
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
                     WHERE project_id = ? AND state = 'concluded' LIMIT 1",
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
    let pattern = format!("goal.{project_id}.%");
    let rows = sqlx::query("SELECT v FROM local_device WHERE k LIKE ? ORDER BY k")
        .bind(pattern)
        .fetch_all(node.store.pool())
        .await
        .map_err(sqlx_to_error_code)?;

    let now = aicomm_store::now_ms();
    let mut updated_goals = Vec::new();

    for row in rows {
        let raw: String = row.try_get("v").map_err(sqlx_to_error_code)?;
        let Some(mut goal) = parse_goal_json(&raw) else {
            continue;
        };
        let mut touched = false;
        for subtask in &mut goal.subtasks {
            if subtask.task_id.as_deref() == Some(task_id) {
                subtask.state = new_state.to_owned();
                if let Some(fp) = actor_fp.filter(|s| !s.is_empty()) {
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
        let _refreshed = refresh_goal_subtasks_from_db(node, &mut goal)
            .await
            .map_err(|e| e.code)?;
        let prev_state = goal.state.clone();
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
                if let Err(code) = node.send_frame(project_id, &frame).await {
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
    let now = aicomm_store::now_ms();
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
            let updated = sqlx::query(
                "UPDATE file_leases
                 SET expires_at = ?
                 WHERE project_id = ? AND rel_path = ? AND holder_fp = ?",
            )
            .bind(new_expiry)
            .bind(&project_id)
            .bind(path)
            .bind(&node.device_fp)
            .execute(node.store.pool())
            .await
            .map_err(StoreError::Sqlx)?;
            if updated.rows_affected() > 0 {
                renewed_leases += usize::try_from(updated.rows_affected()).unwrap_or(1);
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
    })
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
                aicomm_sync::validate_rel_path(ws, rel)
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
            aicomm_sync::validate_rel_path(ws, rel)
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
        });
    }
    Ok(subtasks)
}

fn format_swarm_brief(
    goal_id: &str,
    goal_title: &str,
    peers: &[String],
    subtasks: &[SubtaskPlan],
) -> String {
    let mentions = if peers.is_empty() {
        "@all".to_owned()
    } else {
        peers
            .iter()
            .map(|p| format!("@{p}"))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mut lines = vec![format!(
        "[swarm:{goal_id}] {mentions} Goal: {goal_title} (claim an unowned sub-goal, acquire lease, report completion with evidence or blockers)"
    )];
    for (idx, sub) in subtasks.iter().enumerate() {
        let paths = if sub.owned_paths.is_empty() {
            "unscoped".to_owned()
        } else {
            sub.owned_paths.join(", ")
        };
        lines.push(format!("  {}. {} [{}]", idx + 1, sub.title, paths));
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
        if sub.evidence.is_none() {
            if let Ok(val) = serde_json::from_str::<Value>(&contract_json) {
                if let Some(ev) = val.get("evidence").and_then(Value::as_str) {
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
    if goal.subtasks.iter().all(|s| s.state == "verified") {
        goal.state = "completed".to_owned();
    } else if goal.subtasks.iter().any(|s| s.state == "blocked") {
        goal.state = "blocked".to_owned();
    } else if goal.subtasks.iter().any(|s| {
        matches!(
            s.state.as_str(),
            "accepted" | "active" | "submitted" | "verified"
        )
    }) {
        goal.state = "active".to_owned();
    }
}

async fn reconcile_workflow(node: &Node, status: &mut WorkflowStatus) -> Result<(), WorkflowError> {
    let now = aicomm_store::now_ms();
    let mut dirty = false;

    if let Some(ref mut boost) = status.boost {
        let row = sqlx::query(
            "SELECT rounds_used, max_rounds, turn_budget, state, conclusion
             FROM boost_sessions WHERE boost_id = ?",
        )
        .bind(&boost.boost_id)
        .fetch_optional(node.store.pool())
        .await
        .map_err(StoreError::Sqlx)?;
        if let Some(row) = row {
            let rounds_used: i64 = row.try_get("rounds_used").map_err(StoreError::Sqlx)?;
            let max_rounds: i64 = row.try_get("max_rounds").map_err(StoreError::Sqlx)?;
            let turn_budget: i64 = row.try_get("turn_budget").map_err(StoreError::Sqlx)?;
            let state: String = row.try_get("state").map_err(StoreError::Sqlx)?;
            let conclusion: Option<String> = row.try_get("conclusion").map_err(StoreError::Sqlx)?;
            if boost.rounds_used != rounds_used
                || boost.state != state
                || boost.conclusion != conclusion
            {
                boost.rounds_used = rounds_used;
                boost.max_rounds = max_rounds;
                boost.turn_budget = turn_budget;
                boost.state = state.clone();
                boost.conclusion = conclusion;
                dirty = true;
            }
            if state == "concluded" && status.state != "completed" {
                status.state = "completed".to_owned();
                dirty = true;
            } else if state == "budget_exhausted" && status.state != "budget_exhausted" {
                status.state = "budget_exhausted".to_owned();
                dirty = true;
            } else if state == "active" && status.state == "open" {
                status.state = "active".to_owned();
                dirty = true;
            }
        }
    }

    let boost_is_concluded = status.mode == "boost"
        && status
            .boost
            .as_ref()
            .is_some_and(|b| b.state == "concluded");

    if let Some(raw_goal) = node
        .store
        .get_local(&goal_key(&status.project_id, &status.goal_id))
        .await?
    {
        if let Some(mut goal) = parse_goal_json(&raw_goal) {
            let goal_changed = refresh_goal_subtasks_from_db(node, &mut goal).await?;
            if goal_changed {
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
                && (boost_is_concluded || subtasks_verified)
                && status.state != "completed"
            {
                status.state = "completed".to_owned();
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

    if status.mode == "swarm" {
        let (done, stall) =
            collect_board_markers(node, &status.project_id, &status.channel).await?;
        if status.done_markers != done || status.stall_markers != stall {
            status.done_markers = done;
            status.stall_markers = stall;
            dirty = true;
        }
    }

    let leases = load_project_leases(node, &status.project_id).await?;
    if status.leases != leases {
        status.leases = leases;
        dirty = true;
    }

    if dirty {
        status.updated_at = now;
        save_workflow(node, status).await?;
    }
    Ok(())
}

async fn load_project_leases(
    node: &Node,
    project_id: &str,
) -> Result<Vec<LeaseSummary>, WorkflowError> {
    let now = aicomm_store::now_ms();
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

async fn collect_board_markers(
    node: &Node,
    project_id: &str,
    channel: &str,
) -> Result<(Vec<String>, Vec<String>), WorkflowError> {
    let channel_id = format!("{project_id}:{channel}");
    let messages = node
        .store
        .messages_since(project_id, &channel_id, 0, 500)
        .await?;
    let mut done = Vec::new();
    let mut stall = Vec::new();
    for msg in messages {
        let parsed = serde_json::from_str::<Value>(&msg.body_json).ok();
        if parsed.as_ref().and_then(|v| v.get("workflow_id")).is_some() {
            continue;
        }
        let text = parsed
            .and_then(|v| v.get("text").and_then(Value::as_str).map(str::to_owned))
            .unwrap_or(msg.body_json);
        if text.starts_with("[swarm:") {
            continue;
        }
        let lower = text.to_ascii_lowercase();
        if lower.contains("[done]") {
            done.push(format!("{}: {text}", msg.author_fp));
        }
        if lower.contains("[stall]") {
            stall.push(format!("{}: {text}", msg.author_fp));
        }
    }
    Ok((done, stall))
}
