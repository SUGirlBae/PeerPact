//! Transactional local projections and deterministic rebuild (`OD-01` v3).
//!
//! Applies durable events from `local_domain_events` into bounded, redacted
//! projection tables inside the same transaction as the append (publish-after-commit)
//! or during resumable backfill, and supports deterministic TEMP-table swap rebuilds.

use serde_json::Value;
use sqlx::{Row, SqliteConnection};

use crate::event_store::{
    append_event_in_conn, decode_event_row, validate_new_event, AppendEventOutcome,
    NewLocalDomainEvent, LOCAL_EVENT_SCHEMA_VERSION,
};
use crate::{now_ms, retry_on_busy, Store, StoreError};

/// Default projector name for the v3 local projection tables.
pub const CORE_PROJECTOR_NAME: &str = "core_v3";

/// Projection schema version for the v3 local projection tables.
pub const CORE_PROJECTION_SCHEMA_VERSION: u32 = 1;

/// Static table-name target for projection writes (live vs rebuild shadow).
#[derive(Debug, Clone, Copy)]
struct ProjectionTarget {
    threads: &'static str,
    turns: &'static str,
    turn_items: &'static str,
    provider_sessions: &'static str,
    checkpoints: &'static str,
    worktrees: &'static str,
}

const LIVE_TARGET: ProjectionTarget = ProjectionTarget {
    threads: "thread_projections",
    turns: "turn_projections",
    turn_items: "turn_item_projections",
    provider_sessions: "provider_session_projections",
    checkpoints: "checkpoint_projections",
    worktrees: "worktree_projections",
};

const SHADOW_TARGET: ProjectionTarget = ProjectionTarget {
    threads: "temp._shadow_thread_projections",
    turns: "temp._shadow_turn_projections",
    turn_items: "temp._shadow_turn_item_projections",
    provider_sessions: "temp._shadow_provider_session_projections",
    checkpoints: "temp._shadow_checkpoint_projections",
    worktrees: "temp._shadow_worktree_projections",
};

/// Persisted cursor row from `projection_cursors`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectionCursor {
    /// Projector name.
    pub projector_name: String,
    /// Projection schema version.
    pub projection_schema_version: u32,
    /// Monotonic projection epoch incremented on rebuild.
    pub projection_epoch: i64,
    /// Highest event sequence applied by this projector.
    pub last_sequence: i64,
    /// Oldest retained event sequence in the event journal.
    pub oldest_retained_sequence: i64,
    /// Highest sequence pruned safely after projection.
    pub prune_marker: i64,
    /// Timestamp of last cursor update.
    pub updated_at: i64,
}

/// Result of a bounded resumable projection batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProjectionBatchReport {
    /// Number of events processed in this batch.
    pub processed_events: usize,
    /// Cursor sequence after this batch.
    pub last_sequence: i64,
    /// `true` when no further retained events remain after `last_sequence`.
    pub caught_up: bool,
}

/// Result of a deterministic projection rebuild.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProjectionRebuildReport {
    /// Number of retained events replayed into the shadow tables.
    pub events_replayed: usize,
    /// New monotonic projection epoch after the atomic swap.
    pub new_projection_epoch: i64,
}

/// Result of a bounded `artifact_blobs` retention prune.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PruneBlobsOutcome {
    /// Number of blob rows deleted.
    pub pruned_count: u64,
    /// Number of blobs retained after the prune.
    pub retained_count: usize,
}

/// Maximum blobs deleted in a single [`Store::prune_unreferenced_diff_blobs`] call.
const MAX_PRUNE_BLOBS_PER_CALL: usize = 10_000;

/// Row in `thread_projections`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadProjection {
    /// Owner device fingerprint.
    pub owner_fp: String,
    /// Thread identifier.
    pub thread_id: String,
    /// Project identifier.
    pub project_id: String,
    /// Optional worktree identifier.
    pub worktree_id: Option<String>,
    /// Redacted thread title.
    pub title: String,
    /// Lifecycle state (`open` / `closed`).
    pub state: String,
    /// Active turn identifier when running.
    pub active_turn_id: Option<String>,
    /// Last event sequence that touched this row.
    pub last_event_seq: i64,
    /// Created timestamp.
    pub created_at: i64,
    /// Updated timestamp.
    pub updated_at: i64,
}

/// Row in `turn_projections`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnProjection {
    /// Owner device fingerprint.
    pub owner_fp: String,
    /// Thread identifier.
    pub thread_id: String,
    /// Turn identifier.
    pub turn_id: String,
    /// Optional provider session identifier.
    pub provider_session_id: Option<String>,
    /// Monotonic ordinal within the thread.
    pub ordinal: i64,
    /// Turn state.
    pub state: String,
    /// Baseline checkpoint identifier when captured.
    pub baseline_checkpoint: Option<String>,
    /// Final checkpoint identifier when captured.
    pub final_checkpoint: Option<String>,
    /// Start timestamp.
    pub started_at: i64,
    /// End timestamp when terminal.
    pub ended_at: Option<i64>,
    /// Last event sequence touching this row.
    pub last_event_seq: i64,
}

/// Row in `turn_item_projections`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnItemProjection {
    /// Owner device fingerprint.
    pub owner_fp: String,
    /// Thread identifier.
    pub thread_id: String,
    /// Turn identifier.
    pub turn_id: String,
    /// Item identifier.
    pub item_id: String,
    /// Item kind (`message` / `tool` / `permission` / `checkpoint`).
    pub item_kind: String,
    /// Redacted bounded summary.
    pub redacted_summary: String,
    /// Local-only native reference when applicable.
    pub native_ref: Option<String>,
    /// Bounded JSON payload text.
    pub payload_json: String,
    /// Last event sequence touching this row.
    pub last_event_seq: i64,
    /// Creation timestamp.
    pub created_at: i64,
}

/// Row in `provider_session_projections`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderSessionProjection {
    /// Owner device fingerprint.
    pub owner_fp: String,
    /// Local provider session identifier.
    pub provider_session_id: String,
    /// Provider name.
    pub provider_name: String,
    /// Adapter name.
    pub adapter_name: String,
    /// Sanitized native session reference.
    pub sanitized_native_id: Option<String>,
    /// Capabilities JSON object serialized.
    pub capabilities_json: String,
    /// Session state (`idle` / `active` / `closed`).
    pub state: String,
    /// Last event sequence touching this row.
    pub last_event_seq: i64,
    /// Updated timestamp.
    pub updated_at: i64,
}

/// Row in `checkpoint_projections`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointProjection {
    /// Owner device fingerprint.
    pub owner_fp: String,
    /// Thread identifier.
    pub thread_id: String,
    /// Turn identifier.
    pub turn_id: String,
    /// Checkpoint identifier.
    pub checkpoint_id: String,
    /// Baseline turn identifier when captured.
    pub baseline_turn_id: Option<String>,
    /// Final turn identifier when finalized.
    pub final_turn_id: Option<String>,
    /// Lifecycle state (`captured` / `finalized`).
    pub state: String,
    /// Capture timestamp.
    pub captured_at: i64,
    /// Last event sequence touching this row.
    pub last_event_seq: i64,
}

/// Row in `worktree_projections`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeProjection {
    /// Owner device fingerprint.
    pub owner_fp: String,
    /// Project identifier.
    pub project_id: String,
    /// Worktree identifier.
    pub worktree_id: String,
    /// Git branch name.
    pub branch: Option<String>,
    /// Head checkpoint identifier.
    pub head_checkpoint: Option<String>,
    /// Lifecycle state (`active` / `closed`).
    pub state: String,
    /// Last event sequence touching this row.
    pub last_event_seq: i64,
    /// Creation timestamp.
    pub created_at: i64,
    /// Updated timestamp.
    pub updated_at: i64,
}

fn str_field<'a>(payload: &'a Value, key: &str) -> Option<&'a str> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn i64_field(payload: &Value, key: &str) -> Option<i64> {
    payload.get(key).and_then(Value::as_i64)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

async fn apply_core_event_to_conn(
    conn: &mut SqliteConnection,
    ev: &crate::event_store::LocalDomainEvent,
    target: ProjectionTarget,
) -> Result<(), StoreError> {
    if ev.schema_version != LOCAL_EVENT_SCHEMA_VERSION {
        return Err(StoreError::EventValidation(format!(
            "unsupported event schema_version {} during projection",
            ev.schema_version
        )));
    }
    let owner = ev.origin_device_fp.as_str();
    match ev.event_type.as_str() {
        "thread.opened" | "thread.updated" | "thread.closed" => {
            let Some(thread_id) = str_field(&ev.payload, "thread_id") else {
                return Ok(());
            };
            let project_id = str_field(&ev.payload, "project_id").unwrap_or("");
            let worktree_id = str_field(&ev.payload, "worktree_id");
            let title = str_field(&ev.payload, "title").unwrap_or("");
            let active_turn_id = str_field(&ev.payload, "active_turn_id");
            let state = if ev.event_type == "thread.closed" {
                "closed"
            } else {
                str_field(&ev.payload, "state").unwrap_or("open")
            };
            let sql = format!(
                "INSERT INTO {} (
                    owner_fp, thread_id, project_id, worktree_id, title, state,
                    active_turn_id, last_event_seq, created_at, updated_at
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT(owner_fp, thread_id) DO UPDATE SET
                    project_id = CASE WHEN excluded.project_id != '' THEN excluded.project_id ELSE {t}.project_id END,
                    worktree_id = COALESCE(excluded.worktree_id, {t}.worktree_id),
                    title = CASE WHEN excluded.title != '' THEN excluded.title ELSE {t}.title END,
                    state = excluded.state,
                    active_turn_id = COALESCE(excluded.active_turn_id, {t}.active_turn_id),
                    last_event_seq = excluded.last_event_seq,
                    updated_at = excluded.updated_at",
                target.threads,
                t = target.threads
            );
            sqlx::query(&sql)
                .bind(owner)
                .bind(thread_id)
                .bind(project_id)
                .bind(worktree_id)
                .bind(truncate_chars(title, 512))
                .bind(state)
                .bind(active_turn_id)
                .bind(ev.sequence)
                .bind(ev.occurred_at)
                .bind(ev.recorded_at)
                .execute(&mut *conn)
                .await?;
        }
        "turn.started" | "turn.completed" | "turn.failed" | "turn.cancelled" => {
            let Some(thread_id) = str_field(&ev.payload, "thread_id") else {
                return Ok(());
            };
            let Some(turn_id) = str_field(&ev.payload, "turn_id") else {
                return Ok(());
            };
            let provider_session_id = str_field(&ev.payload, "provider_session_id");
            let baseline_checkpoint = str_field(&ev.payload, "baseline_checkpoint");
            let final_checkpoint = str_field(&ev.payload, "final_checkpoint");
            let is_terminal = matches!(
                ev.event_type.as_str(),
                "turn.completed" | "turn.failed" | "turn.cancelled"
            );
            let state = match ev.event_type.as_str() {
                "turn.started" => str_field(&ev.payload, "state").unwrap_or("running"),
                "turn.completed" => "completed",
                "turn.failed" => "failed",
                "turn.cancelled" => "cancelled",
                _ => "pending",
            };
            let ended_at = if is_terminal {
                Some(ev.recorded_at)
            } else {
                None
            };
            if ev.event_type == "turn.started" {
                let existing_ordinal: Option<i64> = sqlx::query_scalar(&format!(
                    "SELECT ordinal FROM {} \
                     WHERE owner_fp = ? AND thread_id = ? AND turn_id = ?",
                    target.turns
                ))
                .bind(owner)
                .bind(thread_id)
                .bind(turn_id)
                .fetch_optional(&mut *conn)
                .await?;
                let ordinal = match (i64_field(&ev.payload, "ordinal"), existing_ordinal) {
                    (Some(o), _) if o > 0 => o,
                    (_, Some(existing)) => existing,
                    _ => {
                        let max_ord: Option<i64> = sqlx::query_scalar(&format!(
                            "SELECT MAX(ordinal) FROM {} \
                             WHERE owner_fp = ? AND thread_id = ?",
                            target.turns
                        ))
                        .bind(owner)
                        .bind(thread_id)
                        .fetch_one(&mut *conn)
                        .await?;
                        max_ord.unwrap_or(0) + 1
                    }
                };
                let sql = format!(
                    "INSERT INTO {} (
                        owner_fp, thread_id, turn_id, provider_session_id, ordinal, state,
                        baseline_checkpoint, final_checkpoint, started_at, ended_at, last_event_seq
                     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
                     ON CONFLICT(owner_fp, thread_id, turn_id) DO UPDATE SET
                        provider_session_id = COALESCE(excluded.provider_session_id, {t}.provider_session_id),
                        state = excluded.state,
                        baseline_checkpoint = COALESCE(excluded.baseline_checkpoint, {t}.baseline_checkpoint),
                        last_event_seq = excluded.last_event_seq",
                    target.turns,
                    t = target.turns
                );
                sqlx::query(&sql)
                    .bind(owner)
                    .bind(thread_id)
                    .bind(turn_id)
                    .bind(provider_session_id)
                    .bind(ordinal)
                    .bind(state)
                    .bind(baseline_checkpoint)
                    .bind(final_checkpoint)
                    .bind(ev.occurred_at)
                    .bind(ev.sequence)
                    .execute(&mut *conn)
                    .await?;
                // Track active turn on the parent thread while running.
                let thread_active_sql = format!(
                    "UPDATE {} SET active_turn_id = ?, updated_at = ? \
                     WHERE owner_fp = ? AND thread_id = ?",
                    target.threads
                );
                sqlx::query(&thread_active_sql)
                    .bind(turn_id)
                    .bind(ev.recorded_at)
                    .bind(owner)
                    .bind(thread_id)
                    .execute(&mut *conn)
                    .await?;
            } else {
                let sql = format!(
                    "UPDATE {} SET
                        state = ?,
                        final_checkpoint = COALESCE(?, final_checkpoint),
                        ended_at = COALESCE(?, ended_at),
                        last_event_seq = ?
                     WHERE owner_fp = ? AND thread_id = ? AND turn_id = ?",
                    target.turns
                );
                sqlx::query(&sql)
                    .bind(state)
                    .bind(final_checkpoint)
                    .bind(ended_at)
                    .bind(ev.sequence)
                    .bind(owner)
                    .bind(thread_id)
                    .bind(turn_id)
                    .execute(&mut *conn)
                    .await?;
                if is_terminal {
                    let thread_clear_sql = format!(
                        "UPDATE {} SET active_turn_id = NULL, updated_at = ? \
                         WHERE owner_fp = ? AND thread_id = ? AND active_turn_id = ?",
                        target.threads
                    );
                    sqlx::query(&thread_clear_sql)
                        .bind(ev.recorded_at)
                        .bind(owner)
                        .bind(thread_id)
                        .bind(turn_id)
                        .execute(&mut *conn)
                        .await?;
                }
            }
        }
        "turn.item.recorded" => {
            let Some(thread_id) = str_field(&ev.payload, "thread_id") else {
                return Ok(());
            };
            let Some(turn_id) = str_field(&ev.payload, "turn_id") else {
                return Ok(());
            };
            let Some(item_id) = str_field(&ev.payload, "item_id") else {
                return Ok(());
            };
            let item_kind = str_field(&ev.payload, "item_kind").unwrap_or("message");
            if !matches!(item_kind, "message" | "tool" | "permission" | "checkpoint") {
                return Err(StoreError::EventValidation(format!(
                    "invalid turn item_kind '{item_kind}'"
                )));
            }
            let summary = str_field(&ev.payload, "redacted_summary").unwrap_or("");
            let native_ref = str_field(&ev.payload, "native_ref");
            let payload_json = serde_json::to_string(&ev.payload)
                .map_err(|err| StoreError::EventValidation(format!("item payload: {err}")))?;
            let sql = format!(
                "INSERT INTO {} (
                    owner_fp, thread_id, turn_id, item_id, item_kind, redacted_summary,
                    native_ref, payload_json, last_event_seq, created_at
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT(owner_fp, thread_id, turn_id, item_id) DO UPDATE SET
                    redacted_summary = excluded.redacted_summary,
                    native_ref = COALESCE(excluded.native_ref, {t}.native_ref),
                    payload_json = excluded.payload_json,
                    last_event_seq = excluded.last_event_seq",
                target.turn_items,
                t = target.turn_items
            );
            sqlx::query(&sql)
                .bind(owner)
                .bind(thread_id)
                .bind(turn_id)
                .bind(item_id)
                .bind(item_kind)
                .bind(truncate_chars(summary, 2048))
                .bind(native_ref)
                .bind(payload_json)
                .bind(ev.sequence)
                .bind(ev.recorded_at)
                .execute(&mut *conn)
                .await?;
        }
        "provider.session.opened" | "provider.session.updated" | "provider.session.closed" => {
            let Some(session_id) = str_field(&ev.payload, "provider_session_id") else {
                return Ok(());
            };
            let provider_name = str_field(&ev.payload, "provider_name").unwrap_or("unknown");
            let adapter_name = str_field(&ev.payload, "adapter_name").unwrap_or("unknown");
            let native_id = str_field(&ev.payload, "sanitized_native_id");
            let caps = ev
                .payload
                .get("capabilities")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            let caps_json = serde_json::to_string(&caps)
                .map_err(|err| StoreError::EventValidation(format!("capabilities: {err}")))?;
            let state = if ev.event_type == "provider.session.closed" {
                "closed"
            } else {
                str_field(&ev.payload, "state").unwrap_or("idle")
            };
            let sql = format!(
                "INSERT INTO {} (
                    owner_fp, provider_session_id, provider_name, adapter_name,
                    sanitized_native_id, capabilities_json, state, last_event_seq, updated_at
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT(owner_fp, provider_session_id) DO UPDATE SET
                    provider_name = excluded.provider_name,
                    adapter_name = excluded.adapter_name,
                    sanitized_native_id = COALESCE(excluded.sanitized_native_id, {t}.sanitized_native_id),
                    capabilities_json = excluded.capabilities_json,
                    state = excluded.state,
                    last_event_seq = excluded.last_event_seq,
                    updated_at = excluded.updated_at",
                target.provider_sessions,
                t = target.provider_sessions
            );
            sqlx::query(&sql)
                .bind(owner)
                .bind(session_id)
                .bind(provider_name)
                .bind(adapter_name)
                .bind(native_id)
                .bind(caps_json)
                .bind(state)
                .bind(ev.sequence)
                .bind(ev.recorded_at)
                .execute(&mut *conn)
                .await?;
        }
        "checkpoint.created" | "checkpoint.finalized" => {
            let Some(thread_id) = str_field(&ev.payload, "thread_id") else {
                return Ok(());
            };
            let Some(turn_id) = str_field(&ev.payload, "turn_id") else {
                return Ok(());
            };
            let Some(checkpoint_id) = str_field(&ev.payload, "checkpoint_id") else {
                return Ok(());
            };
            let baseline_turn_id = str_field(&ev.payload, "baseline_turn_id");
            let final_turn_id = str_field(&ev.payload, "final_turn_id");
            let state = if ev.event_type == "checkpoint.finalized" {
                "finalized"
            } else {
                "captured"
            };
            let sql = format!(
                "INSERT INTO {} (
                    owner_fp, thread_id, turn_id, checkpoint_id, baseline_turn_id,
                    final_turn_id, state, captured_at, last_event_seq
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT(owner_fp, thread_id, turn_id, checkpoint_id) DO UPDATE SET
                    baseline_turn_id = COALESCE(excluded.baseline_turn_id, {t}.baseline_turn_id),
                    final_turn_id = COALESCE(excluded.final_turn_id, {t}.final_turn_id),
                    state = excluded.state,
                    captured_at = excluded.captured_at,
                    last_event_seq = excluded.last_event_seq",
                target.checkpoints,
                t = target.checkpoints
            );
            sqlx::query(&sql)
                .bind(owner)
                .bind(thread_id)
                .bind(turn_id)
                .bind(checkpoint_id)
                .bind(baseline_turn_id)
                .bind(final_turn_id)
                .bind(state)
                .bind(ev.recorded_at)
                .bind(ev.sequence)
                .execute(&mut *conn)
                .await?;
        }
        "review.opened" | "review.updated" | "review.closed" => {
            let Some(thread_id) = str_field(&ev.payload, "thread_id") else {
                return Ok(());
            };
            let Some(turn_id) = str_field(&ev.payload, "turn_id") else {
                return Ok(());
            };
            let checkpoint_id = str_field(&ev.payload, "checkpoint_id")
                .or_else(|| str_field(&ev.payload, "review_id"))
                .filter(|id| !id.is_empty());
            let Some(checkpoint_id) = checkpoint_id else {
                return Ok(());
            };
            let state = str_field(&ev.payload, "state").unwrap_or("open");
            let sql = format!(
                "INSERT INTO {} (
                    owner_fp, thread_id, turn_id, checkpoint_id, baseline_turn_id,
                    final_turn_id, state, captured_at, last_event_seq
                 ) VALUES (?, ?, ?, ?, NULL, NULL, ?, ?, ?)
                 ON CONFLICT(owner_fp, thread_id, turn_id, checkpoint_id) DO UPDATE SET
                    state = excluded.state,
                    captured_at = excluded.captured_at,
                    last_event_seq = excluded.last_event_seq",
                target.checkpoints,
            );
            sqlx::query(&sql)
                .bind(owner)
                .bind(thread_id)
                .bind(turn_id)
                .bind(checkpoint_id)
                .bind(state)
                .bind(ev.recorded_at)
                .bind(ev.sequence)
                .execute(&mut *conn)
                .await?;
        }
        "git.ref_updated" | "git.checkout" | "git.branch_created" => {
            let Some(project_id) = str_field(&ev.payload, "project_id") else {
                return Ok(());
            };
            let Some(worktree_id) = str_field(&ev.payload, "worktree_id") else {
                return Ok(());
            };
            let branch = str_field(&ev.payload, "branch");
            let head_checkpoint = str_field(&ev.payload, "head_checkpoint");
            let state = str_field(&ev.payload, "state").unwrap_or("active");
            let sql = format!(
                "INSERT INTO {} (
                    owner_fp, project_id, worktree_id, branch, head_checkpoint,
                    state, last_event_seq, created_at, updated_at
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT(owner_fp, project_id, worktree_id) DO UPDATE SET
                    branch = COALESCE(excluded.branch, {t}.branch),
                    head_checkpoint = COALESCE(excluded.head_checkpoint, {t}.head_checkpoint),
                    state = excluded.state,
                    last_event_seq = excluded.last_event_seq,
                    updated_at = excluded.updated_at",
                target.worktrees,
                t = target.worktrees
            );
            sqlx::query(&sql)
                .bind(owner)
                .bind(project_id)
                .bind(worktree_id)
                .bind(branch)
                .bind(head_checkpoint)
                .bind(state)
                .bind(ev.sequence)
                .bind(ev.recorded_at)
                .bind(ev.recorded_at)
                .execute(&mut *conn)
                .await?;
        }
        "worktree.opened" | "worktree.updated" | "worktree.closed" => {
            let Some(project_id) = str_field(&ev.payload, "project_id") else {
                return Ok(());
            };
            let Some(worktree_id) = str_field(&ev.payload, "worktree_id") else {
                return Ok(());
            };
            let branch = str_field(&ev.payload, "branch");
            let head_checkpoint = str_field(&ev.payload, "head_checkpoint");
            let state = if ev.event_type == "worktree.closed" {
                "closed"
            } else {
                str_field(&ev.payload, "state").unwrap_or("active")
            };
            let sql = format!(
                "INSERT INTO {} (
                    owner_fp, project_id, worktree_id, branch, head_checkpoint,
                    state, last_event_seq, created_at, updated_at
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT(owner_fp, project_id, worktree_id) DO UPDATE SET
                    branch = COALESCE(excluded.branch, {t}.branch),
                    head_checkpoint = COALESCE(excluded.head_checkpoint, {t}.head_checkpoint),
                    state = excluded.state,
                    last_event_seq = excluded.last_event_seq,
                    updated_at = excluded.updated_at",
                target.worktrees,
                t = target.worktrees
            );
            sqlx::query(&sql)
                .bind(owner)
                .bind(project_id)
                .bind(worktree_id)
                .bind(branch)
                .bind(head_checkpoint)
                .bind(state)
                .bind(ev.sequence)
                .bind(ev.recorded_at)
                .bind(ev.recorded_at)
                .execute(&mut *conn)
                .await?;
        }
        _ => {}
    }
    Ok(())
}

async fn upsert_cursor_conn(
    conn: &mut SqliteConnection,
    projector_name: &str,
    last_sequence: i64,
    epoch: i64,
    oldest_retained: i64,
    prune_marker: i64,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO projection_cursors (
            projector_name, projection_schema_version, projection_epoch,
            last_sequence, oldest_retained_sequence, prune_marker, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(projector_name) DO UPDATE SET
            projection_schema_version = excluded.projection_schema_version,
            projection_epoch = excluded.projection_epoch,
            last_sequence = excluded.last_sequence,
            oldest_retained_sequence = excluded.oldest_retained_sequence,
            prune_marker = excluded.prune_marker,
            updated_at = excluded.updated_at",
    )
    .bind(projector_name)
    .bind(i64::from(CORE_PROJECTION_SCHEMA_VERSION))
    .bind(epoch)
    .bind(last_sequence)
    .bind(oldest_retained)
    .bind(prune_marker)
    .bind(now_ms())
    .execute(&mut *conn)
    .await?;
    Ok(())
}

impl Store {
    /// Append one durable event and apply core projections in a single transaction.
    ///
    /// Callers must only publish to in-memory queues AFTER this returns `Ok`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::EventValidation`], [`StoreError::StreamVersionConflict`],
    /// [`StoreError::Busy`], or [`StoreError::Sqlx`].
    pub async fn append_event_and_project(
        &self,
        input: &NewLocalDomainEvent,
    ) -> Result<AppendEventOutcome, StoreError> {
        self.append_event_and_project_inner(input, None).await
    }

    /// Atomically append a conversation-binding event, project its local thread,
    /// and persist the immutable signed local mapping. Repeated exact inputs are
    /// idempotent; a conflicting mapping is refused without changing either.
    /// # Errors
    /// Returns a validation, conflict or storage error rather than replacing a binding.
    pub async fn append_conversation_binding_and_project(
        &self,
        input: &NewLocalDomainEvent,
        key: &str,
        value: &str,
    ) -> Result<AppendEventOutcome, StoreError> {
        if !key.starts_with("conversation.v1.local.") || key.len() > 128 || value.len() > 16 * 1024
        {
            return Err(StoreError::EventValidation(
                "invalid conversation binding".into(),
            ));
        }
        self.append_event_and_project_inner(input, Some((key, value)))
            .await
    }

    async fn append_event_and_project_inner(
        &self,
        input: &NewLocalDomainEvent,
        local_binding: Option<(&str, &str)>,
    ) -> Result<AppendEventOutcome, StoreError> {
        let (payload_json, metadata_json) = validate_new_event(input)?;
        retry_on_busy(|| async {
            let mut conn = self.pool.acquire().await?;
            sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;

            let outcome =
                match append_event_in_conn(&mut conn, input, &payload_json, &metadata_json).await {
                    Ok(res) => res,
                    Err(err) => {
                        let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                        return Err(err);
                    }
                };

            if !outcome.is_duplicate {
                if let Err(err) =
                    apply_core_event_to_conn(&mut conn, &outcome.event, LIVE_TARGET).await
                {
                    let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                    return Err(err);
                }
                let existing_cursor: Option<(i64, i64, i64)> = match sqlx::query_as(
                    "SELECT projection_epoch, last_sequence, prune_marker \
                     FROM projection_cursors WHERE projector_name = ?",
                )
                .bind(CORE_PROJECTOR_NAME)
                .fetch_optional(&mut *conn)
                .await
                {
                    Ok(row) => row,
                    Err(err) => {
                        let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                        return Err(StoreError::from(err));
                    }
                };
                let (epoch, last_seq, prune_marker) = match existing_cursor {
                    Some((e, ls, pm)) => (e, ls.max(outcome.event.sequence), pm),
                    None => (1, outcome.event.sequence, 0),
                };
                let oldest_retained: Option<i64> =
                    match sqlx::query_scalar("SELECT MIN(sequence) FROM local_domain_events")
                        .fetch_one(&mut *conn)
                        .await
                    {
                        Ok(v) => v,
                        Err(err) => {
                            let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                            return Err(StoreError::from(err));
                        }
                    };
                let floor = prune_marker.saturating_add(1).max(1);
                if let Err(err) = upsert_cursor_conn(
                    &mut conn,
                    CORE_PROJECTOR_NAME,
                    last_seq,
                    epoch,
                    oldest_retained.unwrap_or(floor).max(floor),
                    prune_marker,
                )
                .await
                {
                    let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                    return Err(err);
                }
            }

            if let Some((key, value)) = local_binding {
                let result: Result<(), StoreError> = async {
                    if outcome.is_duplicate {
                        // A generic duplicate event receipt is not permission
                        // to insert a new mapping under a different key.
                        if outcome.event.stream_kind != input.stream_kind
                            || outcome.event.stream_id != input.stream_id
                            || outcome.event.origin_device_fp != input.origin_device_fp
                            || outcome.event.event_type != input.event_type
                            || outcome.event.payload != input.payload
                        {
                            return Err(StoreError::EventValidation(
                                "conversation event replay conflict".into(),
                            ));
                        }
                    } else {
                        sqlx::query(
                            "INSERT INTO local_device (k,v) VALUES (?,?) ON CONFLICT(k) DO NOTHING",
                        )
                        .bind(key)
                        .bind(value)
                        .execute(&mut *conn)
                        .await?;
                    }
                    let actual: String =
                        sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
                            .bind(key)
                            .fetch_one(&mut *conn)
                            .await?;
                    if actual != value {
                        return Err(StoreError::EventValidation(
                            "conversation binding conflict".into(),
                        ));
                    }
                    Ok(())
                }
                .await;
                if let Err(err) = result {
                    let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                    return Err(err);
                }
            }
            if let Err(err) = sqlx::query("COMMIT").execute(&mut *conn).await {
                let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                return Err(StoreError::from(err));
            }

            Ok(AppendEventOutcome {
                event: outcome.event,
                is_duplicate: outcome.is_duplicate,
            })
        })
        .await
    }

    /// Apply up to `max_events` retained events to the core projector cursor.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Busy`], [`StoreError::Sqlx`], or [`StoreError::EventValidation`].
    pub async fn apply_projections_batch(
        &self,
        projector_name: &str,
        max_events: usize,
    ) -> Result<ProjectionBatchReport, StoreError> {
        if projector_name != CORE_PROJECTOR_NAME {
            return Err(StoreError::EventValidation(format!(
                "unknown projector '{projector_name}'"
            )));
        }
        let limit = max_events.clamp(1, 512);
        retry_on_busy(|| async {
            let mut conn = self.pool.acquire().await?;
            sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;

            let cursor_row: Option<(i64, i64, i64)> = match sqlx::query_as(
                "SELECT projection_epoch, last_sequence, prune_marker \
                 FROM projection_cursors WHERE projector_name = ?",
            )
            .bind(projector_name)
            .fetch_optional(&mut *conn)
            .await
            {
                Ok(row) => row,
                Err(err) => {
                    let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                    return Err(StoreError::from(err));
                }
            };
            let (epoch, last_seq, prune_marker) = match cursor_row {
                Some((e, ls, pm)) => (e, ls, pm),
                None => (1, 0, 0),
            };

            let journal_rows = match sqlx::query(
                "SELECT sequence, event_id, schema_version, event_type, occurred_at, \
                    recorded_at, origin_device_fp, actor_fp, team_session_id, stream_kind, \
                    stream_id, stream_version, causation_id, correlation_id, idempotency_key, \
                    policy_epoch, lifecycle_generation, data_classification, provenance, \
                    durability, payload_json, metadata_json, raw_hash \
                 FROM local_domain_events \
                 WHERE sequence > ? ORDER BY sequence ASC LIMIT ?",
            )
            .bind(last_seq)
            .bind(i64::try_from(limit).unwrap_or(i64::MAX))
            .fetch_all(&mut *conn)
            .await
            {
                Ok(rows) => rows,
                Err(err) => {
                    let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                    return Err(StoreError::from(err));
                }
            };

            let mut processed = 0usize;
            let mut new_last = last_seq;
            for row in &journal_rows {
                let ev = match decode_event_row(row) {
                    Ok(ev) => ev,
                    Err(err) => {
                        let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                        return Err(err);
                    }
                };
                if let Err(err) = apply_core_event_to_conn(&mut conn, &ev, LIVE_TARGET).await {
                    let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                    return Err(err);
                }
                processed += 1;
                new_last = ev.sequence;
            }

            let oldest_now: Option<i64> =
                match sqlx::query_scalar("SELECT MIN(sequence) FROM local_domain_events")
                    .fetch_one(&mut *conn)
                    .await
                {
                    Ok(v) => v,
                    Err(err) => {
                        let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                        return Err(StoreError::from(err));
                    }
                };
            let head_now: Option<i64> =
                match sqlx::query_scalar("SELECT MAX(sequence) FROM local_domain_events")
                    .fetch_one(&mut *conn)
                    .await
                {
                    Ok(v) => v,
                    Err(err) => {
                        let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                        return Err(StoreError::from(err));
                    }
                };
            let caught_up = head_now.is_none_or(|h| new_last >= h);
            let floor = prune_marker.saturating_add(1).max(1);

            if let Err(err) = upsert_cursor_conn(
                &mut conn,
                projector_name,
                new_last,
                epoch,
                oldest_now.unwrap_or(floor).max(floor),
                prune_marker,
            )
            .await
            {
                let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                return Err(err);
            }

            if let Err(err) = sqlx::query("COMMIT").execute(&mut *conn).await {
                let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                return Err(StoreError::from(err));
            }

            Ok(ProjectionBatchReport {
                processed_events: processed,
                last_sequence: new_last,
                caught_up,
            })
        })
        .await
    }

    /// Deterministically rebuild all core v3 projection tables via TEMP shadow
    /// tables and swap atomically inside a single transaction, incrementing
    /// `projection_epoch`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Busy`], [`StoreError::Sqlx`], or [`StoreError::EventValidation`].
    pub async fn rebuild_core_projections(&self) -> Result<ProjectionRebuildReport, StoreError> {
        retry_on_busy(|| async {
            let mut conn = self.pool.acquire().await?;
            sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;

            let cursor_row: Option<(i64, i64)> = match sqlx::query_as(
                "SELECT projection_epoch, prune_marker FROM projection_cursors \
                 WHERE projector_name = ?",
            )
            .bind(CORE_PROJECTOR_NAME)
            .fetch_optional(&mut *conn)
            .await
            {
                Ok(v) => v,
                Err(err) => {
                    let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                    return Err(StoreError::from(err));
                }
            };
            let (prev_epoch, existing_prune_marker) = cursor_row.unwrap_or((1, 0));
            let new_epoch = prev_epoch.saturating_add(1);

            let setup_shadow = [
                "DROP TABLE IF EXISTS temp._shadow_thread_projections",
                "DROP TABLE IF EXISTS temp._shadow_turn_projections",
                "DROP TABLE IF EXISTS temp._shadow_turn_item_projections",
                "DROP TABLE IF EXISTS temp._shadow_provider_session_projections",
                "CREATE TEMP TABLE _shadow_thread_projections (
                    owner_fp TEXT NOT NULL,
                    thread_id TEXT NOT NULL,
                    project_id TEXT NOT NULL,
                    worktree_id TEXT,
                    title TEXT NOT NULL DEFAULT '',
                    state TEXT NOT NULL DEFAULT 'open',
                    active_turn_id TEXT,
                    last_event_seq INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    PRIMARY KEY (owner_fp, thread_id)
                )",
                "CREATE TEMP TABLE _shadow_turn_projections (
                    owner_fp TEXT NOT NULL,
                    thread_id TEXT NOT NULL,
                    turn_id TEXT NOT NULL,
                    provider_session_id TEXT,
                    ordinal INTEGER NOT NULL,
                    state TEXT NOT NULL DEFAULT 'pending',
                    baseline_checkpoint TEXT,
                    final_checkpoint TEXT,
                    started_at INTEGER NOT NULL,
                    ended_at INTEGER,
                    last_event_seq INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (owner_fp, thread_id, turn_id),
                    UNIQUE (owner_fp, thread_id, ordinal)
                )",
                "CREATE TEMP TABLE _shadow_turn_item_projections (
                    owner_fp TEXT NOT NULL,
                    thread_id TEXT NOT NULL,
                    turn_id TEXT NOT NULL,
                    item_id TEXT NOT NULL,
                    item_kind TEXT NOT NULL CHECK (item_kind IN ('message', 'tool', 'permission', 'checkpoint')),
                    redacted_summary TEXT NOT NULL,
                    native_ref TEXT,
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    last_event_seq INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (owner_fp, thread_id, turn_id, item_id)
                )",
                "CREATE TEMP TABLE _shadow_provider_session_projections (
                    owner_fp TEXT NOT NULL,
                    provider_session_id TEXT NOT NULL,
                    provider_name TEXT NOT NULL,
                    adapter_name TEXT NOT NULL,
                    sanitized_native_id TEXT,
                    capabilities_json TEXT NOT NULL DEFAULT '{}',
                    state TEXT NOT NULL DEFAULT 'idle',
                    last_event_seq INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL,
                    PRIMARY KEY (owner_fp, provider_session_id)
                )",
                "CREATE TEMP TABLE _shadow_checkpoint_projections (
                    owner_fp TEXT NOT NULL,
                    thread_id TEXT NOT NULL,
                    turn_id TEXT NOT NULL,
                    checkpoint_id TEXT NOT NULL,
                    baseline_turn_id TEXT,
                    final_turn_id TEXT,
                    state TEXT NOT NULL DEFAULT 'captured',
                    captured_at INTEGER NOT NULL,
                    last_event_seq INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (owner_fp, thread_id, turn_id, checkpoint_id)
                )",
                "CREATE TEMP TABLE _shadow_worktree_projections (
                    owner_fp TEXT NOT NULL,
                    project_id TEXT NOT NULL,
                    worktree_id TEXT NOT NULL,
                    branch TEXT,
                    head_checkpoint TEXT,
                    state TEXT NOT NULL DEFAULT 'active',
                    last_event_seq INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    PRIMARY KEY (owner_fp, project_id, worktree_id)
                )",
            ];
            for stmt in setup_shadow {
                if let Err(err) = sqlx::query(stmt).execute(&mut *conn).await {
                    let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                    return Err(StoreError::from(err));
                }
            }

            let journal_rows = match sqlx::query(
                "SELECT sequence, event_id, schema_version, event_type, occurred_at, \
                    recorded_at, origin_device_fp, actor_fp, team_session_id, stream_kind, \
                    stream_id, stream_version, causation_id, correlation_id, idempotency_key, \
                    policy_epoch, lifecycle_generation, data_classification, provenance, \
                    durability, payload_json, metadata_json, raw_hash \
                 FROM local_domain_events ORDER BY sequence ASC",
            )
            .fetch_all(&mut *conn)
            .await
            {
                Ok(rows) => rows,
                Err(err) => {
                    let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                    return Err(StoreError::from(err));
                }
            };

            let mut replayed = 0usize;
            let mut last_seq = 0i64;
            for row in &journal_rows {
                let ev = match decode_event_row(row) {
                    Ok(ev) => ev,
                    Err(err) => {
                        let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                        return Err(err);
                    }
                };
                if let Err(err) = apply_core_event_to_conn(&mut conn, &ev, SHADOW_TARGET).await {
                    let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                    return Err(err);
                }
                replayed += 1;
                last_seq = ev.sequence;
            }

            // Swap temp shadow tables into live strict tables atomically.
            let swap_stmts = [
                "DELETE FROM thread_projections",
                "INSERT INTO thread_projections SELECT * FROM temp._shadow_thread_projections",
                "DELETE FROM turn_projections",
                "INSERT INTO turn_projections SELECT * FROM temp._shadow_turn_projections",
                "DELETE FROM turn_item_projections",
                "INSERT INTO turn_item_projections SELECT * FROM temp._shadow_turn_item_projections",
                "DELETE FROM provider_session_projections",
                "INSERT INTO provider_session_projections SELECT * FROM temp._shadow_provider_session_projections",
                "DELETE FROM checkpoint_projections",
                "INSERT INTO checkpoint_projections SELECT * FROM temp._shadow_checkpoint_projections",
                "DELETE FROM worktree_projections",
                "INSERT INTO worktree_projections SELECT * FROM temp._shadow_worktree_projections",
                "DROP TABLE temp._shadow_thread_projections",
                "DROP TABLE temp._shadow_turn_projections",
                "DROP TABLE temp._shadow_turn_item_projections",
                "DROP TABLE temp._shadow_provider_session_projections",
                "DROP TABLE temp._shadow_checkpoint_projections",
                "DROP TABLE temp._shadow_worktree_projections",
            ];
            for stmt in swap_stmts {
                if let Err(err) = sqlx::query(stmt).execute(&mut *conn).await {
                    let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                    return Err(StoreError::from(err));
                }
            }

            let oldest_now: Option<i64> =
                match sqlx::query_scalar("SELECT MIN(sequence) FROM local_domain_events")
                    .fetch_one(&mut *conn)
                    .await
                {
                    Ok(v) => v,
                    Err(err) => {
                        let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                        return Err(StoreError::from(err));
                    }
                };
            let floor = existing_prune_marker.saturating_add(1).max(1);
            if let Err(err) = upsert_cursor_conn(
                &mut conn,
                CORE_PROJECTOR_NAME,
                last_seq,
                new_epoch,
                oldest_now.unwrap_or(floor).max(floor),
                existing_prune_marker,
            )
            .await
            {
                let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                return Err(err);
            }

            if let Err(err) = sqlx::query("COMMIT").execute(&mut *conn).await {
                let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                return Err(StoreError::from(err));
            }

            Ok(ProjectionRebuildReport {
                events_replayed: replayed,
                new_projection_epoch: new_epoch,
            })
        })
        .await
    }

    /// Read a projection cursor row by projector name.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] or [`StoreError::Busy`].
    pub async fn get_projection_cursor(
        &self,
        projector_name: &str,
    ) -> Result<Option<ProjectionCursor>, StoreError> {
        let row = sqlx::query(
            "SELECT projector_name, projection_schema_version, projection_epoch, \
                last_sequence, oldest_retained_sequence, prune_marker, updated_at \
             FROM projection_cursors WHERE projector_name = ?",
        )
        .bind(projector_name)
        .fetch_optional(self.pool())
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let ver_i: i64 = row.try_get("projection_schema_version")?;
        Ok(Some(ProjectionCursor {
            projector_name: row.try_get("projector_name")?,
            projection_schema_version: u32::try_from(ver_i).unwrap_or(0),
            projection_epoch: row.try_get("projection_epoch")?,
            last_sequence: row.try_get("last_sequence")?,
            oldest_retained_sequence: row.try_get("oldest_retained_sequence")?,
            prune_marker: row.try_get("prune_marker")?,
            updated_at: row.try_get("updated_at")?,
        }))
    }

    /// Current projection epoch for the core v3 projector (`0` when not yet initialized).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] or [`StoreError::Busy`].
    pub async fn core_projection_epoch(&self) -> Result<i64, StoreError> {
        Ok(self
            .get_projection_cursor(CORE_PROJECTOR_NAME)
            .await?
            .map_or(0, |c| c.projection_epoch))
    }

    /// List thread projection rows for `owner_fp` ordered by `updated_at DESC`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] or [`StoreError::Busy`].
    pub async fn list_thread_projections(
        &self,
        owner_fp: &str,
    ) -> Result<Vec<ThreadProjection>, StoreError> {
        let rows = sqlx::query(
            "SELECT owner_fp, thread_id, project_id, worktree_id, title, state, \
                active_turn_id, last_event_seq, created_at, updated_at \
             FROM thread_projections WHERE owner_fp = ? ORDER BY updated_at DESC, thread_id ASC",
        )
        .bind(owner_fp)
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(ThreadProjection {
                owner_fp: row.try_get("owner_fp")?,
                thread_id: row.try_get("thread_id")?,
                project_id: row.try_get("project_id")?,
                worktree_id: row.try_get("worktree_id")?,
                title: row.try_get("title")?,
                state: row.try_get("state")?,
                active_turn_id: row.try_get("active_turn_id")?,
                last_event_seq: row.try_get("last_event_seq")?,
                created_at: row.try_get("created_at")?,
                updated_at: row.try_get("updated_at")?,
            });
        }
        Ok(out)
    }

    /// List turn projection rows for `(owner_fp, thread_id)` ordered by `ordinal ASC`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] or [`StoreError::Busy`].
    pub async fn list_turn_projections(
        &self,
        owner_fp: &str,
        thread_id: &str,
    ) -> Result<Vec<TurnProjection>, StoreError> {
        let rows = sqlx::query(
            "SELECT owner_fp, thread_id, turn_id, provider_session_id, ordinal, state, \
                baseline_checkpoint, final_checkpoint, started_at, ended_at, last_event_seq \
             FROM turn_projections WHERE owner_fp = ? AND thread_id = ? ORDER BY ordinal ASC",
        )
        .bind(owner_fp)
        .bind(thread_id)
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(TurnProjection {
                owner_fp: row.try_get("owner_fp")?,
                thread_id: row.try_get("thread_id")?,
                turn_id: row.try_get("turn_id")?,
                provider_session_id: row.try_get("provider_session_id")?,
                ordinal: row.try_get("ordinal")?,
                state: row.try_get("state")?,
                baseline_checkpoint: row.try_get("baseline_checkpoint")?,
                final_checkpoint: row.try_get("final_checkpoint")?,
                started_at: row.try_get("started_at")?,
                ended_at: row.try_get("ended_at")?,
                last_event_seq: row.try_get("last_event_seq")?,
            });
        }
        Ok(out)
    }

    /// List turn item projection rows for `(owner_fp, thread_id, turn_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] or [`StoreError::Busy`].
    pub async fn list_turn_item_projections(
        &self,
        owner_fp: &str,
        thread_id: &str,
        turn_id: &str,
    ) -> Result<Vec<TurnItemProjection>, StoreError> {
        let rows = sqlx::query(
            "SELECT owner_fp, thread_id, turn_id, item_id, item_kind, redacted_summary, \
                native_ref, payload_json, last_event_seq, created_at \
             FROM turn_item_projections \
             WHERE owner_fp = ? AND thread_id = ? AND turn_id = ? \
             ORDER BY created_at ASC, item_id ASC",
        )
        .bind(owner_fp)
        .bind(thread_id)
        .bind(turn_id)
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(TurnItemProjection {
                owner_fp: row.try_get("owner_fp")?,
                thread_id: row.try_get("thread_id")?,
                turn_id: row.try_get("turn_id")?,
                item_id: row.try_get("item_id")?,
                item_kind: row.try_get("item_kind")?,
                redacted_summary: row.try_get("redacted_summary")?,
                native_ref: row.try_get("native_ref")?,
                payload_json: row.try_get("payload_json")?,
                last_event_seq: row.try_get("last_event_seq")?,
                created_at: row.try_get("created_at")?,
            });
        }
        Ok(out)
    }

    /// List provider session projection rows for `owner_fp`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] or [`StoreError::Busy`].
    pub async fn list_provider_session_projections(
        &self,
        owner_fp: &str,
    ) -> Result<Vec<ProviderSessionProjection>, StoreError> {
        let rows = sqlx::query(
            "SELECT owner_fp, provider_session_id, provider_name, adapter_name, \
                sanitized_native_id, capabilities_json, state, last_event_seq, updated_at \
             FROM provider_session_projections WHERE owner_fp = ? ORDER BY provider_session_id ASC",
        )
        .bind(owner_fp)
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(ProviderSessionProjection {
                owner_fp: row.try_get("owner_fp")?,
                provider_session_id: row.try_get("provider_session_id")?,
                provider_name: row.try_get("provider_name")?,
                adapter_name: row.try_get("adapter_name")?,
                sanitized_native_id: row.try_get("sanitized_native_id")?,
                capabilities_json: row.try_get("capabilities_json")?,
                state: row.try_get("state")?,
                last_event_seq: row.try_get("last_event_seq")?,
                updated_at: row.try_get("updated_at")?,
            });
        }
        Ok(out)
    }

    /// List checkpoint projection rows for `owner_fp` ordered by `captured_at DESC`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] or [`StoreError::Busy`].
    pub async fn list_checkpoint_projections(
        &self,
        owner_fp: &str,
    ) -> Result<Vec<CheckpointProjection>, StoreError> {
        let rows = sqlx::query(
            "SELECT owner_fp, thread_id, turn_id, checkpoint_id, baseline_turn_id, \
                final_turn_id, state, captured_at, last_event_seq \
             FROM checkpoint_projections WHERE owner_fp = ? ORDER BY captured_at DESC, checkpoint_id ASC",
        )
        .bind(owner_fp)
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(CheckpointProjection {
                owner_fp: row.try_get("owner_fp")?,
                thread_id: row.try_get("thread_id")?,
                turn_id: row.try_get("turn_id")?,
                checkpoint_id: row.try_get("checkpoint_id")?,
                baseline_turn_id: row.try_get("baseline_turn_id")?,
                final_turn_id: row.try_get("final_turn_id")?,
                state: row.try_get("state")?,
                captured_at: row.try_get("captured_at")?,
                last_event_seq: row.try_get("last_event_seq")?,
            });
        }
        Ok(out)
    }

    /// Get a single checkpoint projection row by its primary key.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] or [`StoreError::Busy`].
    pub async fn get_checkpoint_projection(
        &self,
        owner_fp: &str,
        thread_id: &str,
        turn_id: &str,
        checkpoint_id: &str,
    ) -> Result<Option<CheckpointProjection>, StoreError> {
        let row = sqlx::query(
            "SELECT owner_fp, thread_id, turn_id, checkpoint_id, baseline_turn_id, \
                final_turn_id, state, captured_at, last_event_seq \
             FROM checkpoint_projections \
             WHERE owner_fp = ? AND thread_id = ? AND turn_id = ? AND checkpoint_id = ?",
        )
        .bind(owner_fp)
        .bind(thread_id)
        .bind(turn_id)
        .bind(checkpoint_id)
        .fetch_optional(self.pool())
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(CheckpointProjection {
            owner_fp: row.try_get("owner_fp")?,
            thread_id: row.try_get("thread_id")?,
            turn_id: row.try_get("turn_id")?,
            checkpoint_id: row.try_get("checkpoint_id")?,
            baseline_turn_id: row.try_get("baseline_turn_id")?,
            final_turn_id: row.try_get("final_turn_id")?,
            state: row.try_get("state")?,
            captured_at: row.try_get("captured_at")?,
            last_event_seq: row.try_get("last_event_seq")?,
        }))
    }

    /// List worktree projection rows for `owner_fp` ordered by `updated_at DESC`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] or [`StoreError::Busy`].
    pub async fn list_worktree_projections(
        &self,
        owner_fp: &str,
    ) -> Result<Vec<WorktreeProjection>, StoreError> {
        let rows = sqlx::query(
            "SELECT owner_fp, project_id, worktree_id, branch, head_checkpoint, state, \
                last_event_seq, created_at, updated_at \
             FROM worktree_projections WHERE owner_fp = ? ORDER BY updated_at DESC, worktree_id ASC",
        )
        .bind(owner_fp)
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(WorktreeProjection {
                owner_fp: row.try_get("owner_fp")?,
                project_id: row.try_get("project_id")?,
                worktree_id: row.try_get("worktree_id")?,
                branch: row.try_get("branch")?,
                head_checkpoint: row.try_get("head_checkpoint")?,
                state: row.try_get("state")?,
                last_event_seq: row.try_get("last_event_seq")?,
                created_at: row.try_get("created_at")?,
                updated_at: row.try_get("updated_at")?,
            });
        }
        Ok(out)
    }

    /// Get a single worktree projection row by its primary key.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] or [`StoreError::Busy`].
    pub async fn get_worktree_projection(
        &self,
        owner_fp: &str,
        project_id: &str,
        worktree_id: &str,
    ) -> Result<Option<WorktreeProjection>, StoreError> {
        let row = sqlx::query(
            "SELECT owner_fp, project_id, worktree_id, branch, head_checkpoint, state, \
                last_event_seq, created_at, updated_at \
             FROM worktree_projections \
             WHERE owner_fp = ? AND project_id = ? AND worktree_id = ?",
        )
        .bind(owner_fp)
        .bind(project_id)
        .bind(worktree_id)
        .fetch_optional(self.pool())
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(WorktreeProjection {
            owner_fp: row.try_get("owner_fp")?,
            project_id: row.try_get("project_id")?,
            worktree_id: row.try_get("worktree_id")?,
            branch: row.try_get("branch")?,
            head_checkpoint: row.try_get("head_checkpoint")?,
            state: row.try_get("state")?,
            last_event_seq: row.try_get("last_event_seq")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        }))
    }

    /// Bound `artifact_blobs` retention: delete the oldest unreferenced blobs
    /// beyond `retain_count`, capped at `MAX_PRUNE_BLOBS_PER_CALL` per call so
    /// a single invocation never removes more than the bounded batch.
    ///
    /// The most recent `retain_count` blobs by `created_at` are always retained.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Busy`] or [`StoreError::Sqlx`].
    pub async fn prune_unreferenced_diff_blobs(
        &self,
        retain_count: usize,
    ) -> Result<PruneBlobsOutcome, StoreError> {
        retry_on_busy(|| async {
            let mut conn = self.pool.acquire().await?;
            sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;

            let limit = i64::try_from(MAX_PRUNE_BLOBS_PER_CALL).unwrap_or(i64::MAX);
            let offset = i64::try_from(retain_count).unwrap_or(i64::MAX);
            let res = sqlx::query(
                "DELETE FROM artifact_blobs WHERE hash IN (
                    SELECT hash FROM artifact_blobs \
                     ORDER BY created_at DESC, hash DESC \
                     LIMIT ? OFFSET ?
                )",
            )
            .bind(limit)
            .bind(offset)
            .execute(&mut *conn)
            .await;

            let pruned_count = match res {
                Ok(r) => r.rows_affected(),
                Err(err) => {
                    let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                    return Err(StoreError::from(err));
                }
            };

            let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM artifact_blobs")
                .fetch_one(&mut *conn)
                .await?;

            if let Err(err) = sqlx::query("COMMIT").execute(&mut *conn).await {
                let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                return Err(StoreError::from(err));
            }

            Ok(PruneBlobsOutcome {
                pruned_count,
                retained_count: remaining.try_into().unwrap_or(0),
            })
        })
        .await
    }
}
